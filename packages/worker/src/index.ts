import { encodeBase64Url } from "@sluss/crypto";
import { verifyUploadToken } from "./auth.ts";
import { isPreviewBot } from "./bots.ts";
import { DropRoom } from "./drop-room.ts";
import { presignR2PutUrl } from "./sigv4.ts";
import {
  type CreateUploadRequest,
  type CreateUploadResponse,
  DEFAULT_DAILY_QUOTA_BYTES,
  DEFAULT_RATE_LIMIT_UPLOADS_PER_HOUR,
  DEFAULT_TTL_SECONDS,
  type DropRecord,
  type Env,
  HARD_MAX_DROP_BYTES,
  HARD_MAX_TTL_SECONDS,
  MAX_DOWNLOADS_CAP,
  MIN_TTL_SECONDS,
  PRESIGNED_UPLOAD_EXPIRES_SECONDS,
  parsePositiveInt,
} from "./types.ts";
import { renderViewerResponse } from "./viewer.ts";

export { DropRoom };

const DROP_ID_RE = /^[A-Za-z0-9_-]{16,64}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const MIN_ENVELOPE_BYTES = 29 + 16 + 20; // header + min meta tag + 1 empty chunk frame

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    },
  });
}

function generateDropId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return encodeBase64Url(bytes); // 22 URL-safe chars, 128 bits entropy
}

function getDropStub(env: Env, dropId: string): DurableObjectStub {
  const id = env.DROP_ROOM.idFromName(`drop:${dropId}`);
  return env.DROP_ROOM.get(id);
}

function getQuotaStub(env: Env, tokenHash: string): DurableObjectStub {
  const id = env.DROP_ROOM.idFromName(`quota:${tokenHash}`);
  return env.DROP_ROOM.get(id);
}

function hasPresignConfig(env: Env): boolean {
  return Boolean(
    env.R2_ACCOUNT_ID && env.R2_ACCESS_KEY_ID && env.R2_SECRET_ACCESS_KEY,
  );
}

async function handleCreateUpload(request: Request, env: Env): Promise<Response> {
  const auth = await verifyUploadToken(
    request.headers.get("Authorization"),
    env.SLUSS_UPLOAD_TOKENS,
  );
  if (!auth.ok) {
    return jsonResponse({ error: "Unauthorized" }, 401);
  }

  let rawBody: unknown;
  try {
    rawBody = await request.json();
  } catch {
    return jsonResponse({ error: "Invalid JSON body" }, 400);
  }
  if (typeof rawBody !== "object" || rawBody === null || Array.isArray(rawBody)) {
    return jsonResponse({ error: "Request body must be a JSON object" }, 400);
  }
  const body = rawBody as CreateUploadRequest;

  const maxDropBytes = parsePositiveInt(
    env.MAX_DROP_BYTES,
    HARD_MAX_DROP_BYTES,
    HARD_MAX_DROP_BYTES,
  );
  const defaultTtl = parsePositiveInt(
    env.DEFAULT_TTL_SECONDS,
    DEFAULT_TTL_SECONDS,
    HARD_MAX_TTL_SECONDS,
  );
  const maxTtl = parsePositiveInt(
    env.MAX_TTL_SECONDS,
    HARD_MAX_TTL_SECONDS,
    HARD_MAX_TTL_SECONDS,
  );

  if (
    typeof body.size !== "number" ||
    !Number.isInteger(body.size) ||
    body.size < MIN_ENVELOPE_BYTES ||
    body.size > maxDropBytes
  ) {
    return jsonResponse(
      { error: `size must be an integer in [${MIN_ENVELOPE_BYTES}, ${maxDropBytes}]` },
      400,
    );
  }

  const ttlSeconds = body.ttlSeconds ?? defaultTtl;
  if (
    typeof ttlSeconds !== "number" ||
    !Number.isInteger(ttlSeconds) ||
    ttlSeconds < MIN_TTL_SECONDS ||
    ttlSeconds > maxTtl
  ) {
    return jsonResponse(
      { error: `ttlSeconds must be an integer in [${MIN_TTL_SECONDS}, ${maxTtl}]` },
      400,
    );
  }

  let maxDownloads: number | null = null;
  if (body.maxDownloads !== undefined && body.maxDownloads !== null) {
    if (
      typeof body.maxDownloads !== "number" ||
      !Number.isInteger(body.maxDownloads) ||
      body.maxDownloads < 1 ||
      body.maxDownloads > MAX_DOWNLOADS_CAP
    ) {
      return jsonResponse(
        { error: `maxDownloads must be an integer in [1, ${MAX_DOWNLOADS_CAP}]` },
        400,
      );
    }
    maxDownloads = body.maxDownloads;
  }

  if (typeof body.burnTokenHash !== "string" || !SHA256_HEX_RE.test(body.burnTokenHash)) {
    return jsonResponse(
      { error: "burnTokenHash must be a 64-character lowercase SHA-256 hex digest" },
      400,
    );
  }

  // Per-token rate limit & daily byte quota check
  const maxUploadsPerHour = parsePositiveInt(
    env.RATE_LIMIT_UPLOADS_PER_HOUR,
    DEFAULT_RATE_LIMIT_UPLOADS_PER_HOUR,
    10_000,
  );
  const maxBytesPerDay = parsePositiveInt(
    env.DAILY_QUOTA_BYTES,
    DEFAULT_DAILY_QUOTA_BYTES,
    100 * 1024 * 1024 * 1024,
  );

  const quotaStub = getQuotaStub(env, auth.tokenHash);
  const quotaRes = await quotaStub.fetch("https://drop-room/quota/check", {
    method: "POST",
    body: JSON.stringify({
      size: body.size,
      maxUploadsPerHour,
      maxBytesPerDay,
    }),
  });
  if (!quotaRes.ok) {
    const errBody = await quotaRes.text();
    return new Response(errBody, {
      status: quotaRes.status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }

  const now = Date.now();
  const id = generateDropId();
  const objectKey = `drops/${id}`;
  const expiresAt = now + ttlSeconds * 1000;
  const uploadExpiresAt = now + PRESIGNED_UPLOAD_EXPIRES_SECONDS * 1000;

  const record: DropRecord = {
    id,
    objectKey,
    status: "pending",
    expectedSize: body.size,
    ttlSeconds,
    maxDownloads,
    downloads: 0,
    burnTokenHash: body.burnTokenHash,
    uploaderTokenHash: auth.tokenHash,
    createdAt: now,
    uploadExpiresAt,
    expiresAt,
  };

  const dropStub = getDropStub(env, id);
  const initRes = await dropStub.fetch("https://drop-room/init", {
    method: "POST",
    body: JSON.stringify(record),
  });
  if (!initRes.ok) {
    return jsonResponse({ error: "Failed to initialize drop" }, 500);
  }

  const origin = new URL(request.url).origin;
  let uploadUrl: string;
  let uploadMode: "presigned" | "proxy";

  if (hasPresignConfig(env)) {
    uploadUrl = await presignR2PutUrl({
      accountId: env.R2_ACCOUNT_ID!,
      accessKeyId: env.R2_ACCESS_KEY_ID!,
      secretAccessKey: env.R2_SECRET_ACCESS_KEY!,
      bucketName: env.R2_BUCKET_NAME || "sluss-drops",
      objectKey,
      contentLength: body.size,
      expiresSeconds: PRESIGNED_UPLOAD_EXPIRES_SECONDS,
      now: new Date(now),
    });
    uploadMode = "presigned";
  } else {
    uploadUrl = `${origin}/v1/uploads/${id}/blob`;
    uploadMode = "proxy";
  }

  const response: CreateUploadResponse = {
    id,
    uploadUrl,
    uploadMode,
    commitUrl: `${origin}/v1/uploads/${id}/commit`,
    urlBase: `${origin}/${id}`,
    expiresAt: new Date(expiresAt).toISOString(),
  };

  return jsonResponse(response, 201);
}

async function handleProxyBlobUpload(
  request: Request,
  env: Env,
  dropId: string,
): Promise<Response> {
  const auth = await verifyUploadToken(
    request.headers.get("Authorization"),
    env.SLUSS_UPLOAD_TOKENS,
  );
  if (!auth.ok) {
    return jsonResponse({ error: "Unauthorized" }, 401);
  }

  const dropStub = getDropStub(env, dropId);
  const verifyRes = await dropStub.fetch("https://drop-room/verify-pending", {
    method: "POST",
    body: JSON.stringify({ uploaderTokenHash: auth.tokenHash }),
  });
  if (!verifyRes.ok) {
    return new Response(await verifyRes.text(), {
      status: verifyRes.status,
      headers: { "Content-Type": "application/json; charset=utf-8" },
    });
  }

  const { objectKey, expectedSize } = (await verifyRes.json()) as {
    objectKey: string;
    expectedSize: number;
  };

  const contentLengthRaw = request.headers.get("Content-Length");
  if (!contentLengthRaw || !/^\d+$/.test(contentLengthRaw.trim())) {
    return jsonResponse({ error: "Exact Content-Length header is required" }, 411);
  }
  const declaredLength = Number(contentLengthRaw.trim());
  if (declaredLength !== expectedSize) {
    return jsonResponse(
      { error: `Content-Length (${declaredLength}) does not match expected size (${expectedSize})` },
      400,
    );
  }

  if (!request.body) {
    return jsonResponse({ error: "Request body is required" }, 400);
  }

  // Stream body directly to R2 binding, enforcing exact byte count.
  // In Cloudflare Workers (workerd), R2Bucket.put() requires a known-length stream
  // (FixedLengthStream); fall back to a metered TransformStream in non-workerd runtimes.
  let storedObject: R2Object | null = null;
  try {
    if (typeof FixedLengthStream === "function") {
      const fixed = new FixedLengthStream(expectedSize);
      const pipePromise = request.body.pipeTo(fixed.writable);
      pipePromise.catch(() => {});
      const [putResult] = await Promise.all([
        env.DROPS_BUCKET.put(objectKey, fixed.readable, {
          httpMetadata: {
            contentType: "application/octet-stream",
          },
        }),
        pipePromise,
      ]);
      storedObject = putResult;
    } else {
      let receivedBytes = 0;
      const meteredBody = request.body.pipeThrough(
        new TransformStream<Uint8Array, Uint8Array>({
          transform(chunk, controller) {
            receivedBytes += chunk.byteLength;
            if (receivedBytes > expectedSize) {
              controller.error(new Error("Payload exceeded expected size"));
              return;
            }
            controller.enqueue(chunk);
          },
          flush(controller) {
            if (receivedBytes !== expectedSize) {
              controller.error(new Error("Payload shorter than expected size"));
            }
          },
        }),
      );
      storedObject = await env.DROPS_BUCKET.put(objectKey, meteredBody, {
        httpMetadata: {
          contentType: "application/octet-stream",
        },
      });
    }
  } catch {
    await env.DROPS_BUCKET.delete(objectKey).catch(() => {});
    return jsonResponse({ error: "Upload stream failed or exceeded expected size" }, 400);
  }

  if (!storedObject || storedObject.size !== expectedSize) {
    await env.DROPS_BUCKET.delete(objectKey).catch(() => {});
    return jsonResponse(
      { error: "Uploaded byte count did not match expected size" },
      400,
    );
  }

  return jsonResponse({ ok: true, size: storedObject.size }, 200);
}

async function handleCommitUpload(
  request: Request,
  env: Env,
  dropId: string,
): Promise<Response> {
  const auth = await verifyUploadToken(
    request.headers.get("Authorization"),
    env.SLUSS_UPLOAD_TOKENS,
  );
  if (!auth.ok) {
    return jsonResponse({ error: "Unauthorized" }, 401);
  }

  const dropStub = getDropStub(env, dropId);
  const verifyRes = await dropStub.fetch("https://drop-room/verify-pending", {
    method: "POST",
    body: JSON.stringify({ uploaderTokenHash: auth.tokenHash }),
  });
  if (!verifyRes.ok) {
    return new Response(await verifyRes.text(), {
      status: verifyRes.status,
      headers: { "Content-Type": "application/json; charset=utf-8" },
    });
  }

  const { objectKey, expectedSize } = (await verifyRes.json()) as {
    objectKey: string;
    expectedSize: number;
  };

  const head = await env.DROPS_BUCKET.head(objectKey);
  if (!head) {
    return jsonResponse({ error: "Uploaded object not found in storage" }, 400);
  }
  if (head.size !== expectedSize) {
    await env.DROPS_BUCKET.delete(objectKey).catch(() => {});
    return jsonResponse(
      { error: `Stored object size (${head.size}) does not match expected size (${expectedSize})` },
      400,
    );
  }

  const commitRes = await dropStub.fetch("https://drop-room/commit", {
    method: "POST",
    body: JSON.stringify({ uploaderTokenHash: auth.tokenHash }),
  });
  if (!commitRes.ok) {
    return new Response(await commitRes.text(), {
      status: commitRes.status,
      headers: { "Content-Type": "application/json; charset=utf-8" },
    });
  }

  const committed = (await commitRes.json()) as {
    id: string;
    expectedSize: number;
    expiresAt: number;
  };
  const origin = new URL(request.url).origin;

  return jsonResponse({
    id: committed.id,
    urlBase: `${origin}/${committed.id}`,
    expiresAt: new Date(committed.expiresAt).toISOString(),
    size: committed.expectedSize,
  });
}

async function handleGetDrop(
  request: Request,
  env: Env,
  dropId: string,
): Promise<Response> {
  const isHead = request.method === "HEAD";
  const isBot = isPreviewBot(request.headers.get("User-Agent"));
  const countDownload = !isHead && !isBot;

  const dropStub = getDropStub(env, dropId);
  const metaRes = await dropStub.fetch("https://drop-room/download", {
    method: "POST",
    body: JSON.stringify({ countDownload }),
  });
  if (!metaRes.ok) {
    return jsonResponse({ error: "Drop not found or expired" }, 404);
  }

  const { objectKey, expiresAt } = (await metaRes.json()) as {
    objectKey: string;
    expiresAt: number;
  };

  if (isHead || isBot) {
    const head = await env.DROPS_BUCKET.head(objectKey);
    if (!head) {
      return jsonResponse({ error: "Drop not found" }, 404);
    }
    return new Response(null, {
      status: isHead ? 200 : 204,
      headers: {
        "Content-Type": "application/octet-stream",
        ...(isHead ? { "Content-Length": String(head.size) } : {}),
        "Content-Disposition": 'attachment; filename="drop.sluss"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "X-Sluss-Expires-At": new Date(expiresAt).toISOString(),
        ...(isBot ? { "X-Sluss-Preview-Bot": "ignored" } : {}),
      },
    });
  }

  const obj = await env.DROPS_BUCKET.get(objectKey);
  if (!obj) {
    return jsonResponse({ error: "Drop not found" }, 404);
  }

  return new Response(obj.body, {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(obj.size),
      "Content-Disposition": 'attachment; filename="drop.sluss"',
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Sluss-Expires-At": new Date(expiresAt).toISOString(),
    },
  });
}

async function handleDeleteDrop(
  request: Request,
  env: Env,
  dropId: string,
): Promise<Response> {
  const burnTokenHeader = request.headers.get("X-Sluss-Burn-Token");
  let uploaderTokenHash: string | null = null;
  if (request.headers.get("Authorization")) {
    const auth = await verifyUploadToken(
      request.headers.get("Authorization"),
      env.SLUSS_UPLOAD_TOKENS,
    );
    if (auth.ok) {
      uploaderTokenHash = auth.tokenHash;
    }
  }

  if (!burnTokenHeader && !uploaderTokenHash) {
    return jsonResponse({ error: "Unauthorized" }, 401);
  }

  const dropStub = getDropStub(env, dropId);
  const delRes = await dropStub.fetch("https://drop-room/delete", {
    method: "POST",
    body: JSON.stringify({
      burnTokenHeader,
      uploaderTokenHash,
    }),
  });

  return new Response(await delRes.text(), {
    status: delRes.status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

export async function handleRequest(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (method === "GET" && path === "/health") {
    return jsonResponse({ ok: true });
  }

  if (method === "POST" && path === "/v1/uploads") {
    return handleCreateUpload(request, env);
  }

  const uploadBlobMatch = /^\/v1\/uploads\/([A-Za-z0-9_-]{16,64})\/blob$/.exec(path);
  if (uploadBlobMatch && method === "PUT") {
    return handleProxyBlobUpload(request, env, uploadBlobMatch[1]!);
  }

  const uploadCommitMatch = /^\/v1\/uploads\/([A-Za-z0-9_-]{16,64})\/commit$/.exec(path);
  if (uploadCommitMatch && method === "POST") {
    return handleCommitUpload(request, env, uploadCommitMatch[1]!);
  }

  const dropApiMatch = /^\/v1\/drops\/([A-Za-z0-9_-]{16,64})$/.exec(path);
  if (dropApiMatch) {
    const dropId = dropApiMatch[1]!;
    if (method === "GET" || method === "HEAD") {
      return handleGetDrop(request, env, dropId);
    }
    if (method === "DELETE") {
      return handleDeleteDrop(request, env, dropId);
    }
    return jsonResponse({ error: "Method not allowed" }, 405);
  }

  // Minimal WebCrypto viewer at GET /:id
  if ((method === "GET" || method === "HEAD") && path.length > 1) {
    const candidateId = path.slice(1);
    if (DROP_ID_RE.test(candidateId)) {
      const res = await renderViewerResponse();
      if (method === "HEAD") {
        return new Response(null, { status: 200, headers: res.headers });
      }
      return res;
    }
  }

  return jsonResponse({ error: "Not found" }, 404);
}

const worker: ExportedHandler<Env> = {
  fetch(request, env) {
    return handleRequest(request, env);
  },
};

export default worker;
