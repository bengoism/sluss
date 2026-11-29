import { describe, expect, test } from "bun:test";
import {
  decryptBytes,
  encodeBurnToken,
  encryptBytes,
} from "@sluss/crypto";
import { sha256Hex } from "../src/auth.ts";
import { handleRequest } from "../src/index.ts";
import { presignR2PutUrl } from "../src/sigv4.ts";
import { createTestEnv } from "./mock-env.ts";

const ORIGIN = "https://sluss.test";

async function createSampleDrop() {
  const plaintext = new TextEncoder().encode("secret drop content åäö");
  return encryptBytes(plaintext, {
    metadata: {
      name: "secret.txt",
      mime: "text/plain",
      createdAt: "2026-11-29T10:15:00Z",
    },
  });
}

async function uploadViaProxy(
  env: ReturnType<typeof createTestEnv>["env"],
  opts: {
    token?: string;
    ttlSeconds?: number;
    maxDownloads?: number;
    enc?: Awaited<ReturnType<typeof createSampleDrop>>;
  } = {},
) {
  const token = opts.token ?? "test-upload-token";
  const enc = opts.enc ?? (await createSampleDrop());

  const initRes = await handleRequest(
    new Request(`${ORIGIN}/v1/uploads`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        size: enc.ciphertext.byteLength,
        ttlSeconds: opts.ttlSeconds ?? 3600,
        ...(opts.maxDownloads !== undefined ? { maxDownloads: opts.maxDownloads } : {}),
        burnTokenHash: enc.burnTokenHash,
      }),
    }),
    env,
  );
  expect(initRes.status).toBe(201);
  const initData = (await initRes.json()) as {
    id: string;
    uploadUrl: string;
    uploadMode: string;
    commitUrl: string;
    urlBase: string;
    expiresAt: string;
  };
  expect(initData.uploadMode).toBe("proxy");

  const putRes = await handleRequest(
    new Request(initData.uploadUrl, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Length": String(enc.ciphertext.byteLength),
        "Content-Type": "application/octet-stream",
      },
      body: new Uint8Array(enc.ciphertext),
    }),
    env,
  );
  expect(putRes.status).toBe(200);

  const commitRes = await handleRequest(
    new Request(initData.commitUrl, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
    }),
    env,
  );
  expect(commitRes.status).toBe(200);

  return { initData, enc };
}

describe("worker auth & upload validation", () => {
  test("rejects anonymous uploads and invalid tokens", async () => {
    const { env } = createTestEnv();
    const enc = await createSampleDrop();

    const noAuth = await handleRequest(
      new Request(`${ORIGIN}/v1/uploads`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          size: enc.ciphertext.byteLength,
          burnTokenHash: enc.burnTokenHash,
        }),
      }),
      env,
    );
    expect(noAuth.status).toBe(401);

    const badAuth = await handleRequest(
      new Request(`${ORIGIN}/v1/uploads`, {
        method: "POST",
        headers: {
          Authorization: "Bearer wrong-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          size: enc.ciphertext.byteLength,
          burnTokenHash: enc.burnTokenHash,
        }),
      }),
      env,
    );
    expect(badAuth.status).toBe(401);
  });

  test("supports sha256:-prefixed hashed tokens in SLUSS_UPLOAD_TOKENS", async () => {
    const rawToken = "super-secret-production-token";
    const hashed = `sha256:${await sha256Hex(rawToken)}`;
    const { env } = createTestEnv({ SLUSS_UPLOAD_TOKENS: hashed });

    const { initData } = await uploadViaProxy(env, { token: rawToken });
    expect(initData.id).toMatch(/^[A-Za-z0-9_-]{16,64}$/);
  });

  test("validates size caps (>100 MiB) and TTL range (60..86400s)", async () => {
    const { env } = createTestEnv();
    const enc = await createSampleDrop();

    const tooBig = await handleRequest(
      new Request(`${ORIGIN}/v1/uploads`, {
        method: "POST",
        headers: {
          Authorization: "Bearer test-upload-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          size: 100 * 1024 * 1024 + 1,
          burnTokenHash: enc.burnTokenHash,
        }),
      }),
      env,
    );
    expect(tooBig.status).toBe(400);

    const ttlTooShort = await handleRequest(
      new Request(`${ORIGIN}/v1/uploads`, {
        method: "POST",
        headers: {
          Authorization: "Bearer test-upload-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          size: enc.ciphertext.byteLength,
          ttlSeconds: 30,
          burnTokenHash: enc.burnTokenHash,
        }),
      }),
      env,
    );
    expect(ttlTooShort.status).toBe(400);

    const ttlTooLong = await handleRequest(
      new Request(`${ORIGIN}/v1/uploads`, {
        method: "POST",
        headers: {
          Authorization: "Bearer test-upload-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          size: enc.ciphertext.byteLength,
          ttlSeconds: 86401,
          burnTokenHash: enc.burnTokenHash,
        }),
      }),
      env,
    );
    expect(ttlTooLong.status).toBe(400);
  });

  test("enforces exact Content-Length on proxy PUT and refuses commit without R2 blob", async () => {
    const { env } = createTestEnv();
    const enc = await createSampleDrop();

    const initRes = await handleRequest(
      new Request(`${ORIGIN}/v1/uploads`, {
        method: "POST",
        headers: {
          Authorization: "Bearer test-upload-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          size: enc.ciphertext.byteLength,
          burnTokenHash: enc.burnTokenHash,
        }),
      }),
      env,
    );
    const initData = (await initRes.json()) as {
      uploadUrl: string;
      commitUrl: string;
    };

    // Wrong Content-Length rejected
    const badPut = await handleRequest(
      new Request(initData.uploadUrl, {
        method: "PUT",
        headers: {
          Authorization: "Bearer test-upload-token",
          "Content-Length": String(enc.ciphertext.byteLength + 1),
        },
        body: new Uint8Array(enc.ciphertext),
      }),
      env,
    );
    expect(badPut.status).toBe(400);

    // Commit before blob exists fails
    const earlyCommit = await handleRequest(
      new Request(initData.commitUrl, {
        method: "POST",
        headers: { Authorization: "Bearer test-upload-token" },
      }),
      env,
    );
    expect(earlyCommit.status).toBe(400);
  });

  test("validates JSON null/array bodies return 400 instead of 500", async () => {
    const { env } = createTestEnv();
    for (const payload of ["null", "[]", '"str"', "123"]) {
      const res = await handleRequest(
        new Request(`${ORIGIN}/v1/uploads`, {
          method: "POST",
          headers: {
            Authorization: "Bearer test-upload-token",
            "Content-Type": "application/json",
          },
          body: payload,
        }),
        env,
      );
      expect(res.status).toBe(400);
    }
  });

  test("proxy PUT uses FixedLengthStream when available (Cloudflare workerd contract)", async () => {
    const { env } = createTestEnv();
    const enc = await createSampleDrop();

    let fixedLengthUsed = false;
    class MockFixedLengthStream extends TransformStream<Uint8Array, Uint8Array> {
      constructor(expectedLength: number) {
        let seen = 0;
        super({
          transform(chunk, controller) {
            seen += chunk.byteLength;
            if (seen > expectedLength) {
              controller.error(new TypeError("FixedLengthStream overflow"));
              return;
            }
            controller.enqueue(chunk);
          },
          flush(controller) {
            if (seen !== expectedLength) {
              controller.error(new TypeError("FixedLengthStream underflow"));
            }
          },
        });
        fixedLengthUsed = true;
      }
    }

    const g = globalThis as unknown as { FixedLengthStream?: unknown };
    const prev = g.FixedLengthStream;
    g.FixedLengthStream = MockFixedLengthStream;
    try {
      await uploadViaProxy(env, { enc });
      expect(fixedLengthUsed).toBe(true);
    } finally {
      if (prev === undefined) {
        delete g.FixedLengthStream;
      } else {
        g.FixedLengthStream = prev;
      }
    }
  });

  test("enforces per-token hourly rate limit", async () => {
    const { env } = createTestEnv({ RATE_LIMIT_UPLOADS_PER_HOUR: "2" });
    await uploadViaProxy(env);
    await uploadViaProxy(env);

    const enc = await createSampleDrop();
    const third = await handleRequest(
      new Request(`${ORIGIN}/v1/uploads`, {
        method: "POST",
        headers: {
          Authorization: "Bearer test-upload-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          size: enc.ciphertext.byteLength,
          burnTokenHash: enc.burnTokenHash,
        }),
      }),
      env,
    );
    expect(third.status).toBe(429);
  });
});

describe("worker download, headers, preview bots, maxDownloads, burn & alarm", () => {
  test("GET /v1/drops/:id returns strict security headers and valid ciphertext", async () => {
    const { env } = createTestEnv();
    const { initData, enc } = await uploadViaProxy(env);

    const res = await handleRequest(
      new Request(`${ORIGIN}/v1/drops/${initData.id}`, { method: "GET" }),
      env,
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toBe("application/octet-stream");
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(res.headers.get("Content-Disposition")).toContain("attachment");
    expect(res.headers.get("Cache-Control")).toBe("no-store");

    const bytes = new Uint8Array(await res.arrayBuffer());
    const dec = await decryptBytes(bytes, enc.masterKey);
    expect(new TextDecoder().decode(dec.plaintext)).toBe("secret drop content åäö");
  });

  test("HEAD and link-preview bots never count against maxDownloads", async () => {
    const { env } = createTestEnv();
    const { initData } = await uploadViaProxy(env, { maxDownloads: 1 });

    // HEAD should not consume the 1 allowed download
    const headRes = await handleRequest(
      new Request(`${ORIGIN}/v1/drops/${initData.id}`, { method: "HEAD" }),
      env,
    );
    expect(headRes.status).toBe(200);

    // Slackbot and WhatsApp preview bots should not consume the 1 allowed download
    // AND must never receive ciphertext bytes (prevents maxDownloads bypass via spoofed UA)
    for (const ua of [
      "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
      "WhatsApp/2.23.20.0 A",
      "TelegramBot (like TwitterBot)",
      "facebookexternalhit/1.1",
    ]) {
      const botRes = await handleRequest(
        new Request(`${ORIGIN}/v1/drops/${initData.id}`, {
          method: "GET",
          headers: { "User-Agent": ua },
        }),
        env,
      );
      expect(botRes.status).toBe(204);
      expect(botRes.headers.get("X-Sluss-Preview-Bot")).toBe("ignored");
      expect((await botRes.arrayBuffer()).byteLength).toBe(0);
    }

    // Real client GET succeeds and consumes the 1 download
    const real1 = await handleRequest(
      new Request(`${ORIGIN}/v1/drops/${initData.id}`, {
        method: "GET",
        headers: { "User-Agent": "sluss-cli/0.1.0" },
      }),
      env,
    );
    expect(real1.status).toBe(200);

    // Second real client GET is now rejected with 404
    const real2 = await handleRequest(
      new Request(`${ORIGIN}/v1/drops/${initData.id}`, {
        method: "GET",
        headers: { "User-Agent": "sluss-cli/0.1.0" },
      }),
      env,
    );
    expect(real2.status).toBe(404);
  });

  test("DELETE /v1/drops/:id verifies X-Sluss-Burn-Token and deletes R2 + DO immediately", async () => {
    const { env, bucket } = createTestEnv();
    const { initData, enc } = await uploadViaProxy(env);
    expect(bucket.objects.has(`drops/${initData.id}`)).toBe(true);

    // Wrong burn token rejected
    const wrongBurn = encodeBurnToken(new Uint8Array(32).fill(0x42));
    const badDel = await handleRequest(
      new Request(`${ORIGIN}/v1/drops/${initData.id}`, {
        method: "DELETE",
        headers: { "X-Sluss-Burn-Token": wrongBurn },
      }),
      env,
    );
    expect(badDel.status).toBe(403);
    expect(bucket.objects.has(`drops/${initData.id}`)).toBe(true);

    // Valid burn token deletes immediately
    const okDel = await handleRequest(
      new Request(`${ORIGIN}/v1/drops/${initData.id}`, {
        method: "DELETE",
        headers: { "X-Sluss-Burn-Token": encodeBurnToken(enc.burnToken) },
      }),
      env,
    );
    expect(okDel.status).toBe(200);
    expect(bucket.objects.has(`drops/${initData.id}`)).toBe(false);

    // Subsequent GET returns 404
    const afterDel = await handleRequest(
      new Request(`${ORIGIN}/v1/drops/${initData.id}`, { method: "GET" }),
      env,
    );
    expect(afterDel.status).toBe(404);
  });

  test("DELETE /v1/drops/:id allows uploader Bearer token and rejects different token", async () => {
    const { env, bucket } = createTestEnv({
      SLUSS_UPLOAD_TOKENS: "token-alice,token-bob",
    });
    const { initData } = await uploadViaProxy(env, { token: "token-alice" });

    // Bob cannot delete Alice's drop
    const bobDel = await handleRequest(
      new Request(`${ORIGIN}/v1/drops/${initData.id}`, {
        method: "DELETE",
        headers: { Authorization: "Bearer token-bob" },
      }),
      env,
    );
    expect(bobDel.status).toBe(403);
    expect(bucket.objects.has(`drops/${initData.id}`)).toBe(true);

    // Alice can delete her drop
    const aliceDel = await handleRequest(
      new Request(`${ORIGIN}/v1/drops/${initData.id}`, {
        method: "DELETE",
        headers: { Authorization: "Bearer token-alice" },
      }),
      env,
    );
    expect(aliceDel.status).toBe(200);
    expect(bucket.objects.has(`drops/${initData.id}`)).toBe(false);
  });

  test("DO alarm() purges R2 object and DO storage on TTL expiry", async () => {
    const { env, bucket, rooms, triggerAlarm } = createTestEnv();
    const { initData } = await uploadViaProxy(env, { ttlSeconds: 120 });

    const roomKey = `drop:${initData.id}`;
    const room = rooms.get(roomKey);
    expect(room).toBeDefined();
    expect(room!.storage.alarmTime).not.toBeNull();
    expect(bucket.objects.has(`drops/${initData.id}`)).toBe(true);

    await triggerAlarm(roomKey);

    expect(bucket.objects.has(`drops/${initData.id}`)).toBe(false);
    expect(room!.storage.data.size).toBe(0);

    const afterAlarm = await handleRequest(
      new Request(`${ORIGIN}/v1/drops/${initData.id}`, { method: "GET" }),
      env,
    );
    expect(afterAlarm.status).toBe(404);
  });
});

describe("worker presigned R2 SigV4 & WebCrypto viewer CSP", () => {
  test("returns presigned R2 PUT URL when R2 S3 credentials are configured", async () => {
    const { env } = createTestEnv({
      R2_ACCOUNT_ID: "acct1234567890",
      R2_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
      R2_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      R2_BUCKET_NAME: "sluss-drops",
    });
    const enc = await createSampleDrop();

    const initRes = await handleRequest(
      new Request(`${ORIGIN}/v1/uploads`, {
        method: "POST",
        headers: {
          Authorization: "Bearer test-upload-token",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          size: enc.ciphertext.byteLength,
          burnTokenHash: enc.burnTokenHash,
        }),
      }),
      env,
    );
    expect(initRes.status).toBe(201);
    const data = (await initRes.json()) as {
      id: string;
      uploadMode: string;
      uploadUrl: string;
    };
    expect(data.uploadMode).toBe("presigned");

    const parsed = new URL(data.uploadUrl);
    expect(parsed.host).toBe("acct1234567890.r2.cloudflarestorage.com");
    expect(parsed.pathname).toBe(`/sluss-drops/drops/${data.id}`);
    expect(parsed.searchParams.get("X-Amz-Algorithm")).toBe("AWS4-HMAC-SHA256");
    expect(parsed.searchParams.get("X-Amz-SignedHeaders")).toBe("content-length;host");
    expect(parsed.searchParams.get("X-Amz-Expires")).toBe("120");
    expect(parsed.searchParams.get("X-Amz-Signature")).toMatch(/^[0-9a-f]{64}$/);
  });

  test("presignR2PutUrl is deterministic for fixed timestamp", async () => {
    const fixedDate = new Date("2026-11-29T10:15:00Z");
    const url1 = await presignR2PutUrl({
      accountId: "acct1",
      accessKeyId: "key1",
      secretAccessKey: "secret1",
      bucketName: "sluss-drops",
      objectKey: "drops/abc123",
      contentLength: 1024,
      expiresSeconds: 120,
      now: fixedDate,
    });
    const url2 = await presignR2PutUrl({
      accountId: "acct1",
      accessKeyId: "key1",
      secretAccessKey: "secret1",
      bucketName: "sluss-drops",
      objectKey: "drops/abc123",
      contentLength: 1024,
      expiresSeconds: 120,
      now: fixedDate,
    });
    expect(url1).toBe(url2);
    expect(url1).toContain("X-Amz-Date=20261129T101500Z");
  });

  test("GET /:id serves minimal self-contained WebCrypto viewer with strict CSP", async () => {
    const { env } = createTestEnv();
    const res = await handleRequest(
      new Request(`${ORIGIN}/AbCdEfGh1234567890_-`, { method: "GET" }),
      env,
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toBe("text/html; charset=utf-8");
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(res.headers.get("X-Frame-Options")).toBe("DENY");
    expect(res.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(res.headers.get("Cache-Control")).toBe("no-store");

    const csp = res.headers.get("Content-Security-Policy") ?? "";
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("connect-src 'self'");
    expect(csp).toContain("img-src blob:");
    expect(csp).toContain("script-src 'sha256-");
    expect(csp).not.toContain("unsafe-inline");
    expect(csp).not.toContain("unsafe-eval");

    const html = await res.text();
    expect(html).toContain("crypto.subtle");
    expect(html).toContain("sluss-v1-meta");
    expect(html).toContain("X-Sluss-Burn-Token");
    expect(html).not.toContain("https://");
    // Ensure template literal escaping emits /[\\/]/ (splits both backslash and slash)
    expect(html).toContain("split(/[\\\\/]/)");

    // Verify CSP script-src sha256 hash matches exact inline <script> content
    const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(html);
    expect(scriptMatch).not.toBeNull();
    const scriptContent = scriptMatch![1]!;
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(scriptContent)),
    );
    const expectedHash = `'sha256-${Buffer.from(digest).toString("base64")}'`;
    expect(csp).toContain(`script-src ${expectedHash}`);
  });

  test("WebCrypto viewer inline script decrypts real sluss-v1 drop end-to-end", async () => {
    const { env } = createTestEnv();
    const { initData, enc } = await uploadViaProxy(env);

    const viewerRes = await handleRequest(
      new Request(`${ORIGIN}/${initData.id}`, { method: "GET" }),
      env,
    );
    const html = await viewerRes.text();
    const scriptContent = /<script>([\s\S]*?)<\/script>/.exec(html)![1]!;

    // Minimal DOM + browser global harness to execute the served inline viewer script
    const elements: Record<string, {
      textContent: string;
      className: string;
      href: string;
      download: string;
      disabled: boolean;
      classList: { add: (c: string) => void; remove: (c: string) => void; items: Set<string> };
      children: unknown[];
      appendChild: (el: unknown) => void;
      listeners: Record<string, Array<() => Promise<void> | void>>;
      addEventListener: (ev: string, fn: () => Promise<void> | void) => void;
    }> = {};
    for (const id of ["status", "card", "filename", "submeta", "preview", "download-btn", "burn-btn"]) {
      const items = new Set<string>(id === "card" || id === "preview" ? ["hidden"] : []);
      const listeners: Record<string, Array<() => Promise<void> | void>> = {};
      elements[id] = {
        textContent: "",
        className: "",
        href: "",
        download: "",
        disabled: false,
        classList: {
          items,
          add: (c) => items.add(c),
          remove: (c) => items.delete(c),
        },
        children: [],
        appendChild(el) {
          this.children.push(el);
        },
        listeners,
        addEventListener(ev, fn) {
          (listeners[ev] ??= []).push(fn);
        },
      };
    }

    let createdBlob: Blob | null = null;
    const mockUrl = {
      createObjectURL(blob: Blob) {
        createdBlob = blob;
        return "blob:mock-url";
      },
      revokeObjectURL() {},
    };
    const mockDocument = {
      getElementById: (id: string) => elements[id],
      createElement: (tag: string) => ({ tag, src: "", alt: "" }),
    };
    const mockWindow = {
      addEventListener() {},
    };
    const { encodeMasterKey } = await import("@sluss/crypto");
    const mockLocation = {
      pathname: `/${initData.id}`,
      hash: `#${encodeMasterKey(enc.masterKey)}`,
    };
    const mockFetch = (path: string, init?: RequestInit) => {
      return handleRequest(new Request(`${ORIGIN}${path}`, init), env);
    };

    const runner = new Function(
      "document",
      "window",
      "location",
      "fetch",
      "URL",
      "Blob",
      "crypto",
      scriptContent,
    );
    runner(mockDocument, mockWindow, mockLocation, mockFetch, mockUrl, Blob, crypto);

    // Wait briefly for async WebCrypto decryption inside viewer script to complete
    for (let i = 0; i < 50 && !createdBlob; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }

    expect(createdBlob).not.toBeNull();
    expect(elements.filename!.textContent).toBe("secret.txt");
    expect(elements.status!.textContent).toContain("Decrypted & verified locally");
    expect(await createdBlob!.text()).toBe("secret drop content åäö");

    // Click "Radera nu" button in viewer to verify burn-token DELETE works
    const clickHandlers = elements["burn-btn"]!.listeners.click ?? [];
    expect(clickHandlers).toHaveLength(1);
    await clickHandlers[0]!();
    expect(elements.status!.textContent).toContain("permanently deleted");

    const afterBurn = await handleRequest(
      new Request(`${ORIGIN}/v1/drops/${initData.id}`, { method: "GET" }),
      env,
    );
    expect(afterBurn.status).toBe(404);
  });
});
