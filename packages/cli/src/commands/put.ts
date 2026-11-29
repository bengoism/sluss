import { stat } from "node:fs/promises";
import { basename } from "node:path";
import {
  calculateEncryptedSize,
  computeBurnTokenHash,
  DEFAULT_CHUNK_SIZE,
  deriveSubkeys,
  encodeMasterKey,
  encryptStream,
  generateMasterKey,
  generateSalt,
  type SlussMetadata,
} from "@sluss/crypto";
import { loadConfig, normalizeRelayUrl } from "../config.ts";
import { guessMimeType, parseTtlSeconds } from "../mime.ts";

const MAX_ENCRYPTED_BYTES = 100 * 1024 * 1024; // 100 MiB

export interface PutOptions {
  filePath: string;
  ttl?: string;
  burn?: boolean;
  maxDownloads?: number;
  json?: boolean;
  url?: string;
  token?: string;
}

interface UploadInitResponse {
  id: string;
  uploadUrl: string;
  uploadMode: "presigned" | "proxy";
  commitUrl: string;
  urlBase: string;
  expiresAt: string;
}

interface CommitResponse {
  id: string;
  urlBase: string;
  expiresAt: string;
  size: number;
}

async function copyToClipboardMac(text: string): Promise<boolean> {
  if (process.platform !== "darwin") return false;
  try {
    const proc = Bun.spawn(["pbcopy"], {
      stdin: new Response(text),
      stdout: "ignore",
      stderr: "ignore",
    });
    const code = await proc.exited;
    return code === 0;
  } catch {
    return false;
  }
}

export async function runPut(opts: PutOptions): Promise<void> {
  const config = await loadConfig();
  const relayUrl = opts.url ? normalizeRelayUrl(opts.url) : config.url;
  const token = opts.token?.trim() || config.token;

  if (!relayUrl) {
    throw new Error("Relay URL not configured. Run `sluss init` or pass --url.");
  }
  if (!token) {
    throw new Error("Upload token not configured. Run `sluss init` or pass --token.");
  }

  let maxDownloads = opts.maxDownloads;
  if (opts.burn) {
    if (maxDownloads !== undefined && maxDownloads !== 1) {
      throw new Error("Cannot combine --burn with --max-downloads != 1");
    }
    maxDownloads = 1;
  }
  if (maxDownloads !== undefined && (!Number.isInteger(maxDownloads) || maxDownloads < 1)) {
    throw new Error("--max-downloads must be a positive integer");
  }

  const ttlSeconds = opts.ttl ? parseTtlSeconds(opts.ttl) : 3600;

  const fileStat = await stat(opts.filePath);
  if (!fileStat.isFile()) {
    throw new Error(`Not a regular file: ${opts.filePath}`);
  }

  const metadata: SlussMetadata = {
    v: 1,
    name: basename(opts.filePath),
    mime: guessMimeType(opts.filePath),
    size: fileStat.size,
    createdAt: new Date().toISOString(),
  };

  const encryptedSize = calculateEncryptedSize(metadata, DEFAULT_CHUNK_SIZE);
  if (encryptedSize > MAX_ENCRYPTED_BYTES) {
    throw new Error(
      `Encrypted payload (${encryptedSize} bytes) exceeds 100 MiB relay limit`,
    );
  }

  const masterKey = generateMasterKey();
  const salt = generateSalt();
  const subkeys = await deriveSubkeys(masterKey, salt);
  const burnTokenHash = await computeBurnTokenHash(subkeys.burnToken);

  // 1. Initialize upload on relay
  const initRes = await fetch(`${relayUrl}/v1/uploads`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      size: encryptedSize,
      ttlSeconds,
      ...(maxDownloads !== undefined ? { maxDownloads } : {}),
      burnTokenHash,
    }),
  });

  if (!initRes.ok) {
    const errText = await initRes.text().catch(() => "");
    throw new Error(`Relay upload init failed (HTTP ${initRes.status}): ${errText}`);
  }

  const initData = (await initRes.json()) as UploadInitResponse;

  // 2. Stream-encrypt file and upload ciphertext directly with exact Content-Length
  const fileStream = Bun.file(opts.filePath).stream();
  const encrypted = await encryptStream(fileStream, {
    metadata,
    masterKey,
    salt,
    chunkSize: DEFAULT_CHUNK_SIZE,
  });

  const putHeaders: Record<string, string> = {
    "Content-Type": "application/octet-stream",
    "Content-Length": String(encryptedSize),
  };
  // Only attach Bearer auth when uploading through the relay proxy; NEVER send Bearer to R2 presigned URLs.
  if (initData.uploadMode === "proxy") {
    putHeaders.Authorization = `Bearer ${token}`;
  }

  const putRes = await fetch(initData.uploadUrl, {
    method: "PUT",
    headers: putHeaders,
    body: encrypted.stream,
  });

  if (!putRes.ok) {
    const errText = await putRes.text().catch(() => "");
    throw new Error(`Ciphertext upload failed (HTTP ${putRes.status}): ${errText}`);
  }

  // 3. Commit upload
  const commitRes = await fetch(initData.commitUrl, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
    },
  });

  if (!commitRes.ok) {
    const errText = await commitRes.text().catch(() => "");
    throw new Error(`Upload commit failed (HTTP ${commitRes.status}): ${errText}`);
  }

  const commitData = (await commitRes.json()) as CommitResponse;
  const dropUrl = `${commitData.urlBase}#${encodeMasterKey(masterKey)}`;

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          id: commitData.id,
          url: dropUrl,
          expiresAt: commitData.expiresAt,
          name: metadata.name,
          mime: metadata.mime,
          size: metadata.size,
          encryptedSize,
          maxDownloads: maxDownloads ?? null,
        },
        null,
        2,
      ),
    );
    return;
  }

  await copyToClipboardMac(dropUrl);
  console.log(dropUrl);
}
