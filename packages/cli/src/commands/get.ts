import { constants as fsConstants } from "node:fs";
import { chmod, lstat, mkdir, open, rename, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { bytesToHex, decryptStream, encodeBurnToken } from "@sluss/crypto";
import { formatBytes } from "../mime.ts";
import { sanitizeFilename } from "../sanitize.ts";
import { parseDropUrl } from "../url.ts";
import { safeExtractZip } from "../zip.ts";

export interface GetOptions {
  url: string;
  outDir?: string;
  burn?: boolean;
  noExtract?: boolean;
  json?: boolean;
}

/**
 * Create (if missing) and strictly verify a private directory (mode 0700):
 * - Rejects symlinks or non-directory paths.
 * - On POSIX, verifies ownership matches the current user UID.
 * - Fails closed if 0700 permissions cannot be enforced.
 */
async function ensurePrivateDir(dirPath: string): Promise<void> {
  try {
    await mkdir(dirPath, { mode: 0o700 });
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") {
      throw err;
    }
  }

  const st = await lstat(dirPath);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Refusing to use insecure non-directory or symlink path: ${dirPath}`);
  }
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
    throw new Error(
      `Refusing to use directory not owned by current user (uid ${st.uid}): ${dirPath}`,
    );
  }
  await chmod(dirPath, 0o700);
}

export async function runGet(opts: GetOptions): Promise<void> {
  const { origin, dropId, masterKey } = parseDropUrl(opts.url);

  let outDir: string;
  if (opts.outDir) {
    outDir = resolve(opts.outDir);
    await mkdir(outDir, { recursive: true, mode: 0o700 });
    const st = await lstat(outDir);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`Output path must be a real directory (not a symlink): ${outDir}`);
    }
  } else {
    const baseDir = "/tmp/sluss";
    await ensurePrivateDir(baseDir);
    outDir = join(baseDir, dropId);
    await ensurePrivateDir(outDir);
  }

  const downloadRes = await fetch(`${origin}/v1/drops/${encodeURIComponent(dropId)}`, {
    method: "GET",
    cache: "no-store",
    referrerPolicy: "no-referrer",
  });

  if (downloadRes.status === 404) {
    throw new Error(`Drop not found, already burned, or expired: ${dropId}`);
  }
  if (!downloadRes.ok) {
    const errText = await downloadRes.text().catch(() => "");
    throw new Error(`Relay returned HTTP ${downloadRes.status}: ${errText}`);
  }
  if (!downloadRes.body) {
    throw new Error("Relay returned an empty response body");
  }

  // Stream-decrypt into a temporary .part file; delete immediately on ANY auth/integrity/rename error
  const randHex = bytesToHex(crypto.getRandomValues(new Uint8Array(8)));
  const partPath = join(outDir, `.sluss-${randHex}.part`);
  const openFlags =
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    fsConstants.O_WRONLY |
    (fsConstants.O_NOFOLLOW ?? 0);

  let decrypted: Awaited<ReturnType<typeof decryptStream>> | null = null;
  let streamReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  let partHandle: Awaited<ReturnType<typeof open>> | null = null;
  let safeName = "";
  let finalPath = "";

  try {
    decrypted = await decryptStream(downloadRes.body, masterKey);
    partHandle = await open(partPath, openFlags, 0o600);

    streamReader = decrypted.stream.getReader();
    while (true) {
      const { done, value } = await streamReader.read();
      if (done) break;
      if (value.byteLength > 0) {
        await partHandle.write(value);
      }
    }
    streamReader.releaseLock();
    streamReader = null;
    await partHandle.close();
    partHandle = null;

    safeName = sanitizeFilename(decrypted.metadata.name);
    finalPath = join(outDir, safeName);
    await rename(partPath, finalPath);
    await chmod(finalPath, 0o600);
  } catch (err) {
    if (streamReader) {
      await streamReader.cancel().catch(() => {});
    } else if (decrypted) {
      await decrypted.stream.cancel().catch(() => {});
    }
    if (partHandle) {
      await partHandle.close().catch(() => {});
    }
    await rm(partPath, { force: true }).catch(() => {});
    throw err;
  }

  // Auto-extract .zip archives unless --no-extract is set
  let extractedDir: string | null = null;
  let extractedFiles: string[] = [];
  const isZip =
    safeName.toLowerCase().endsWith(".zip") ||
    decrypted.metadata.mime.toLowerCase() === "application/zip";

  if (isZip && !opts.noExtract) {
    const targetExtractDir =
      safeName.toLowerCase() === "extracted"
        ? join(outDir, "extracted-files")
        : join(outDir, "extracted");
    const extractResult = await safeExtractZip(finalPath, targetExtractDir);
    extractedDir = extractResult.extractDir;
    extractedFiles = extractResult.files;
  }

  // Burn ONLY after completely verified decryption, disk write, and extraction
  let burned = false;
  if (opts.burn) {
    const burnRes = await fetch(`${origin}/v1/drops/${encodeURIComponent(dropId)}`, {
      method: "DELETE",
      headers: {
        "X-Sluss-Burn-Token": encodeBurnToken(decrypted.burnToken),
      },
      cache: "no-store",
      referrerPolicy: "no-referrer",
    });
    if (burnRes.ok || burnRes.status === 404) {
      burned = true;
    } else {
      const errText = await burnRes.text().catch(() => "");
      throw new Error(
        `Decrypted successfully to ${finalPath}, but burn DELETE failed (HTTP ${burnRes.status}): ${errText}`,
      );
    }
  }

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          id: dropId,
          path: finalPath,
          name: safeName,
          originalName: decrypted.metadata.name,
          mime: decrypted.metadata.mime,
          size: decrypted.metadata.size,
          createdAt: decrypted.metadata.createdAt,
          extractedDir,
          extractedFiles,
          burned,
        },
        null,
        2,
      ),
    );
    return;
  }

  console.log(`File: ${finalPath}`);
  console.log(`MIME: ${decrypted.metadata.mime}`);
  console.log(`Size: ${formatBytes(decrypted.metadata.size)} (${decrypted.metadata.size} bytes)`);
  if (extractedDir) {
    console.log(`Extracted (${extractedFiles.length} files): ${extractedDir}`);
    for (const f of extractedFiles) {
      console.log(`  ${f}`);
    }
  }
  if (burned) {
    console.log("Burned: yes (deleted from relay)");
  }
}
