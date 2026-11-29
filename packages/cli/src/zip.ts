import { constants as fsConstants } from "node:fs";
import { chmod, lstat, mkdir, open, rm } from "node:fs/promises";
import { dirname, resolve, sep } from "node:path";
import { createInflateRaw } from "node:zlib";

export const DEFAULT_MAX_EXTRACT_BYTES = 250 * 1024 * 1024; // 250 MiB
export const DEFAULT_MAX_EXTRACT_FILES = 1000;

export interface SafeExtractOptions {
  maxTotalBytes?: number;
  maxFiles?: number;
}

export interface SafeExtractResult {
  extractDir: string;
  files: string[];
  totalBytes: number;
}

export type ZipSecurityErrorCode =
  | "INVALID_ZIP"
  | "ZIP_SLIP"
  | "SYMLINK_REJECTED"
  | "ZIP_BOMB_SIZE"
  | "ZIP_BOMB_FILES"
  | "UNSUPPORTED_ZIP";

export class ZipSecurityError extends Error {
  readonly code: ZipSecurityErrorCode;

  constructor(code: ZipSecurityErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "ZipSecurityError";
    this.code = code;
  }
}

interface CentralDirEntry {
  rawName: string;
  normalizedRelPath: string;
  isDirectory: boolean;
  compressionMethod: number;
  crc32: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
  externalFileAttributes: number;
}

const EOCD_SIG = 0x06054b50;
const ZIP64_EOCD_LOCATOR_SIG = 0x07064b50;
const ZIP64_EOCD_SIG = 0x06064b50;
const CD_SIG = 0x02014b50;
const LOCAL_SIG = 0x04034b50;

const S_IFMT = 0o170000;
const S_IFLNK = 0o120000;
const S_IFREG = 0o100000;
const S_IFDIR = 0o040000;

const CONTROL_AND_BIDI_RE = /[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/;
const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

// Precompute standard IEEE 802.3 CRC-32 table
const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC32_TABLE[i] = c >>> 0;
}

function updateCrc32(crc: number, chunk: Uint8Array): number {
  let c = crc ^ 0xffffffff;
  for (let i = 0; i < chunk.byteLength; i++) {
    c = CRC32_TABLE[(c ^ chunk[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function validateAndNormalizeEntryPath(rawName: string): {
  normalizedRelPath: string;
  isDirectory: boolean;
} {
  if (rawName.length === 0) {
    throw new ZipSecurityError("ZIP_SLIP", "ZIP entry has empty filename");
  }
  if (CONTROL_AND_BIDI_RE.test(rawName)) {
    throw new ZipSecurityError("ZIP_SLIP", `ZIP entry contains forbidden control/bidi characters`);
  }
  if (rawName.includes("\\")) {
    throw new ZipSecurityError("ZIP_SLIP", `ZIP entry contains forbidden backslash: ${rawName}`);
  }
  if (rawName.startsWith("/") || /^[A-Za-z]:/.test(rawName)) {
    throw new ZipSecurityError("ZIP_SLIP", `ZIP entry uses absolute path: ${rawName}`);
  }

  const isDirectory = rawName.endsWith("/");
  const trimmed = isDirectory ? rawName.slice(0, -1) : rawName;
  if (trimmed.length === 0) {
    throw new ZipSecurityError("ZIP_SLIP", "ZIP entry resolves to root directory");
  }

  const parts = trimmed.split("/");
  for (const part of parts) {
    if (part === "" || part === "." || part === "..") {
      throw new ZipSecurityError(
        "ZIP_SLIP",
        `ZIP entry contains unsafe path segment ('${part}'): ${rawName}`,
      );
    }
  }

  return {
    normalizedRelPath: parts.join("/"),
    isDirectory,
  };
}

function assertNotSymlinkOrSpecial(entryName: string, externalFileAttributes: number): void {
  const unixMode = (externalFileAttributes >>> 16) & 0xffff;
  const fileType = unixMode & S_IFMT;
  if (fileType === 0) {
    // Non-Unix creator (e.g. DOS/FAT) — no Unix mode bits
    return;
  }
  if (fileType === S_IFLNK) {
    throw new ZipSecurityError(
      "SYMLINK_REJECTED",
      `ZIP entry is a symbolic link (rejected for security): ${entryName}`,
    );
  }
  if (fileType !== S_IFREG && fileType !== S_IFDIR) {
    throw new ZipSecurityError(
      "SYMLINK_REJECTED",
      `ZIP entry is a special file type (mode 0o${unixMode.toString(8)}): ${entryName}`,
    );
  }
}

async function readExactFromFile(
  fh: Awaited<ReturnType<typeof open>>,
  position: number,
  length: number,
): Promise<Uint8Array> {
  const buf = new Uint8Array(length);
  let total = 0;
  while (total < length) {
    const { bytesRead } = await fh.read(buf, total, length - total, position + total);
    if (bytesRead === 0) {
      throw new ZipSecurityError("INVALID_ZIP", "Unexpected EOF while reading ZIP archive");
    }
    total += bytesRead;
  }
  return buf;
}

async function parseCentralDirectory(
  fh: Awaited<ReturnType<typeof open>>,
  fileSize: number,
  maxFiles: number,
): Promise<CentralDirEntry[]> {
  if (fileSize < 22) {
    throw new ZipSecurityError("INVALID_ZIP", "File is too small to be a valid ZIP archive");
  }

  const tailLen = Math.min(fileSize, 65535 + 22);
  const tailOffset = fileSize - tailLen;
  const tail = await readExactFromFile(fh, tailOffset, tailLen);
  const tailView = new DataView(tail.buffer, tail.byteOffset, tail.byteLength);

  let eocdPosInTail = -1;
  for (let i = tail.byteLength - 22; i >= 0; i--) {
    if (tailView.getUint32(i, true) === EOCD_SIG) {
      const commentLen = tailView.getUint16(i + 20, true);
      if (i + 22 + commentLen === tail.byteLength) {
        eocdPosInTail = i;
        break;
      }
    }
  }

  if (eocdPosInTail < 0) {
    throw new ZipSecurityError("INVALID_ZIP", "End of Central Directory record not found");
  }

  const eocdAbsOffset = tailOffset + eocdPosInTail;
  const diskNum = tailView.getUint16(eocdPosInTail + 4, true);
  const cdDisk = tailView.getUint16(eocdPosInTail + 6, true);
  let totalEntries = tailView.getUint16(eocdPosInTail + 10, true);
  let cdSize = tailView.getUint32(eocdPosInTail + 12, true);
  let cdOffset = tailView.getUint32(eocdPosInTail + 16, true);

  if (diskNum !== 0 || cdDisk !== 0) {
    throw new ZipSecurityError("UNSUPPORTED_ZIP", "Multi-disk ZIP archives are not supported");
  }

  // Handle ZIP64 EOCD if present
  if (
    totalEntries === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff
  ) {
    if (eocdAbsOffset < 20) {
      throw new ZipSecurityError("INVALID_ZIP", "Invalid ZIP64 locator offset");
    }
    const loc = await readExactFromFile(fh, eocdAbsOffset - 20, 20);
    const locView = new DataView(loc.buffer, loc.byteOffset, loc.byteLength);
    if (locView.getUint32(0, true) !== ZIP64_EOCD_LOCATOR_SIG) {
      throw new ZipSecurityError("INVALID_ZIP", "Missing ZIP64 EOCD locator");
    }
    const zip64EocdOffset = Number(locView.getBigUint64(8, true));
    if (!Number.isSafeInteger(zip64EocdOffset) || zip64EocdOffset + 56 > fileSize) {
      throw new ZipSecurityError("INVALID_ZIP", "Invalid ZIP64 EOCD offset");
    }
    const z64 = await readExactFromFile(fh, zip64EocdOffset, 56);
    const z64View = new DataView(z64.buffer, z64.byteOffset, z64.byteLength);
    if (z64View.getUint32(0, true) !== ZIP64_EOCD_SIG) {
      throw new ZipSecurityError("INVALID_ZIP", "Invalid ZIP64 EOCD signature");
    }
    totalEntries = Number(z64View.getBigUint64(32, true));
    cdSize = Number(z64View.getBigUint64(40, true));
    cdOffset = Number(z64View.getBigUint64(48, true));
  }

  if (totalEntries > maxFiles) {
    throw new ZipSecurityError(
      "ZIP_BOMB_FILES",
      `ZIP archive contains ${totalEntries} entries, exceeding maximum of ${maxFiles}`,
    );
  }

  if (cdOffset < 0 || cdSize < 0 || cdOffset + cdSize > fileSize) {
    throw new ZipSecurityError("INVALID_ZIP", "Central directory bounds exceed file size");
  }
  // Sanity cap on central directory size (max 32 MiB)
  if (cdSize > 32 * 1024 * 1024) {
    throw new ZipSecurityError("ZIP_BOMB_SIZE", "ZIP central directory is abnormally large");
  }

  const cdBuf = await readExactFromFile(fh, cdOffset, cdSize);
  const cdView = new DataView(cdBuf.buffer, cdBuf.byteOffset, cdBuf.byteLength);
  const entries: CentralDirEntry[] = [];
  const seenPaths = new Set<string>();

  let pos = 0;
  for (let i = 0; i < totalEntries; i++) {
    if (pos + 46 > cdBuf.byteLength) {
      throw new ZipSecurityError("INVALID_ZIP", "Truncated Central Directory entry");
    }
    if (cdView.getUint32(pos, true) !== CD_SIG) {
      throw new ZipSecurityError("INVALID_ZIP", "Invalid Central Directory entry signature");
    }

    const flags = cdView.getUint16(pos + 8, true);
    if ((flags & 0x01) !== 0) {
      throw new ZipSecurityError(
        "UNSUPPORTED_ZIP",
        "Encrypted ZIP entries are not supported",
      );
    }

    const compressionMethod = cdView.getUint16(pos + 10, true);
    if (compressionMethod !== 0 && compressionMethod !== 8) {
      throw new ZipSecurityError(
        "UNSUPPORTED_ZIP",
        `Unsupported ZIP compression method: ${compressionMethod}`,
      );
    }

    const crc32 = cdView.getUint32(pos + 16, true);
    let compressedSize = cdView.getUint32(pos + 20, true);
    let uncompressedSize = cdView.getUint32(pos + 24, true);
    const nameLen = cdView.getUint16(pos + 28, true);
    const extraLen = cdView.getUint16(pos + 30, true);
    const commentLen = cdView.getUint16(pos + 32, true);
    const externalFileAttributes = cdView.getUint32(pos + 38, true);
    let localHeaderOffset = cdView.getUint32(pos + 42, true);

    const recordEnd = pos + 46 + nameLen + extraLen + commentLen;
    if (recordEnd > cdBuf.byteLength) {
      throw new ZipSecurityError("INVALID_ZIP", "Central Directory entry extends past CD end");
    }

    let rawName: string;
    try {
      rawName = utf8Decoder.decode(cdBuf.subarray(pos + 46, pos + 46 + nameLen));
    } catch (err) {
      throw new ZipSecurityError("INVALID_ZIP", "ZIP entry filename is not valid UTF-8", {
        cause: err,
      });
    }

    // Parse ZIP64 extra field if needed
    if (
      uncompressedSize === 0xffffffff ||
      compressedSize === 0xffffffff ||
      localHeaderOffset === 0xffffffff
    ) {
      let exPos = pos + 46 + nameLen;
      const exEnd = exPos + extraLen;
      while (exPos + 4 <= exEnd) {
        const headerId = cdView.getUint16(exPos, true);
        const dataSize = cdView.getUint16(exPos + 2, true);
        exPos += 4;
        if (exPos + dataSize > exEnd) break;
        if (headerId === 0x0001) {
          let fieldOff = exPos;
          if (uncompressedSize === 0xffffffff && fieldOff + 8 <= exPos + dataSize) {
            uncompressedSize = Number(cdView.getBigUint64(fieldOff, true));
            fieldOff += 8;
          }
          if (compressedSize === 0xffffffff && fieldOff + 8 <= exPos + dataSize) {
            compressedSize = Number(cdView.getBigUint64(fieldOff, true));
            fieldOff += 8;
          }
          if (localHeaderOffset === 0xffffffff && fieldOff + 8 <= exPos + dataSize) {
            localHeaderOffset = Number(cdView.getBigUint64(fieldOff, true));
            fieldOff += 8;
          }
          break;
        }
        exPos += dataSize;
      }
    }

    assertNotSymlinkOrSpecial(rawName, externalFileAttributes);
    const { normalizedRelPath, isDirectory } = validateAndNormalizeEntryPath(rawName);

    if (!isDirectory) {
      if (seenPaths.has(normalizedRelPath)) {
        throw new ZipSecurityError(
          "ZIP_SLIP",
          `Duplicate file path in ZIP archive: ${normalizedRelPath}`,
        );
      }
      seenPaths.add(normalizedRelPath);
    }

    entries.push({
      rawName,
      normalizedRelPath,
      isDirectory,
      compressionMethod,
      crc32,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
      externalFileAttributes,
    });

    pos = recordEnd;
  }

  return entries;
}

async function assertNoSymlinkAncestors(rootDir: string, targetPath: string): Promise<void> {
  const rel = targetPath.slice(rootDir.length + 1);
  const parts = rel.split(sep);
  let current = rootDir;
  for (let i = 0; i < parts.length - 1; i++) {
    current = resolve(current, parts[i]!);
    try {
      const st = await lstat(current);
      if (st.isSymbolicLink()) {
        throw new ZipSecurityError("SYMLINK_REJECTED", `Refusing to traverse symlink: ${current}`);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
        break;
      }
      throw err;
    }
  }
}

async function extractEntryData(
  fh: Awaited<ReturnType<typeof open>>,
  fileSize: number,
  entry: CentralDirEntry,
  destPath: string,
  budget: { remainingBytes: number; maxTotalBytes: number },
): Promise<number> {
  if (entry.localHeaderOffset + 30 > fileSize) {
    throw new ZipSecurityError("INVALID_ZIP", `Local header out of bounds for ${entry.rawName}`);
  }
  const lh = await readExactFromFile(fh, entry.localHeaderOffset, 30);
  const lhView = new DataView(lh.buffer, lh.byteOffset, lh.byteLength);
  if (lhView.getUint32(0, true) !== LOCAL_SIG) {
    throw new ZipSecurityError("INVALID_ZIP", `Invalid local file header for ${entry.rawName}`);
  }
  const lhFlags = lhView.getUint16(6, true);
  if ((lhFlags & 0x01) !== 0) {
    throw new ZipSecurityError("UNSUPPORTED_ZIP", "Encrypted ZIP entry rejected");
  }
  const lhMethod = lhView.getUint16(8, true);
  if (lhMethod !== entry.compressionMethod) {
    throw new ZipSecurityError(
      "INVALID_ZIP",
      `Compression method mismatch for ${entry.rawName}`,
    );
  }

  const lhNameLen = lhView.getUint16(26, true);
  const lhExtraLen = lhView.getUint16(28, true);
  const dataOffset = entry.localHeaderOffset + 30 + lhNameLen + lhExtraLen;
  if (dataOffset + entry.compressedSize > fileSize) {
    throw new ZipSecurityError("INVALID_ZIP", `Compressed data out of bounds for ${entry.rawName}`);
  }

  const openFlags =
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    fsConstants.O_WRONLY |
    (fsConstants.O_NOFOLLOW ?? 0);
  const outHandle = await open(destPath, openFlags, 0o600);

  let writtenBytes = 0;
  let crc = 0;

  try {
    if (entry.compressionMethod === 0) {
      // Stored (uncompressed)
      if (entry.compressedSize > budget.remainingBytes) {
        throw new ZipSecurityError(
          "ZIP_BOMB_SIZE",
          `ZIP extraction exceeded maximum allowed size (${budget.maxTotalBytes} bytes)`,
        );
      }
      const chunkBuf = new Uint8Array(65536);
      let remaining = entry.compressedSize;
      let offset = dataOffset;
      while (remaining > 0) {
        const toRead = Math.min(chunkBuf.byteLength, remaining);
        const { bytesRead } = await fh.read(chunkBuf, 0, toRead, offset);
        if (bytesRead === 0) {
          throw new ZipSecurityError("INVALID_ZIP", `Unexpected EOF reading ${entry.rawName}`);
        }
        const slice = chunkBuf.subarray(0, bytesRead);
        budget.remainingBytes -= bytesRead;
        if (budget.remainingBytes < 0) {
          throw new ZipSecurityError(
            "ZIP_BOMB_SIZE",
            `ZIP extraction exceeded maximum allowed size (${budget.maxTotalBytes} bytes)`,
          );
        }
        crc = updateCrc32(crc, slice);
        await outHandle.write(slice);
        writtenBytes += bytesRead;
        offset += bytesRead;
        remaining -= bytesRead;
      }
    } else {
      // Deflate (method 8) — stream through InflateRaw and meter ACTUAL decompressed bytes
      const inflate = createInflateRaw();
      const writeChunks = async (): Promise<void> => {
        for await (const rawChunk of inflate) {
          const chunk = rawChunk instanceof Uint8Array ? rawChunk : new Uint8Array(rawChunk);
          budget.remainingBytes -= chunk.byteLength;
          if (budget.remainingBytes < 0) {
            inflate.destroy();
            throw new ZipSecurityError(
              "ZIP_BOMB_SIZE",
              `ZIP extraction exceeded maximum allowed uncompressed size (${budget.maxTotalBytes} bytes)`,
            );
          }
          crc = updateCrc32(crc, chunk);
          await outHandle.write(chunk);
          writtenBytes += chunk.byteLength;
        }
      };

      const feedCompressed = async (): Promise<void> => {
        const readBuf = new Uint8Array(65536);
        let remaining = entry.compressedSize;
        let offset = dataOffset;
        while (remaining > 0) {
          if (inflate.destroyed) return;
          const toRead = Math.min(readBuf.byteLength, remaining);
          const { bytesRead } = await fh.read(readBuf, 0, toRead, offset);
          if (bytesRead === 0) {
            throw new ZipSecurityError("INVALID_ZIP", `Unexpected EOF reading ${entry.rawName}`);
          }
          const copy = new Uint8Array(bytesRead);
          copy.set(readBuf.subarray(0, bytesRead));
          const canContinue = inflate.write(copy);
          if (!canContinue && !inflate.destroyed) {
            await new Promise<void>((res, rej) => {
              const onDrain = () => {
                cleanup();
                res();
              };
              const onError = (err: Error) => {
                cleanup();
                rej(err);
              };
              const onClose = () => {
                cleanup();
                res();
              };
              const cleanup = () => {
                inflate.off("drain", onDrain);
                inflate.off("error", onError);
                inflate.off("close", onClose);
              };
              inflate.once("drain", onDrain);
              inflate.once("error", onError);
              inflate.once("close", onClose);
            });
          }
          offset += bytesRead;
          remaining -= bytesRead;
        }
        if (!inflate.destroyed) {
          inflate.end();
        }
      };

      const consumerPromise = writeChunks();
      // Attach a noop catch while feeder runs so an early ZIP_BOMB_SIZE rejection doesn't become unhandled
      consumerPromise.catch(() => {});
      try {
        await feedCompressed();
      } catch (err) {
        inflate.destroy(err instanceof Error ? err : new Error(String(err)));
        // Wait for consumer to settle, preferring ZipSecurityError if raised
        await consumerPromise.catch((consumerErr) => {
          if (consumerErr instanceof ZipSecurityError) throw consumerErr;
        });
        throw err;
      }
      await consumerPromise;
    }

    if (crc !== entry.crc32) {
      throw new ZipSecurityError(
        "INVALID_ZIP",
        `CRC-32 mismatch for ${entry.rawName} (expected ${entry.crc32.toString(16)}, got ${crc.toString(16)})`,
      );
    }

    return writtenBytes;
  } finally {
    await outHandle.close();
  }
}

/**
 * Safely extract a `.zip` archive into `extractDir` with strict protections against:
 * - Zip-slip (rejects `..`, absolute paths, backslashes, control chars, duplicate paths)
 * - Symlinks and special Unix file types
 * - Zip-bombs (enforces max file count and actual decompressed byte limit while streaming)
 *
 * Cleans up `extractDir` completely if any validation or extraction error occurs.
 */
export async function safeExtractZip(
  zipPath: string,
  extractDir: string,
  options: SafeExtractOptions = {},
): Promise<SafeExtractResult> {
  const maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_EXTRACT_BYTES;
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_EXTRACT_FILES;

  const zipPathAbs = resolve(zipPath);
  const extractDirAbs = resolve(extractDir);
  const extractDirPrefix = extractDirAbs.endsWith(sep) ? extractDirAbs : extractDirAbs + sep;
  const caseInsensitive = process.platform === "darwin" || process.platform === "win32";
  const cmpZip = caseInsensitive ? zipPathAbs.toLowerCase() : zipPathAbs;
  const cmpExtract = caseInsensitive ? extractDirAbs.toLowerCase() : extractDirAbs;
  const cmpPrefix = caseInsensitive ? extractDirPrefix.toLowerCase() : extractDirPrefix;
  if (cmpZip === cmpExtract || cmpZip.startsWith(cmpPrefix)) {
    throw new ZipSecurityError(
      "ZIP_SLIP",
      "Extraction directory cannot be the same as or contain the source ZIP file",
    );
  }
  await rm(extractDirAbs, { recursive: true, force: true });
  await mkdir(extractDirAbs, { recursive: true, mode: 0o700 });
  await chmod(extractDirAbs, 0o700).catch(() => {});

  const fh = await open(zipPath, "r");
  try {
    const stat = await fh.stat();
    const entries = await parseCentralDirectory(fh, stat.size, maxFiles);

    const budget = { remainingBytes: maxTotalBytes, maxTotalBytes };
    const extractedFiles: string[] = [];
    let totalBytes = 0;

    for (const entry of entries) {
      const targetPath = resolve(extractDirAbs, entry.normalizedRelPath);
      if (!targetPath.startsWith(extractDirAbs + sep)) {
        throw new ZipSecurityError(
          "ZIP_SLIP",
          `Resolved path escapes extraction directory: ${entry.rawName}`,
        );
      }

      if (entry.isDirectory) {
        await assertNoSymlinkAncestors(extractDirAbs, targetPath);
        await mkdir(targetPath, { recursive: true, mode: 0o700 });
        continue;
      }

      const parentDir = dirname(targetPath);
      if (parentDir !== extractDirAbs) {
        await assertNoSymlinkAncestors(extractDirAbs, targetPath);
        await mkdir(parentDir, { recursive: true, mode: 0o700 });
      }
      await assertNoSymlinkAncestors(extractDirAbs, targetPath);

      const bytes = await extractEntryData(fh, stat.size, entry, targetPath, budget);
      totalBytes += bytes;
      extractedFiles.push(targetPath);
    }

    return {
      extractDir: extractDirAbs,
      files: extractedFiles,
      totalBytes,
    };
  } catch (err) {
    // Clean up any partial extraction on error
    await rm(extractDirAbs, { recursive: true, force: true }).catch(() => {});
    throw err;
  } finally {
    await fh.close();
  }
}
