import { afterEach, describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";
import { safeExtractZip, ZipSecurityError } from "../src/zip.ts";

interface ZipEntryInput {
  name: string;
  data: Uint8Array;
  compress?: boolean;
  unixMode?: number;
  /** Optional override to simulate lying uncompressed size in header (zip-bomb). */
  fakeUncompressedSize?: number;
}

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[i] = c >>> 0;
}

function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < data.byteLength; i++) {
    c = CRC_TABLE[(c ^ data[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function createTestZip(entries: ZipEntryInput[]): Uint8Array {
  const enc = new TextEncoder();
  const localParts: Uint8Array[] = [];
  const cdParts: Uint8Array[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = enc.encode(entry.name);
    const method = entry.compress ? 8 : 0;
    const payload = entry.compress ? new Uint8Array(deflateRawSync(entry.data)) : entry.data;
    const crc = crc32(entry.data);
    const uncompSize = entry.fakeUncompressedSize ?? entry.data.byteLength;
    const compSize = payload.byteLength;
    const extAttr = entry.unixMode !== undefined ? (entry.unixMode & 0xffff) << 16 : 0;

    // Local file header (30 bytes + name)
    const lh = new Uint8Array(30 + nameBytes.byteLength);
    const lhv = new DataView(lh.buffer);
    lhv.setUint32(0, 0x04034b50, true);
    lhv.setUint16(4, 20, true);
    lhv.setUint16(6, 0x0800, true); // UTF-8
    lhv.setUint16(8, method, true);
    lhv.setUint32(14, crc, true);
    lhv.setUint32(18, compSize, true);
    lhv.setUint32(22, uncompSize, true);
    lhv.setUint16(26, nameBytes.byteLength, true);
    lhv.setUint16(28, 0, true);
    lh.set(nameBytes, 30);

    localParts.push(lh, payload);

    // Central directory entry (46 bytes + name)
    const cd = new Uint8Array(46 + nameBytes.byteLength);
    const cdv = new DataView(cd.buffer);
    cdv.setUint32(0, 0x02014b50, true);
    cdv.setUint16(4, (3 << 8) | 20, true); // Unix
    cdv.setUint16(6, 20, true);
    cdv.setUint16(8, 0x0800, true); // UTF-8
    cdv.setUint16(10, method, true);
    cdv.setUint32(16, crc, true);
    cdv.setUint32(20, compSize, true);
    cdv.setUint32(24, uncompSize, true);
    cdv.setUint16(28, nameBytes.byteLength, true);
    cdv.setUint32(38, extAttr, true);
    cdv.setUint32(42, offset, true);
    cd.set(nameBytes, 46);

    cdParts.push(cd);
    offset += lh.byteLength + payload.byteLength;
  }

  const cdOffset = offset;
  const cdSize = cdParts.reduce((s, p) => s + p.byteLength, 0);

  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, cdOffset, true);

  const allParts = [...localParts, ...cdParts, eocd];
  const totalLen = allParts.reduce((s, p) => s + p.byteLength, 0);
  const out = new Uint8Array(totalLen);
  let pos = 0;
  for (const part of allParts) {
    out.set(part, pos);
    pos += part.byteLength;
  }
  return out;
}

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const d = await mkdtemp(join(tmpdir(), "sluss-zip-test-"));
  tempDirs.push(d);
  return d;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    await rm(d, { recursive: true, force: true });
  }
});

describe("safeExtractZip", () => {
  test("extracts valid stored + deflated nested archive including Swedish UTF-8 names", async () => {
    const dir = await makeTempDir();
    const zipPath = join(dir, "valid.zip");
    const extractDir = join(dir, "extracted");

    const zipBytes = createTestZip([
      {
        name: "docs/",
        data: new Uint8Array(0),
        unixMode: 0o040755,
      },
      {
        name: "docs/anteckning-åäö.txt",
        data: new TextEncoder().encode("Hej världen från sluss!\n"),
        compress: true,
        unixMode: 0o100644,
      },
      {
        name: "raw.bin",
        data: new Uint8Array([1, 2, 3, 4, 5]),
        compress: false,
        unixMode: 0o100644,
      },
    ]);
    await writeFile(zipPath, zipBytes);

    const res = await safeExtractZip(zipPath, extractDir);
    expect(res.files).toHaveLength(2);
    expect(await readFile(join(extractDir, "docs/anteckning-åäö.txt"), "utf8")).toBe(
      "Hej världen från sluss!\n",
    );
    expect(new Uint8Array(await readFile(join(extractDir, "raw.bin")))).toEqual(
      new Uint8Array([1, 2, 3, 4, 5]),
    );
  });

  test("rejects zip-slip with '../' traversal and leaves no files behind", async () => {
    const dir = await makeTempDir();
    const zipPath = join(dir, "slip.zip");
    const extractDir = join(dir, "extracted");

    const zipBytes = createTestZip([
      {
        name: "../escaped.txt",
        data: new TextEncoder().encode("pwned"),
        compress: true,
      },
    ]);
    await writeFile(zipPath, zipBytes);

    let caught: unknown;
    try {
      await safeExtractZip(zipPath, extractDir);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ZipSecurityError);
    expect((caught as ZipSecurityError).code).toBe("ZIP_SLIP");
    expect(existsSync(join(dir, "escaped.txt"))).toBe(false);
    expect(existsSync(extractDir)).toBe(false);
  });

  test("rejects zip-slip with nested 'a/../../evil.txt' and absolute '/etc/passwd'", async () => {
    const dir = await makeTempDir();
    const extractDir = join(dir, "extracted");

    const nestedZip = join(dir, "nested.zip");
    await writeFile(
      nestedZip,
      createTestZip([{ name: "a/../../evil.txt", data: new Uint8Array([1]) }]),
    );
    await expect(safeExtractZip(nestedZip, extractDir)).rejects.toThrow(ZipSecurityError);

    const absZip = join(dir, "abs.zip");
    await writeFile(
      absZip,
      createTestZip([{ name: "/etc/passwd", data: new Uint8Array([1]) }]),
    );
    await expect(safeExtractZip(absZip, extractDir)).rejects.toThrow(ZipSecurityError);
  });

  test("rejects symlink entries inside ZIP archive", async () => {
    const dir = await makeTempDir();
    const zipPath = join(dir, "symlink.zip");
    const extractDir = join(dir, "extracted");

    const zipBytes = createTestZip([
      {
        name: "link-to-secret",
        data: new TextEncoder().encode("/etc/passwd"),
        unixMode: 0o120777, // S_IFLNK
      },
    ]);
    await writeFile(zipPath, zipBytes);

    let caught: unknown;
    try {
      await safeExtractZip(zipPath, extractDir);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ZipSecurityError);
    expect((caught as ZipSecurityError).code).toBe("SYMLINK_REJECTED");
    expect(existsSync(extractDir)).toBe(false);
  });

  test("rejects zip-bomb exceeding uncompressed byte cap even when header lies about size", async () => {
    const dir = await makeTempDir();
    const zipPath = join(dir, "bomb.zip");
    const extractDir = join(dir, "extracted");

    // 2 MiB of zeros compresses to ~2 KiB, and we lie in the header claiming 100 bytes!
    const twoMiB = new Uint8Array(2 * 1024 * 1024);
    const zipBytes = createTestZip([
      {
        name: "zeros.bin",
        data: twoMiB,
        compress: true,
        fakeUncompressedSize: 100,
      },
    ]);
    await writeFile(zipPath, zipBytes);

    let caught: unknown;
    try {
      await safeExtractZip(zipPath, extractDir, { maxTotalBytes: 512 * 1024 });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ZipSecurityError);
    expect((caught as ZipSecurityError).code).toBe("ZIP_BOMB_SIZE");
    expect(existsSync(extractDir)).toBe(false);
  });

  test("rejects zip-bomb exceeding max file count (1,000 files)", async () => {
    const dir = await makeTempDir();
    const zipPath = join(dir, "many.zip");
    const extractDir = join(dir, "extracted");

    const entries: ZipEntryInput[] = [];
    for (let i = 0; i < 1001; i++) {
      entries.push({
        name: `f${i}.txt`,
        data: new Uint8Array([0x61]),
      });
    }
    await writeFile(zipPath, createTestZip(entries));

    let caught: unknown;
    try {
      await safeExtractZip(zipPath, extractDir);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ZipSecurityError);
    expect((caught as ZipSecurityError).code).toBe("ZIP_BOMB_FILES");
  });

  test("refuses to extract into the same path as the source ZIP (prevents self-deletion)", async () => {
    const dir = await makeTempDir();
    const zipPath = join(dir, "extracted");
    await writeFile(
      zipPath,
      createTestZip([{ name: "hello.txt", data: new TextEncoder().encode("hi") }]),
    );

    await expect(safeExtractZip(zipPath, zipPath)).rejects.toThrow(ZipSecurityError);
    expect(existsSync(zipPath)).toBe(true);
  });
});
