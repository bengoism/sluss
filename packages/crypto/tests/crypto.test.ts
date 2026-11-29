import { describe, expect, test } from "bun:test";
import {
  bytesToHex,
  calculateEncryptedSize,
  computeBurnTokenHash,
  decodeBase64Url,
  decodeMasterKey,
  decryptBytes,
  decryptStream,
  deriveSubkeys,
  encodeBase64Url,
  encodeMasterKey,
  encryptBytes,
  encryptStream,
  generateMasterKey,
  generateSalt,
  HEADER_BYTES,
  parseHeader,
  SlussCryptoError,
  type SlussMetadata,
} from "../src/index.ts";

function randomBytes(len: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = (i * 31 + 17) & 0xff;
  }
  return out;
}

function makeMeta(size: number, name = "test.bin"): SlussMetadata {
  return {
    v: 1,
    name,
    mime: "application/octet-stream",
    size,
    createdAt: "2026-11-29T10:15:00Z",
  };
}

describe("base64url & key encoding", () => {
  test("master key encodes to 43 unpadded base64url chars and round-trips", () => {
    const key = generateMasterKey();
    const encoded = encodeMasterKey(key);
    expect(encoded).toHaveLength(43);
    expect(encoded).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(decodeMasterKey(encoded)).toEqual(key);
  });

  test("rejects invalid base64url keys (padding, wrong length, bad chars, non-canonical bits)", () => {
    expect(() => decodeMasterKey("short")).toThrow(SlussCryptoError);
    expect(() => decodeMasterKey("A".repeat(42) + "=")).toThrow(SlussCryptoError);
    expect(() => decodeMasterKey("A".repeat(42) + "+")).toThrow(SlussCryptoError);
    expect(() => decodeMasterKey("A".repeat(42) + "/")).toThrow(SlussCryptoError);
    // Non-canonical trailing bits: 43rd char has 2 LSBs that must be 0 for 32 bytes
    expect(() => decodeMasterKey("A".repeat(42) + "B")).toThrow(SlussCryptoError);
    expect(() => decodeBase64Url("")).toThrow(SlussCryptoError);
    expect(encodeBase64Url(new Uint8Array([0xfb, 0xff, 0xfe]))).toBe("-__-");
  });
});

describe("sluss-v1 encrypt/decrypt round-trip", () => {
  test("0-byte file emits 1 empty chunk and round-trips", async () => {
    const plaintext = new Uint8Array(0);
    const enc = await encryptBytes(plaintext, {
      metadata: {
        name: "empty.txt",
        mime: "text/plain",
        createdAt: "2026-11-29T10:15:00Z",
      },
    });

    expect(enc.ciphertext.byteLength).toBe(calculateEncryptedSize(enc.metadata, enc.chunkSize));

    const dec = await decryptBytes(enc.ciphertext, enc.masterKey);
    expect(dec.plaintext.byteLength).toBe(0);
    expect(dec.metadata).toEqual(enc.metadata);
    expect(dec.burnTokenHash).toBe(enc.burnTokenHash);
  });

  test("exact chunk-size boundary (4096 bytes) emits 1 chunk", async () => {
    const plaintext = randomBytes(4096);
    const enc = await encryptBytes(plaintext, {
      chunkSize: 4096,
      metadata: {
        name: "exact.bin",
        mime: "application/octet-stream",
        createdAt: "2026-11-29T10:15:00Z",
      },
    });
    const header = parseHeader(enc.ciphertext);
    // 29 header + metaCipherLen + 4 len + (4096 + 16)
    expect(enc.ciphertext.byteLength).toBe(HEADER_BYTES + header.metaCipherLen + 4 + 4096 + 16);

    const dec = await decryptBytes(enc.ciphertext, enc.masterKey);
    expect(dec.plaintext).toEqual(plaintext);
  });

  test("multi-chunk streaming round-trip with irregular input chunk splits", async () => {
    const plaintext = randomBytes(20_000); // ~5 chunks at 4096
    const metadata = makeMeta(plaintext.byteLength, "skärmdump-åäö.png");

    // Feed plaintext in weird prime-sized slices (e.g. 733 bytes)
    const input = new ReadableStream<Uint8Array>({
      start(controller) {
        let offset = 0;
        while (offset < plaintext.byteLength) {
          const end = Math.min(offset + 733, plaintext.byteLength);
          controller.enqueue(plaintext.subarray(offset, end));
          offset = end;
        }
        controller.close();
      },
    });

    const enc = await encryptStream(input, {
      chunkSize: 4096,
      metadata,
    });

    // Re-slice encrypted stream into 509-byte slices to test streaming parser boundaries
    const encChunks: Uint8Array[] = [];
    let totalCipherLen = 0;
    const encReader = enc.stream.getReader();
    while (true) {
      const { done, value } = await encReader.read();
      if (done) break;
      encChunks.push(value);
      totalCipherLen += value.byteLength;
    }
    expect(totalCipherLen).toBe(enc.encryptedSize);

    const flatCipher = new Uint8Array(totalCipherLen);
    let pos = 0;
    for (const c of encChunks) {
      flatCipher.set(c, pos);
      pos += c.byteLength;
    }

    const slicedCipherStream = new ReadableStream<Uint8Array>({
      start(controller) {
        let offset = 0;
        while (offset < flatCipher.byteLength) {
          const end = Math.min(offset + 509, flatCipher.byteLength);
          controller.enqueue(flatCipher.subarray(offset, end));
          offset = end;
        }
        controller.close();
      },
    });

    const dec = await decryptStream(slicedCipherStream, enc.masterKey);
    expect(dec.metadata).toEqual(metadata);

    const out = new Uint8Array(dec.metadata.size);
    let outPos = 0;
    const decReader = dec.stream.getReader();
    while (true) {
      const { done, value } = await decReader.read();
      if (done) break;
      out.set(value, outPos);
      outPos += value.byteLength;
    }
    expect(outPos).toBe(plaintext.byteLength);
    expect(out).toEqual(plaintext);
  });

  test("burn token hash matches SHA256(burn_token)", async () => {
    const key = generateMasterKey();
    const salt = generateSalt();
    const subkeys = await deriveSubkeys(key, salt);
    const hash = await computeBurnTokenHash(subkeys.burnToken);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    const directDigest = await crypto.subtle.digest("SHA-256", new Uint8Array(subkeys.burnToken));
    expect(hash).toBe(bytesToHex(new Uint8Array(directDigest)));
  });
});

describe("sluss-v1 negative security tests", () => {
  async function makeThreeChunkEnvelope() {
    const plaintext = randomBytes(10_000); // 4096 + 4096 + 1808
    const enc = await encryptBytes(plaintext, {
      chunkSize: 4096,
      metadata: {
        name: "multi.bin",
        mime: "application/octet-stream",
        createdAt: "2026-11-29T10:15:00Z",
      },
    });
    return enc;
  }

  test("rejects wrong master key", async () => {
    const enc = await makeThreeChunkEnvelope();
    const wrongKey = generateMasterKey();
    await expect(decryptBytes(enc.ciphertext, wrongKey)).rejects.toThrow(SlussCryptoError);
  });

  test("rejects truncated stream (EOF after chunk 1 without is_final=1)", async () => {
    const enc = await makeThreeChunkEnvelope();
    const header = parseHeader(enc.ciphertext);
    const chunk1Start = HEADER_BYTES + header.metaCipherLen;
    const chunk1Len = new DataView(
      enc.ciphertext.buffer,
      enc.ciphertext.byteOffset + chunk1Start,
      4,
    ).getUint32(0, false);
    // Cut right after chunk 1 ends (valid chunk 1, but is_final was 0)
    const truncated = enc.ciphertext.slice(0, chunk1Start + 4 + chunk1Len);
    await expect(decryptBytes(truncated, enc.masterKey)).rejects.toThrow(SlussCryptoError);
  });

  test("rejects truncated stream with zero data chunks after metadata", async () => {
    const enc = await makeThreeChunkEnvelope();
    const header = parseHeader(enc.ciphertext);
    const onlyMeta = enc.ciphertext.slice(0, HEADER_BYTES + header.metaCipherLen);
    await expect(decryptBytes(onlyMeta, enc.masterKey)).rejects.toThrow(SlussCryptoError);
  });

  test("rejects truncated stream mid-chunk", async () => {
    const enc = await makeThreeChunkEnvelope();
    const midCut = enc.ciphertext.slice(0, enc.ciphertext.byteLength - 5);
    await expect(decryptBytes(midCut, enc.masterKey)).rejects.toThrow(SlussCryptoError);
  });

  test("rejects trailing bytes appended after is_final=1", async () => {
    const enc = await makeThreeChunkEnvelope();
    const withTrailing = new Uint8Array(enc.ciphertext.byteLength + 1);
    withTrailing.set(enc.ciphertext, 0);
    withTrailing[enc.ciphertext.byteLength] = 0x00;
    await expect(decryptBytes(withTrailing, enc.masterKey)).rejects.toThrow(SlussCryptoError);

    // Also test appending a whole fake chunk frame after is_final=1
    const withExtraFrame = new Uint8Array(enc.ciphertext.byteLength + 20);
    withExtraFrame.set(enc.ciphertext, 0);
    new DataView(withExtraFrame.buffer).setUint32(enc.ciphertext.byteLength, 16, false);
    await expect(decryptBytes(withExtraFrame, enc.masterKey)).rejects.toThrow(SlussCryptoError);
  });

  test("rejects swapped/reordered chunks", async () => {
    const enc = await makeThreeChunkEnvelope();
    const header = parseHeader(enc.ciphertext);
    const chunk1Start = HEADER_BYTES + header.metaCipherLen;
    const view = new DataView(enc.ciphertext.buffer, enc.ciphertext.byteOffset);
    const chunk1Len = view.getUint32(chunk1Start, false);
    const chunk2Start = chunk1Start + 4 + chunk1Len;
    const chunk2Len = view.getUint32(chunk2Start, false);
    const chunk3Start = chunk2Start + 4 + chunk2Len;

    const swapped = new Uint8Array(enc.ciphertext.byteLength);
    swapped.set(enc.ciphertext.subarray(0, chunk1Start), 0);
    // Place chunk 2 before chunk 1
    swapped.set(enc.ciphertext.subarray(chunk2Start, chunk3Start), chunk1Start);
    swapped.set(
      enc.ciphertext.subarray(chunk1Start, chunk2Start),
      chunk1Start + (chunk3Start - chunk2Start),
    );
    swapped.set(enc.ciphertext.subarray(chunk3Start), chunk3Start);

    await expect(decryptBytes(swapped, enc.masterKey)).rejects.toThrow(SlussCryptoError);
  });

  test("rejects modified header / AAD (chunk_size bit flip)", async () => {
    const enc = await makeThreeChunkEnvelope();
    const tampered = new Uint8Array(enc.ciphertext);
    // Flip a bit in chunk_size (offset 21..24) to another valid chunk size (4096 -> 8192)
    new DataView(tampered.buffer).setUint32(21, 8192, false);
    await expect(decryptBytes(tampered, enc.masterKey)).rejects.toThrow(SlussCryptoError);
  });

  test("rejects modified magic bytes", async () => {
    const enc = await makeThreeChunkEnvelope();
    const tampered = new Uint8Array(enc.ciphertext);
    tampered[4] = 0x32; // "SLUS2"
    await expect(decryptBytes(tampered, enc.masterKey)).rejects.toThrow(SlussCryptoError);
  });

  test("rejects modified salt in header", async () => {
    const enc = await makeThreeChunkEnvelope();
    const tampered = new Uint8Array(enc.ciphertext);
    tampered[5] = tampered[5]! ^ 0x01;
    await expect(decryptBytes(tampered, enc.masterKey)).rejects.toThrow(SlussCryptoError);
  });

  test("rejects bit flip in chunk ciphertext", async () => {
    const enc = await makeThreeChunkEnvelope();
    const tampered = new Uint8Array(enc.ciphertext);
    tampered[tampered.byteLength - 20] = tampered[tampered.byteLength - 20]! ^ 0x80;
    await expect(decryptBytes(tampered, enc.masterKey)).rejects.toThrow(SlussCryptoError);
  });

  test("rejects out-of-range chunk_size on encrypt and decrypt", async () => {
    await expect(
      encryptBytes(new Uint8Array(10), {
        chunkSize: 1024,
        metadata: {
          name: "a.bin",
          mime: "application/octet-stream",
          createdAt: "2026-11-29T10:15:00Z",
        },
      }),
    ).rejects.toThrow(SlussCryptoError);

    await expect(
      encryptBytes(new Uint8Array(10), {
        chunkSize: 8 * 1024 * 1024,
        metadata: {
          name: "a.bin",
          mime: "application/octet-stream",
          createdAt: "2026-11-29T10:15:00Z",
        },
      }),
    ).rejects.toThrow(SlussCryptoError);
  });

  test("cancels upstream ReadableStream cleanly on mid-stream chunk AUTH_FAILED", async () => {
    const enc = await makeThreeChunkEnvelope();
    const tampered = new Uint8Array(enc.ciphertext);
    const header = parseHeader(tampered);
    const chunk1Start = HEADER_BYTES + header.metaCipherLen;
    // Corrupt chunk 1 ciphertext
    tampered[chunk1Start + 8] = tampered[chunk1Start + 8]! ^ 0xff;

    let cancelled = false;
    let offset = 0;
    const input = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (offset >= tampered.byteLength) {
          controller.close();
          return;
        }
        const end = Math.min(offset + 256, tampered.byteLength);
        controller.enqueue(tampered.subarray(offset, end));
        offset = end;
      },
      cancel() {
        cancelled = true;
      },
    });

    const dec = await decryptStream(input, enc.masterKey);
    const reader = dec.stream.getReader();
    await expect(reader.read()).rejects.toThrow(SlussCryptoError);
    expect(cancelled).toBe(true);
  });

  test("rejects non-final 0-byte chunk instead of hanging", async () => {
    const key = generateMasterKey();
    const salt = generateSalt();
    const enc = await encryptBytes(new Uint8Array(0), {
      masterKey: key,
      salt,
      chunkSize: 4096,
      metadata: {
        name: "empty.txt",
        mime: "text/plain",
        createdAt: "2026-11-29T10:15:00Z",
      },
    });

    // Craft stream where chunk 1 has chunkCipherLen = 16 (0 plaintext bytes) followed by extra bytes
    const withExtra = new Uint8Array(enc.ciphertext.byteLength + 20);
    withExtra.set(enc.ciphertext, 0);
    new DataView(withExtra.buffer).setUint32(enc.ciphertext.byteLength, 16, false);

    let caught: unknown;
    try {
      await decryptBytes(withExtra, key);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(SlussCryptoError);
    expect((caught as SlussCryptoError).code).toBe("INVALID_CHUNK");
  });
});
