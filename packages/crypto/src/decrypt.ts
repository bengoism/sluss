import {
  GCM_TAG_BYTES,
  HEADER_BYTES,
  SlussCryptoError,
  type SlussHeader,
  type SlussMetadata,
  toBufferSource,
} from "./constants.ts";
import { deserializeMetadata, parseHeader } from "./format.ts";
import {
  buildChunkAad,
  buildNonce,
  computeBurnTokenHash,
  deriveSubkeys,
} from "./keys.ts";

export interface DecryptStreamResult {
  metadata: SlussMetadata;
  header: SlussHeader;
  burnToken: Uint8Array;
  burnTokenHash: string;
  stream: ReadableStream<Uint8Array>;
}

export interface DecryptBytesResult {
  metadata: SlussMetadata;
  header: SlussHeader;
  burnToken: Uint8Array;
  burnTokenHash: string;
  plaintext: Uint8Array;
}

class BufferedByteReader {
  private readonly nextChunk: () => Promise<IteratorResult<Uint8Array>>;
  private readonly cancelSource: () => Promise<void>;
  private chunks: Uint8Array[] = [];
  private headOffset = 0;
  private bufferedLength = 0;
  private eof = false;

  constructor(input: ReadableStream<Uint8Array> | AsyncIterable<Uint8Array>) {
    if (input instanceof ReadableStream) {
      const reader = input.getReader();
      this.nextChunk = async () => {
        const res = await reader.read();
        if (res.done) return { done: true, value: undefined };
        return { done: false, value: res.value };
      };
      this.cancelSource = async () => {
        try {
          await reader.cancel();
        } catch {
          // ignore
        }
      };
    } else {
      const iter = input[Symbol.asyncIterator]();
      this.nextChunk = () => iter.next();
      this.cancelSource = async () => {
        if (iter.return) {
          try {
            await iter.return();
          } catch {
            // ignore
          }
        }
      };
    }
  }

  private async fillTo(targetBytes: number): Promise<void> {
    while (!this.eof && this.bufferedLength < targetBytes) {
      const res = await this.nextChunk();
      if (res.done) {
        this.eof = true;
        break;
      }
      if (res.value.byteLength > 0) {
        this.chunks.push(res.value);
        this.bufferedLength += res.value.byteLength;
      }
    }
  }

  async readUpTo(count: number): Promise<Uint8Array<ArrayBuffer>> {
    await this.fillTo(count);
    const toRead = Math.min(count, this.bufferedLength);
    const out = new Uint8Array(toRead);
    let offset = 0;
    while (offset < toRead) {
      const head = this.chunks[0]!;
      const available = head.byteLength - this.headOffset;
      const take = Math.min(available, toRead - offset);
      out.set(head.subarray(this.headOffset, this.headOffset + take), offset);
      offset += take;
      this.headOffset += take;
      this.bufferedLength -= take;
      if (this.headOffset === head.byteLength) {
        this.chunks.shift();
        this.headOffset = 0;
      }
    }
    return out;
  }

  async readExact(count: number, label: string): Promise<Uint8Array<ArrayBuffer>> {
    const bytes = await this.readUpTo(count);
    if (bytes.byteLength < count) {
      throw new SlussCryptoError(
        "TRUNCATED",
        `Unexpected EOF while reading ${label}: expected ${count} bytes, got ${bytes.byteLength}`,
      );
    }
    return bytes;
  }

  async hasMoreBytes(): Promise<boolean> {
    await this.fillTo(1);
    return this.bufferedLength > 0;
  }

  async cancel(): Promise<void> {
    await this.cancelSource();
  }
}

/**
 * Decrypt a sluss-v1 ciphertext stream chunk-by-chunk.
 *
 * Security invariants enforced:
 * - Header & metadata are authenticated before returning.
 * - Every data chunk is authenticated with AAD = u64_be(i) || u8(is_final).
 * - Decryption fails on truncation (EOF without is_final=1), trailing bytes after is_final=1,
 *   chunk reordering, modified header/AAD, wrong key, or plaintext size mismatch.
 */
export async function decryptStream(
  input: ReadableStream<Uint8Array> | AsyncIterable<Uint8Array>,
  masterKey: Uint8Array,
): Promise<DecryptStreamResult> {
  const reader = new BufferedByteReader(input);

  let header: SlussHeader;
  let metadata: SlussMetadata;
  let subkeys: Awaited<ReturnType<typeof deriveSubkeys>>;
  let burnTokenHash: string;

  try {
    const headerBytes = await reader.readExact(HEADER_BYTES, "header");
    header = parseHeader(headerBytes);

    subkeys = await deriveSubkeys(masterKey, header.salt);
    burnTokenHash = await computeBurnTokenHash(subkeys.burnToken);

    const metaCiphertext = await reader.readExact(header.metaCipherLen, "metadata");
    const metaNonce = buildNonce(subkeys.noncePrefix, 0n);

    let metaPlaintextBuf: ArrayBuffer;
    try {
      metaPlaintextBuf = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: metaNonce,
          additionalData: toBufferSource(header.rawHeader),
          tagLength: 128,
        },
        subkeys.metaKey,
        metaCiphertext,
      );
    } catch (err) {
      throw new SlussCryptoError(
        "AUTH_FAILED",
        "Failed to decrypt/authenticate sluss-v1 metadata (wrong key or tampered header)",
        { cause: err },
      );
    }

    metadata = deserializeMetadata(new Uint8Array(metaPlaintextBuf));
  } catch (err) {
    await reader.cancel();
    throw err;
  }

  let chunkIndex = 1n;
  let seenFinal = false;
  let totalPlaintextBytes = 0;

  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (seenFinal) {
        controller.close();
        return;
      }

      try {
        const lenBytes = await reader.readUpTo(4);
        if (lenBytes.byteLength === 0) {
          throw new SlussCryptoError(
            "TRUNCATED",
            "Unexpected EOF before receiving any chunk with is_final=1",
          );
        }
        if (lenBytes.byteLength < 4) {
          throw new SlussCryptoError(
            "TRUNCATED",
            `Truncated chunk length prefix at chunk ${chunkIndex}`,
          );
        }

        const chunkCipherLen = new DataView(lenBytes.buffer).getUint32(0, false);
        const maxChunkCipherLen = header.chunkSize + GCM_TAG_BYTES;
        if (chunkCipherLen < GCM_TAG_BYTES || chunkCipherLen > maxChunkCipherLen) {
          throw new SlussCryptoError(
            "INVALID_CHUNK",
            `Invalid chunk_cipher_len ${chunkCipherLen} at chunk ${chunkIndex} (allowed ${GCM_TAG_BYTES}..${maxChunkCipherLen})`,
          );
        }

        const chunkCiphertext = await reader.readExact(chunkCipherLen, `chunk ${chunkIndex}`);
        const hasMore = await reader.hasMoreBytes();
        const isFinal = !hasMore;

        if (!isFinal && chunkCipherLen === GCM_TAG_BYTES) {
          throw new SlussCryptoError(
            "INVALID_CHUNK",
            `Non-final chunk ${chunkIndex} must not be empty`,
          );
        }

        const nonce = buildNonce(subkeys.noncePrefix, chunkIndex);
        const aad = buildChunkAad(chunkIndex, isFinal);

        let plainBuf: ArrayBuffer;
        try {
          plainBuf = await crypto.subtle.decrypt(
            {
              name: "AES-GCM",
              iv: nonce,
              additionalData: aad,
              tagLength: 128,
            },
            subkeys.dataKey,
            chunkCiphertext,
          );
        } catch (err) {
          if (hasMore) {
            throw new SlussCryptoError(
              "AUTH_FAILED",
              `Chunk ${chunkIndex} authentication failed (tampered, reordered, or trailing bytes after final chunk)`,
              { cause: err },
            );
          }
          throw new SlussCryptoError(
            "AUTH_FAILED",
            `Final chunk ${chunkIndex} authentication failed (tampered or truncated stream)`,
            { cause: err },
          );
        }

        const plainBytes = new Uint8Array(plainBuf);
        totalPlaintextBytes += plainBytes.byteLength;
        if (totalPlaintextBytes > metadata.size) {
          throw new SlussCryptoError(
            "SIZE_MISMATCH",
            `Decrypted size (${totalPlaintextBytes}) exceeded metadata.size (${metadata.size})`,
          );
        }

        chunkIndex += 1n;

        if (plainBytes.byteLength > 0) {
          controller.enqueue(plainBytes);
        }

        if (isFinal) {
          seenFinal = true;
          if (totalPlaintextBytes !== metadata.size) {
            throw new SlussCryptoError(
              "SIZE_MISMATCH",
              `Decrypted size (${totalPlaintextBytes}) does not match metadata.size (${metadata.size})`,
            );
          }
          controller.close();
        }
      } catch (err) {
        await reader.cancel();
        throw err;
      }
    },
    async cancel() {
      await reader.cancel();
    },
  });

  return {
    metadata,
    header,
    burnToken: subkeys.burnToken,
    burnTokenHash,
    stream,
  };
}

/**
 * Decrypt an in-memory sluss-v1 envelope completely and verify all chunks before returning plaintext.
 */
export async function decryptBytes(
  ciphertext: Uint8Array,
  masterKey: Uint8Array,
): Promise<DecryptBytesResult> {
  const input = new ReadableStream<Uint8Array>({
    start(controller) {
      if (ciphertext.byteLength > 0) {
        controller.enqueue(ciphertext);
      }
      controller.close();
    },
  });

  const result = await decryptStream(input, masterKey);
  const out = new Uint8Array(result.metadata.size);
  let offset = 0;
  const reader = result.stream.getReader();
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    out.set(value, offset);
    offset += value.byteLength;
  }

  return {
    metadata: result.metadata,
    header: result.header,
    burnToken: result.burnToken,
    burnTokenHash: result.burnTokenHash,
    plaintext: out.subarray(0, offset),
  };
}
