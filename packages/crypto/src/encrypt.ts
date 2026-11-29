import {
  DEFAULT_CHUNK_SIZE,
  GCM_TAG_BYTES,
  SlussCryptoError,
  type SlussMetadata,
  toBufferSource,
} from "./constants.ts";
import {
  calculateEncryptedSize,
  encodeHeader,
  serializeMetadata,
  validateChunkSize,
  validateMetadata,
} from "./format.ts";
import {
  buildChunkAad,
  buildNonce,
  computeBurnTokenHash,
  deriveSubkeys,
  generateMasterKey,
  generateSalt,
} from "./keys.ts";

export interface EncryptOptions {
  /** Plaintext file metadata (name, mime, size, createdAt). */
  metadata: Omit<SlussMetadata, "v"> & { v?: 1 };
  /** Master key (32 bytes). Generated randomly if omitted. */
  masterKey?: Uint8Array;
  /** Salt (16 bytes). Generated randomly if omitted (pass explicitly for deterministic vectors). */
  salt?: Uint8Array;
  /** Chunk plaintext size in bytes (4096..4194304, default 1 MiB). */
  chunkSize?: number;
}

export interface EncryptStreamResult {
  stream: ReadableStream<Uint8Array>;
  masterKey: Uint8Array;
  salt: Uint8Array;
  burnToken: Uint8Array;
  burnTokenHash: string;
  encryptedSize: number;
  metadata: SlussMetadata;
  chunkSize: number;
}

export interface EncryptBytesResult {
  ciphertext: Uint8Array;
  masterKey: Uint8Array;
  salt: Uint8Array;
  burnToken: Uint8Array;
  burnTokenHash: string;
  metadata: SlussMetadata;
  chunkSize: number;
}

function toAsyncIterator(
  input: ReadableStream<Uint8Array> | AsyncIterable<Uint8Array>,
): { next: () => Promise<IteratorResult<Uint8Array>>; cancel: () => Promise<void> } {
  if (input instanceof ReadableStream) {
    const reader = input.getReader();
    return {
      async next() {
        const res = await reader.read();
        if (res.done) {
          return { done: true, value: undefined };
        }
        return { done: false, value: res.value };
      },
      async cancel() {
        try {
          await reader.cancel();
        } catch {
          // ignore
        }
      },
    };
  }
  const iter = input[Symbol.asyncIterator]();
  return {
    next: () => iter.next(),
    async cancel() {
      if (iter.return) {
        try {
          await iter.return();
        } catch {
          // ignore
        }
      }
    },
  };
}

class ChunkQueue {
  private chunks: Uint8Array[] = [];
  private headOffset = 0;
  private totalLength = 0;

  get length(): number {
    return this.totalLength;
  }

  push(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) return;
    this.chunks.push(chunk);
    this.totalLength += chunk.byteLength;
  }

  take(count: number): Uint8Array<ArrayBuffer> {
    const toRead = Math.min(count, this.totalLength);
    const out = new Uint8Array(toRead);
    let offset = 0;
    while (offset < toRead) {
      const head = this.chunks[0]!;
      const available = head.byteLength - this.headOffset;
      const takeNow = Math.min(available, toRead - offset);
      out.set(head.subarray(this.headOffset, this.headOffset + takeNow), offset);
      offset += takeNow;
      this.headOffset += takeNow;
      this.totalLength -= takeNow;
      if (this.headOffset === head.byteLength) {
        this.chunks.shift();
        this.headOffset = 0;
      }
    }
    return out;
  }
}

/**
 * Encrypt a plaintext stream chunk-by-chunk into the sluss-v1 binary envelope format.
 * Peak RAM stays bounded to ~2 chunks regardless of input file size.
 */
export async function encryptStream(
  input: ReadableStream<Uint8Array> | AsyncIterable<Uint8Array>,
  options: EncryptOptions,
): Promise<EncryptStreamResult> {
  const chunkSize = options.chunkSize ?? DEFAULT_CHUNK_SIZE;
  validateChunkSize(chunkSize);

  const metadata = validateMetadata({
    v: 1,
    name: options.metadata.name,
    mime: options.metadata.mime,
    size: options.metadata.size,
    createdAt: options.metadata.createdAt,
  });

  const masterKey = options.masterKey ? new Uint8Array(options.masterKey) : generateMasterKey();
  const salt = options.salt ? new Uint8Array(options.salt) : generateSalt();

  const subkeys = await deriveSubkeys(masterKey, salt);
  const burnTokenHash = await computeBurnTokenHash(subkeys.burnToken);

  const metaPlaintext = serializeMetadata(metadata);
  const metaCipherLen = metaPlaintext.byteLength + GCM_TAG_BYTES;
  const header = encodeHeader(salt, chunkSize, metaCipherLen);
  const encryptedSize = calculateEncryptedSize(metadata, chunkSize);

  const metaNonce = buildNonce(subkeys.noncePrefix, 0n);
  const metaCiphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: metaNonce,
        additionalData: header,
        tagLength: 128,
      },
      subkeys.metaKey,
      metaPlaintext,
    ),
  );

  const iterator = toAsyncIterator(input);
  const queue = new ChunkQueue();
  let headerEmitted = false;
  let inputDone = false;
  let streamFinished = false;
  let chunkIndex = 1n;
  let totalPlaintextBytes = 0;

  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (streamFinished) {
        controller.close();
        return;
      }

      if (!headerEmitted) {
        headerEmitted = true;
        const prefix = new Uint8Array(header.byteLength + metaCiphertext.byteLength);
        prefix.set(header, 0);
        prefix.set(metaCiphertext, header.byteLength);
        controller.enqueue(prefix);
        return;
      }

      while (!inputDone && queue.length <= chunkSize) {
        const res = await iterator.next();
        if (res.done) {
          inputDone = true;
          break;
        }
        queue.push(res.value);
      }

      let plainChunk: Uint8Array<ArrayBuffer>;
      let isFinal: boolean;

      if (queue.length > chunkSize) {
        plainChunk = queue.take(chunkSize);
        isFinal = false;
      } else {
        // inputDone is guaranteed true here
        plainChunk = queue.take(queue.length);
        isFinal = true;
      }

      totalPlaintextBytes += plainChunk.byteLength;
      if (totalPlaintextBytes > metadata.size) {
        await iterator.cancel();
        throw new SlussCryptoError(
          "SIZE_MISMATCH",
          `Input stream exceeded declared metadata.size (${metadata.size} bytes)`,
        );
      }
      if (isFinal && totalPlaintextBytes !== metadata.size) {
        throw new SlussCryptoError(
          "SIZE_MISMATCH",
          `Input stream size (${totalPlaintextBytes}) does not match declared metadata.size (${metadata.size})`,
        );
      }

      const nonce = buildNonce(subkeys.noncePrefix, chunkIndex);
      const aad = buildChunkAad(chunkIndex, isFinal);
      const cipherBytes = new Uint8Array(
        await crypto.subtle.encrypt(
          {
            name: "AES-GCM",
            iv: nonce,
            additionalData: aad,
            tagLength: 128,
          },
          subkeys.dataKey,
          toBufferSource(plainChunk),
        ),
      );

      const frame = new Uint8Array(4 + cipherBytes.byteLength);
      const view = new DataView(frame.buffer);
      view.setUint32(0, cipherBytes.byteLength, false);
      frame.set(cipherBytes, 4);

      chunkIndex += 1n;
      controller.enqueue(frame);

      if (isFinal) {
        streamFinished = true;
        controller.close();
      }
    },
    async cancel() {
      streamFinished = true;
      await iterator.cancel();
    },
  });

  return {
    stream,
    masterKey,
    salt,
    burnToken: subkeys.burnToken,
    burnTokenHash,
    encryptedSize,
    metadata,
    chunkSize,
  };
}

/**
 * Encrypt an in-memory Uint8Array into a complete sluss-v1 envelope.
 */
export async function encryptBytes(
  plaintext: Uint8Array,
  options: Omit<EncryptOptions, "metadata"> & {
    metadata: Omit<SlussMetadata, "v" | "size"> & { v?: 1; size?: number };
  },
): Promise<EncryptBytesResult> {
  const size = options.metadata.size ?? plaintext.byteLength;
  const input = new ReadableStream<Uint8Array>({
    start(controller) {
      if (plaintext.byteLength > 0) {
        controller.enqueue(plaintext);
      }
      controller.close();
    },
  });

  const result = await encryptStream(input, {
    ...options,
    metadata: {
      v: 1,
      name: options.metadata.name,
      mime: options.metadata.mime,
      size,
      createdAt: options.metadata.createdAt,
    },
  });

  const out = new Uint8Array(result.encryptedSize);
  let offset = 0;
  const reader = result.stream.getReader();
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    out.set(value, offset);
    offset += value.byteLength;
  }

  return {
    ciphertext: out.subarray(0, offset),
    masterKey: result.masterKey,
    salt: result.salt,
    burnToken: result.burnToken,
    burnTokenHash: result.burnTokenHash,
    metadata: result.metadata,
    chunkSize: result.chunkSize,
  };
}
