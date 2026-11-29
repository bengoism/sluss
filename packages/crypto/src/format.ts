import {
  DEFAULT_CHUNK_SIZE,
  GCM_TAG_BYTES,
  HEADER_BYTES,
  MAX_CHUNK_SIZE,
  MAX_META_CIPHER_LEN,
  MIN_CHUNK_SIZE,
  MIN_META_CIPHER_LEN,
  SALT_BYTES,
  SLUSS_MAGIC,
  SLUSS_VERSION,
  SlussCryptoError,
  type SlussHeader,
  type SlussMetadata,
} from "./constants.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

export function validateChunkSize(chunkSize: number): void {
  if (
    !Number.isInteger(chunkSize) ||
    chunkSize < MIN_CHUNK_SIZE ||
    chunkSize > MAX_CHUNK_SIZE
  ) {
    throw new SlussCryptoError(
      "INVALID_CHUNK_SIZE",
      `chunk_size must be an integer in [${MIN_CHUNK_SIZE}, ${MAX_CHUNK_SIZE}], got ${chunkSize}`,
    );
  }
}

export function validateMetadata(meta: unknown): SlussMetadata {
  if (typeof meta !== "object" || meta === null || Array.isArray(meta)) {
    throw new SlussCryptoError("INVALID_METADATA", "Metadata must be a JSON object");
  }
  const obj = meta as Record<string, unknown>;
  if (obj.v !== SLUSS_VERSION) {
    throw new SlussCryptoError("INVALID_METADATA", `Unsupported metadata version: ${String(obj.v)}`);
  }
  if (typeof obj.name !== "string" || obj.name.length === 0) {
    throw new SlussCryptoError("INVALID_METADATA", "Metadata 'name' must be a non-empty string");
  }
  if (typeof obj.mime !== "string" || obj.mime.length === 0) {
    throw new SlussCryptoError("INVALID_METADATA", "Metadata 'mime' must be a non-empty string");
  }
  if (
    typeof obj.size !== "number" ||
    !Number.isInteger(obj.size) ||
    obj.size < 0 ||
    !Number.isSafeInteger(obj.size)
  ) {
    throw new SlussCryptoError("INVALID_METADATA", "Metadata 'size' must be a non-negative integer");
  }
  if (typeof obj.createdAt !== "string" || obj.createdAt.length === 0) {
    throw new SlussCryptoError(
      "INVALID_METADATA",
      "Metadata 'createdAt' must be a non-empty ISO-8601 string",
    );
  }
  return {
    v: 1,
    name: obj.name,
    mime: obj.mime,
    size: obj.size,
    createdAt: obj.createdAt,
  };
}

export function serializeMetadata(meta: SlussMetadata): Uint8Array<ArrayBuffer> {
  const valid = validateMetadata(meta);
  const json = JSON.stringify({
    v: valid.v,
    name: valid.name,
    mime: valid.mime,
    size: valid.size,
    createdAt: valid.createdAt,
  });
  const encoded = textEncoder.encode(json);
  const cipherLen = encoded.byteLength + GCM_TAG_BYTES;
  if (cipherLen > MAX_META_CIPHER_LEN) {
    throw new SlussCryptoError(
      "INVALID_METADATA",
      `Encrypted metadata length ${cipherLen} exceeds maximum ${MAX_META_CIPHER_LEN}`,
    );
  }
  const buf = new Uint8Array(encoded.byteLength);
  buf.set(encoded);
  return buf;
}

export function deserializeMetadata(plaintext: Uint8Array): SlussMetadata {
  let text: string;
  try {
    text = textDecoder.decode(plaintext);
  } catch (err) {
    throw new SlussCryptoError("INVALID_METADATA", "Metadata is not valid UTF-8", { cause: err });
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new SlussCryptoError("INVALID_METADATA", "Metadata is not valid JSON", { cause: err });
  }
  return validateMetadata(parsed);
}

/**
 * Encode the 29-byte binary envelope header.
 */
export function encodeHeader(
  salt: Uint8Array,
  chunkSize: number,
  metaCipherLen: number,
): Uint8Array<ArrayBuffer> {
  if (salt.byteLength !== SALT_BYTES) {
    throw new SlussCryptoError("INVALID_SALT", `Salt must be ${SALT_BYTES} bytes`);
  }
  validateChunkSize(chunkSize);
  if (
    !Number.isInteger(metaCipherLen) ||
    metaCipherLen < MIN_META_CIPHER_LEN ||
    metaCipherLen > MAX_META_CIPHER_LEN
  ) {
    throw new SlussCryptoError(
      "INVALID_HEADER",
      `meta_cipher_len must be in [${MIN_META_CIPHER_LEN}, ${MAX_META_CIPHER_LEN}], got ${metaCipherLen}`,
    );
  }

  const header = new Uint8Array(HEADER_BYTES);
  header.set(SLUSS_MAGIC, 0);
  header.set(salt, 5);
  const view = new DataView(header.buffer);
  view.setUint32(21, chunkSize, false);
  view.setUint32(25, metaCipherLen, false);
  return header;
}

/**
 * Parse and validate the 29-byte binary envelope header.
 */
export function parseHeader(raw: Uint8Array): SlussHeader {
  if (raw.byteLength < HEADER_BYTES) {
    throw new SlussCryptoError(
      "TRUNCATED",
      `Header truncated: expected ${HEADER_BYTES} bytes, got ${raw.byteLength}`,
    );
  }
  for (let i = 0; i < SLUSS_MAGIC.length; i++) {
    if (raw[i] !== SLUSS_MAGIC[i]) {
      throw new SlussCryptoError("INVALID_HEADER", "Invalid sluss-v1 magic bytes");
    }
  }
  const rawHeader = new Uint8Array(HEADER_BYTES);
  rawHeader.set(raw.subarray(0, HEADER_BYTES));

  const salt = rawHeader.slice(5, 21);
  const view = new DataView(rawHeader.buffer);
  const chunkSize = view.getUint32(21, false);
  const metaCipherLen = view.getUint32(25, false);

  validateChunkSize(chunkSize);
  if (metaCipherLen < MIN_META_CIPHER_LEN || metaCipherLen > MAX_META_CIPHER_LEN) {
    throw new SlussCryptoError(
      "INVALID_HEADER",
      `Invalid meta_cipher_len: ${metaCipherLen} (allowed ${MIN_META_CIPHER_LEN}..${MAX_META_CIPHER_LEN})`,
    );
  }

  return {
    salt,
    chunkSize,
    metaCipherLen,
    rawHeader,
  };
}

/**
 * Calculate the exact total encrypted sluss-v1 envelope byte size ahead of streaming.
 */
export function calculateEncryptedSize(
  meta: SlussMetadata,
  chunkSize: number = DEFAULT_CHUNK_SIZE,
): number {
  validateChunkSize(chunkSize);
  const metaBytes = serializeMetadata(meta);
  const metaCipherLen = metaBytes.byteLength + GCM_TAG_BYTES;
  const numChunks = meta.size === 0 ? 1 : Math.ceil(meta.size / chunkSize);
  const dataSectionBytes = meta.size + numChunks * (4 + GCM_TAG_BYTES);
  return HEADER_BYTES + metaCipherLen + dataSectionBytes;
}
