export const SLUSS_MAGIC = new Uint8Array([0x53, 0x4c, 0x55, 0x53, 0x31]); // ASCII "SLUS1"
export const SLUSS_MAGIC_STRING = "SLUS1";
export const SLUSS_VERSION = 1;

export const MASTER_KEY_BYTES = 32;
export const SALT_BYTES = 16;
export const NONCE_PREFIX_BYTES = 4;
export const NONCE_BYTES = 12;
export const GCM_TAG_BYTES = 16;
export const BURN_TOKEN_BYTES = 32;

export const HEADER_BYTES = 29; // 5 magic + 16 salt + 4 chunk_size + 4 meta_cipher_len

export const DEFAULT_CHUNK_SIZE = 1024 * 1024; // 1 MiB
export const MIN_CHUNK_SIZE = 4096; // 4 KiB
export const MAX_CHUNK_SIZE = 4 * 1024 * 1024; // 4 MiB
export const MAX_META_CIPHER_LEN = 65536; // 64 KiB
export const MIN_META_CIPHER_LEN = GCM_TAG_BYTES;

export const HKDF_INFO_META = new TextEncoder().encode("sluss-v1-meta");
export const HKDF_INFO_DATA = new TextEncoder().encode("sluss-v1-data");
export const HKDF_INFO_NONCE = new TextEncoder().encode("sluss-v1-nonce");
export const HKDF_INFO_BURN = new TextEncoder().encode("sluss-v1-burn");

export type SlussCryptoErrorCode =
  | "INVALID_KEY"
  | "INVALID_SALT"
  | "INVALID_CHUNK_SIZE"
  | "INVALID_HEADER"
  | "INVALID_METADATA"
  | "INVALID_CHUNK"
  | "TRUNCATED"
  | "TRAILING_BYTES"
  | "AUTH_FAILED"
  | "SIZE_MISMATCH";

export class SlussCryptoError extends Error {
  readonly code: SlussCryptoErrorCode;

  constructor(code: SlussCryptoErrorCode, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "SlussCryptoError";
    this.code = code;
  }
}

export interface SlussMetadata {
  v: 1;
  name: string;
  mime: string;
  size: number;
  createdAt: string;
}

export interface SlussHeader {
  salt: Uint8Array;
  chunkSize: number;
  metaCipherLen: number;
  rawHeader: Uint8Array;
}

export function toBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer) {
    return bytes as Uint8Array<ArrayBuffer>;
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}
