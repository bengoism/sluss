import { bytesToHex, decodeBase64Url, encodeBase64Url } from "./base64url.ts";
import {
  BURN_TOKEN_BYTES,
  HKDF_INFO_BURN,
  HKDF_INFO_DATA,
  HKDF_INFO_META,
  HKDF_INFO_NONCE,
  MASTER_KEY_BYTES,
  NONCE_BYTES,
  NONCE_PREFIX_BYTES,
  SALT_BYTES,
  SlussCryptoError,
  toBufferSource,
} from "./constants.ts";

export interface DerivedSubkeys {
  metaKey: CryptoKey;
  dataKey: CryptoKey;
  metaKeyRaw: Uint8Array;
  dataKeyRaw: Uint8Array;
  noncePrefix: Uint8Array;
  burnToken: Uint8Array;
}

export function generateMasterKey(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(MASTER_KEY_BYTES));
}

export function generateSalt(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(SALT_BYTES));
}

export function encodeMasterKey(masterKey: Uint8Array): string {
  if (masterKey.byteLength !== MASTER_KEY_BYTES) {
    throw new SlussCryptoError(
      "INVALID_KEY",
      `Master key must be exactly ${MASTER_KEY_BYTES} bytes, got ${masterKey.byteLength}`,
    );
  }
  return encodeBase64Url(masterKey);
}

export function decodeMasterKey(encoded: string): Uint8Array {
  if (encoded.length !== 43) {
    throw new SlussCryptoError(
      "INVALID_KEY",
      `Encoded master key must be 43 base64url chars, got ${encoded.length}`,
    );
  }
  const bytes = decodeBase64Url(encoded);
  if (bytes.byteLength !== MASTER_KEY_BYTES) {
    throw new SlussCryptoError(
      "INVALID_KEY",
      `Master key must decode to ${MASTER_KEY_BYTES} bytes`,
    );
  }
  return bytes;
}

export function encodeBurnToken(burnToken: Uint8Array): string {
  if (burnToken.byteLength !== BURN_TOKEN_BYTES) {
    throw new SlussCryptoError(
      "INVALID_KEY",
      `Burn token must be exactly ${BURN_TOKEN_BYTES} bytes`,
    );
  }
  return encodeBase64Url(burnToken);
}

export function decodeBurnToken(encoded: string): Uint8Array {
  if (encoded.length !== 43) {
    throw new SlussCryptoError(
      "INVALID_KEY",
      `Encoded burn token must be 43 base64url chars, got ${encoded.length}`,
    );
  }
  const bytes = decodeBase64Url(encoded);
  if (bytes.byteLength !== BURN_TOKEN_BYTES) {
    throw new SlussCryptoError(
      "INVALID_KEY",
      `Burn token must decode to ${BURN_TOKEN_BYTES} bytes`,
    );
  }
  return bytes;
}

async function hkdfExpand(
  ikmKey: CryptoKey,
  salt: Uint8Array<ArrayBuffer>,
  info: Uint8Array<ArrayBuffer>,
  lengthBytes: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info,
    },
    ikmKey,
    lengthBytes * 8,
  );
  return new Uint8Array(bits);
}

/**
 * Derive all sluss-v1 subkeys using HKDF-SHA256(ikm = masterKey, salt = salt).
 */
export async function deriveSubkeys(
  masterKey: Uint8Array,
  salt: Uint8Array,
): Promise<DerivedSubkeys> {
  if (masterKey.byteLength !== MASTER_KEY_BYTES) {
    throw new SlussCryptoError(
      "INVALID_KEY",
      `Master key must be ${MASTER_KEY_BYTES} bytes, got ${masterKey.byteLength}`,
    );
  }
  if (salt.byteLength !== SALT_BYTES) {
    throw new SlussCryptoError(
      "INVALID_SALT",
      `Salt must be ${SALT_BYTES} bytes, got ${salt.byteLength}`,
    );
  }

  const ikmKey = await crypto.subtle.importKey(
    "raw",
    toBufferSource(masterKey),
    "HKDF",
    false,
    ["deriveBits"],
  );

  const saltBuf = toBufferSource(salt);
  const [metaKeyRaw, dataKeyRaw, noncePrefix, burnToken] = await Promise.all([
    hkdfExpand(ikmKey, saltBuf, toBufferSource(HKDF_INFO_META), 32),
    hkdfExpand(ikmKey, saltBuf, toBufferSource(HKDF_INFO_DATA), 32),
    hkdfExpand(ikmKey, saltBuf, toBufferSource(HKDF_INFO_NONCE), NONCE_PREFIX_BYTES),
    hkdfExpand(ikmKey, saltBuf, toBufferSource(HKDF_INFO_BURN), BURN_TOKEN_BYTES),
  ]);

  const [metaKey, dataKey] = await Promise.all([
    crypto.subtle.importKey("raw", metaKeyRaw, { name: "AES-GCM" }, false, [
      "encrypt",
      "decrypt",
    ]),
    crypto.subtle.importKey("raw", dataKeyRaw, { name: "AES-GCM" }, false, [
      "encrypt",
      "decrypt",
    ]),
  ]);

  return {
    metaKey,
    dataKey,
    metaKeyRaw,
    dataKeyRaw,
    noncePrefix,
    burnToken,
  };
}

/**
 * Derive just the burn_token (32 bytes) from masterKey + salt.
 */
export async function deriveBurnToken(
  masterKey: Uint8Array,
  salt: Uint8Array,
): Promise<Uint8Array> {
  const { burnToken } = await deriveSubkeys(masterKey, salt);
  return burnToken;
}

/**
 * Compute lowercase hex SHA-256 of raw burn_token bytes (64 hex chars).
 */
export async function computeBurnTokenHash(burnToken: Uint8Array): Promise<string> {
  if (burnToken.byteLength !== BURN_TOKEN_BYTES) {
    throw new SlussCryptoError(
      "INVALID_KEY",
      `Burn token must be ${BURN_TOKEN_BYTES} bytes, got ${burnToken.byteLength}`,
    );
  }
  const digest = await crypto.subtle.digest("SHA-256", toBufferSource(burnToken));
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Build 12-byte GCM nonce: nonce_prefix (4B) || uint64_be(index).
 */
export function buildNonce(noncePrefix: Uint8Array, index: bigint): Uint8Array<ArrayBuffer> {
  if (noncePrefix.byteLength !== NONCE_PREFIX_BYTES) {
    throw new SlussCryptoError("INVALID_HEADER", "Nonce prefix must be 4 bytes");
  }
  const nonce = new Uint8Array(NONCE_BYTES);
  nonce.set(noncePrefix, 0);
  const view = new DataView(nonce.buffer);
  view.setBigUint64(4, index, false);
  return nonce;
}

/**
 * Build 9-byte chunk AAD: uint64_be(index) || uint8(is_final).
 */
export function buildChunkAad(index: bigint, isFinal: boolean): Uint8Array<ArrayBuffer> {
  const aad = new Uint8Array(9);
  const view = new DataView(aad.buffer);
  view.setBigUint64(0, index, false);
  aad[8] = isFinal ? 1 : 0;
  return aad;
}
