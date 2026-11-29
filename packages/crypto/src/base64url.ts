import { SlussCryptoError } from "./constants.ts";

const B64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const B64URL_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64URL_ALPHABET.length; i++) {
  B64URL_LOOKUP[B64URL_ALPHABET.charCodeAt(i)] = i;
}

/**
 * Encode raw bytes to unpadded URL-safe Base64 (RFC 4648 §5).
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  let out = "";
  const len = bytes.length;
  let i = 0;
  for (; i + 2 < len; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      B64URL_ALPHABET[(n >>> 18) & 63]! +
      B64URL_ALPHABET[(n >>> 12) & 63]! +
      B64URL_ALPHABET[(n >>> 6) & 63]! +
      B64URL_ALPHABET[n & 63]!;
  }
  const rem = len - i;
  if (rem === 1) {
    const n = bytes[i]! << 16;
    out += B64URL_ALPHABET[(n >>> 18) & 63]! + B64URL_ALPHABET[(n >>> 12) & 63]!;
  } else if (rem === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out +=
      B64URL_ALPHABET[(n >>> 18) & 63]! +
      B64URL_ALPHABET[(n >>> 12) & 63]! +
      B64URL_ALPHABET[(n >>> 6) & 63]!;
  }
  return out;
}

/**
 * Strictly decode unpadded URL-safe Base64 (rejects padding, whitespace, non-canonical bits, invalid chars).
 */
export function decodeBase64Url(input: string): Uint8Array {
  if (typeof input !== "string" || input.length === 0) {
    throw new SlussCryptoError("INVALID_KEY", "Base64url input must be a non-empty string");
  }
  const rem = input.length % 4;
  if (rem === 1) {
    throw new SlussCryptoError("INVALID_KEY", "Invalid base64url length");
  }

  const outLen = Math.floor((input.length * 3) / 4);
  const out = new Uint8Array(outLen);
  let outIdx = 0;
  let i = 0;

  const lookup = (idx: number): number => {
    const code = input.charCodeAt(idx);
    if (code >= 128) {
      throw new SlussCryptoError("INVALID_KEY", "Invalid character in base64url string");
    }
    const val = B64URL_LOOKUP[code]!;
    if (val < 0) {
      throw new SlussCryptoError("INVALID_KEY", "Invalid character in base64url string");
    }
    return val;
  };

  for (; i + 3 < input.length; i += 4) {
    const c0 = lookup(i);
    const c1 = lookup(i + 1);
    const c2 = lookup(i + 2);
    const c3 = lookup(i + 3);
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outIdx++] = (n >>> 16) & 0xff;
    out[outIdx++] = (n >>> 8) & 0xff;
    out[outIdx++] = n & 0xff;
  }

  if (rem === 2) {
    const c0 = lookup(i);
    const c1 = lookup(i + 1);
    if ((c1 & 0x0f) !== 0) {
      throw new SlussCryptoError("INVALID_KEY", "Non-canonical trailing bits in base64url string");
    }
    out[outIdx++] = (c0 << 2) | (c1 >>> 4);
  } else if (rem === 3) {
    const c0 = lookup(i);
    const c1 = lookup(i + 1);
    const c2 = lookup(i + 2);
    if ((c2 & 0x03) !== 0) {
      throw new SlussCryptoError("INVALID_KEY", "Non-canonical trailing bits in base64url string");
    }
    out[outIdx++] = (c0 << 2) | (c1 >>> 4);
    out[outIdx++] = ((c1 & 0x0f) << 4) | (c2 >>> 2);
  }

  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new SlussCryptoError("INVALID_KEY", "Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
