import { bytesToHex, decodeBurnToken, hexToBytes } from "@sluss/crypto";

const textEncoder = new TextEncoder();

export async function sha256Bytes(input: Uint8Array | string): Promise<Uint8Array> {
  let bytes: Uint8Array<ArrayBuffer>;
  if (typeof input === "string") {
    const encoded = textEncoder.encode(input);
    bytes = new Uint8Array(encoded.byteLength);
    bytes.set(encoded);
  } else if (input.buffer instanceof ArrayBuffer) {
    bytes = input as Uint8Array<ArrayBuffer>;
  } else {
    bytes = new Uint8Array(input.byteLength);
    bytes.set(input);
  }
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

export async function sha256Hex(input: Uint8Array | string): Promise<string> {
  return bytesToHex(await sha256Bytes(input));
}

/**
 * Constant-time comparison of two equal-length byte arrays.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/**
 * Constant-time comparison of two 64-character lowercase SHA-256 hex digests.
 */
export function constantTimeEqualHexHash(a: string, b: string): boolean {
  if (!/^[0-9a-f]{64}$/.test(a) || !/^[0-9a-f]{64}$/.test(b)) {
    return false;
  }
  return constantTimeEqual(hexToBytes(a), hexToBytes(b));
}

export function extractBearerToken(authHeader: string | null): string | null {
  if (!authHeader) return null;
  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
  if (!match || !match[1]) return null;
  return match[1];
}

export type UploadAuthResult =
  | { ok: true; tokenHash: string }
  | { ok: false };

/**
 * Verify an Authorization: Bearer <token> header against configured SLUSS_UPLOAD_TOKENS.
 * Each entry in SLUSS_UPLOAD_TOKENS may be either:
 *   - `sha256:<64-hex>` (recommended in production)
 *   - raw token string (hashed with SHA-256 before constant-time comparison)
 *
 * Always checks all configured tokens without short-circuiting to avoid timing side-channels.
 */
export async function verifyUploadToken(
  authHeader: string | null,
  configuredTokens: string | undefined,
): Promise<UploadAuthResult> {
  if (!configuredTokens) return { ok: false };
  const token = extractBearerToken(authHeader);
  if (!token) return { ok: false };

  const entries = configuredTokens
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (entries.length === 0) return { ok: false };

  const providedHash = await sha256Bytes(token);

  let matched = 0;
  for (const entry of entries) {
    let expectedHash: Uint8Array;
    if (entry.toLowerCase().startsWith("sha256:")) {
      const hex = entry.slice(7).trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(hex)) continue;
      expectedHash = hexToBytes(hex);
    } else {
      expectedHash = await sha256Bytes(entry);
    }
    if (constantTimeEqual(providedHash, expectedHash)) {
      matched |= 1;
    }
  }

  if (matched === 1) {
    return { ok: true, tokenHash: bytesToHex(providedHash) };
  }
  return { ok: false };
}

/**
 * Verify an `X-Sluss-Burn-Token` header (43-char base64url of 32-byte burn_token)
 * against the stored lowercase hex `SHA256(burn_token)`.
 */
export async function verifyBurnTokenHeader(
  burnHeader: string | null,
  expectedBurnTokenHashHex: string,
): Promise<boolean> {
  if (!burnHeader) return false;
  if (!/^[0-9a-f]{64}$/.test(expectedBurnTokenHashHex)) return false;

  let rawBurnToken: Uint8Array;
  try {
    rawBurnToken = decodeBurnToken(burnHeader.trim());
  } catch {
    return false;
  }

  const providedHash = await sha256Bytes(rawBurnToken);
  const expectedHash = hexToBytes(expectedBurnTokenHashHex);
  return constantTimeEqual(providedHash, expectedHash);
}
