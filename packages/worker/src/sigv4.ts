import { bytesToHex } from "@sluss/crypto";

const textEncoder = new TextEncoder();

function encodeRfc3986(str: string): string {
  return encodeURIComponent(str).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function encodeS3Path(key: string): string {
  return key
    .split("/")
    .map((segment) => encodeRfc3986(segment))
    .join("/");
}

async function hmacSha256(key: Uint8Array, message: string): Promise<Uint8Array<ArrayBuffer>> {
  const keyBuf = new Uint8Array(key.byteLength);
  keyBuf.set(key);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBuf,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const msgBytes = textEncoder.encode(message);
  const msgBuf = new Uint8Array(msgBytes.byteLength);
  msgBuf.set(msgBytes);
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, msgBuf);
  return new Uint8Array(sig);
}

async function sha256Hex(message: string): Promise<string> {
  const msgBytes = textEncoder.encode(message);
  const msgBuf = new Uint8Array(msgBytes.byteLength);
  msgBuf.set(msgBytes);
  const digest = await crypto.subtle.digest("SHA-256", msgBuf);
  return bytesToHex(new Uint8Array(digest));
}

function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
  const yyyy = date.getUTCFullYear().toString().padStart(4, "0");
  const mm = (date.getUTCMonth() + 1).toString().padStart(2, "0");
  const dd = date.getUTCDate().toString().padStart(2, "0");
  const hh = date.getUTCHours().toString().padStart(2, "0");
  const min = date.getUTCMinutes().toString().padStart(2, "0");
  const ss = date.getUTCSeconds().toString().padStart(2, "0");
  const dateStamp = `${yyyy}${mm}${dd}`;
  return {
    amzDate: `${dateStamp}T${hh}${min}${ss}Z`,
    dateStamp,
  };
}

export interface PresignR2PutOptions {
  accountId: string;
  accessKeyId: string;
  secretAccessKey: string;
  bucketName: string;
  objectKey: string;
  contentLength: number;
  expiresSeconds: number;
  now?: Date;
}

/**
 * Generate an AWS SigV4 presigned PUT URL for Cloudflare R2, binding exact Content-Length.
 */
export async function presignR2PutUrl(opts: PresignR2PutOptions): Promise<string> {
  const region = "auto";
  const service = "s3";
  const host = `${opts.accountId}.r2.cloudflarestorage.com`;
  const canonicalUri = `/${encodeRfc3986(opts.bucketName)}/${encodeS3Path(opts.objectKey)}`;

  const now = opts.now ?? new Date();
  const { amzDate, dateStamp } = formatAmzDate(now);
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const credential = `${opts.accessKeyId}/${credentialScope}`;

  const signedHeaders = "content-length;host";
  const queryParams: Array<[string, string]> = [
    ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
    ["X-Amz-Credential", credential],
    ["X-Amz-Date", amzDate],
    ["X-Amz-Expires", String(opts.expiresSeconds)],
    ["X-Amz-SignedHeaders", signedHeaders],
  ];
  queryParams.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

  const canonicalQueryString = queryParams
    .map(([k, v]) => `${encodeRfc3986(k)}=${encodeRfc3986(v)}`)
    .join("&");

  const canonicalHeaders = `content-length:${opts.contentLength}\nhost:${host}\n`;
  const canonicalRequest = [
    "PUT",
    canonicalUri,
    canonicalQueryString,
    canonicalHeaders,
    signedHeaders,
    "UNSIGNED-PAYLOAD",
  ].join("\n");

  const hashedCanonicalRequest = await sha256Hex(canonicalRequest);
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    hashedCanonicalRequest,
  ].join("\n");

  const kSecret = textEncoder.encode(`AWS4${opts.secretAccessKey}`);
  const kDate = await hmacSha256(kSecret, dateStamp);
  const kRegion = await hmacSha256(kDate, region);
  const kService = await hmacSha256(kRegion, service);
  const kSigning = await hmacSha256(kService, "aws4_request");
  const signature = bytesToHex(await hmacSha256(kSigning, stringToSign));

  return `https://${host}${canonicalUri}?${canonicalQueryString}&X-Amz-Signature=${signature}`;
}
