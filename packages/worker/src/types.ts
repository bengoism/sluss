export interface Env {
  DROPS_BUCKET: R2Bucket;
  DROP_ROOM: DurableObjectNamespace;
  /** Comma-separated upload tokens (raw or `sha256:<64-hex>`). */
  SLUSS_UPLOAD_TOKENS?: string;
  /** Optional R2 S3 API credentials for direct presigned PUT URLs. */
  R2_ACCOUNT_ID?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;
  R2_BUCKET_NAME?: string;
  /** Configurable limits (strings in wrangler.toml [vars]). */
  MAX_DROP_BYTES?: string;
  DEFAULT_TTL_SECONDS?: string;
  MAX_TTL_SECONDS?: string;
  RATE_LIMIT_UPLOADS_PER_HOUR?: string;
  DAILY_QUOTA_BYTES?: string;
}

export type DropStatus = "pending" | "active";

export interface DropRecord {
  id: string;
  objectKey: string;
  status: DropStatus;
  expectedSize: number;
  ttlSeconds: number;
  maxDownloads: number | null;
  downloads: number;
  burnTokenHash: string;
  uploaderTokenHash: string;
  createdAt: number;
  uploadExpiresAt: number;
  expiresAt: number;
}

export interface CreateUploadRequest {
  size: number;
  ttlSeconds?: number;
  maxDownloads?: number;
  burnTokenHash: string;
}

export interface CreateUploadResponse {
  id: string;
  uploadUrl: string;
  uploadMode: "presigned" | "proxy";
  commitUrl: string;
  urlBase: string;
  expiresAt: string;
}

export const HARD_MAX_DROP_BYTES = 100 * 1024 * 1024; // 100 MiB
export const MIN_TTL_SECONDS = 60;
export const DEFAULT_TTL_SECONDS = 3600;
export const HARD_MAX_TTL_SECONDS = 86400; // 24h
export const PRESIGNED_UPLOAD_EXPIRES_SECONDS = 120;
export const DEFAULT_RATE_LIMIT_UPLOADS_PER_HOUR = 60;
export const DEFAULT_DAILY_QUOTA_BYTES = 1024 * 1024 * 1024; // 1 GiB
export const MAX_DOWNLOADS_CAP = 1000;

export function parsePositiveInt(raw: string | undefined, fallback: number, max: number): number {
  if (!raw) return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) return fallback;
  return Math.min(n, max);
}
