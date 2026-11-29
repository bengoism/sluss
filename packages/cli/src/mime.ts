import { extname } from "node:path";

const MIME_BY_EXT: Record<string, string> = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".avif": "image/avif",
  ".heic": "image/heic",
  ".svg": "image/svg+xml",
  ".pdf": "application/pdf",
  ".zip": "application/zip",
  ".gz": "application/gzip",
  ".tar": "application/x-tar",
  ".json": "application/json",
  ".txt": "text/plain",
  ".log": "text/plain",
  ".md": "text/markdown",
  ".csv": "text/csv",
  ".html": "text/html",
  ".htm": "text/html",
  ".xml": "application/xml",
  ".yaml": "application/yaml",
  ".yml": "application/yaml",
  ".mp4": "video/mp4",
  ".mov": "video/quicktime",
  ".mp3": "audio/mpeg",
  ".wav": "audio/wav",
};

export function guessMimeType(filePath: string): string {
  const ext = extname(filePath).toLowerCase();
  return MIME_BY_EXT[ext] ?? "application/octet-stream";
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

/**
 * Parse a TTL duration string into integer seconds in [60, 86400].
 * Supports: `3600`, `60s`, `15m`, `1h`, `24h`.
 */
export function parseTtlSeconds(raw: string): number {
  const trimmed = raw.trim().toLowerCase();
  const match = /^(\d+)(s|m|h)?$/.exec(trimmed);
  if (!match) {
    throw new Error(`Invalid TTL duration '${raw}' (expected e.g. 60s, 15m, 1h, 24h)`);
  }
  const value = Number(match[1]);
  const unit = match[2] ?? "s";
  const multiplier = unit === "h" ? 3600 : unit === "m" ? 60 : 1;
  const seconds = value * multiplier;
  if (!Number.isInteger(seconds) || seconds < 60 || seconds > 86400) {
    throw new Error(`TTL must be between 60s and 24h (86400s), got ${seconds}s`);
  }
  return seconds;
}
