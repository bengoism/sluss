const CONTROL_AND_BIDI_RE = /[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g;
const MAX_FILENAME_UTF8_BYTES = 200;

const textEncoder = new TextEncoder();

function truncateUtf8(input: string, maxBytes: number): string {
  if (textEncoder.encode(input).byteLength <= maxBytes) return input;
  let result = "";
  let used = 0;
  for (const ch of input) {
    const chBytes = textEncoder.encode(ch).byteLength;
    if (used + chBytes > maxBytes) break;
    result += ch;
    used += chBytes;
  }
  return result;
}

/**
 * Sanitize an untrusted filename from decrypted sluss-v1 metadata before writing to disk.
 *
 * Rules:
 * - Strips all directory components across both `/` and `\` separators (basename only).
 * - Strips ASCII control characters, NUL bytes, and Unicode bidirectional override characters.
 * - Replaces leading dots so hidden dotfiles / `.` / `..` cannot be created.
 * - Preserves valid UTF-8 characters (such as Swedish `åäöÅÄÖ`).
 * - Caps filename length at 200 UTF-8 bytes while preserving safe file extension.
 */
export function sanitizeFilename(rawName: string): string {
  if (typeof rawName !== "string" || rawName.length === 0) {
    return "download";
  }

  // Split on both POSIX and Windows separators and pick the last non-empty segment
  const segments = rawName.split(/[\\/]+/).filter((s) => s.length > 0);
  let base = segments.length > 0 ? segments[segments.length - 1]! : "";

  // Strip control characters and Unicode bidi overrides
  base = base.replace(CONTROL_AND_BIDI_RE, "");

  // Trim surrounding whitespace
  base = base.trim();

  // Reject bare traversal segments
  if (base === "" || base === "." || base === "..") {
    return "download";
  }

  // Replace leading dots (e.g. `.env` -> `_env`, `..secret` -> `_secret`)
  if (base.startsWith(".")) {
    base = `_${base.replace(/^\.+/, "")}`;
  }

  // Strip trailing dots/spaces (Windows compatibility)
  base = base.replace(/[. ]+$/, "");
  if (base.length === 0 || base === "_") {
    return "download";
  }

  // Cap UTF-8 byte length while preserving extension if reasonable
  if (textEncoder.encode(base).byteLength > MAX_FILENAME_UTF8_BYTES) {
    const dotIdx = base.lastIndexOf(".");
    if (dotIdx > 0 && dotIdx < base.length - 1) {
      const ext = base.slice(dotIdx);
      const extBytes = textEncoder.encode(ext).byteLength;
      if (extBytes <= 32) {
        const stem = truncateUtf8(base.slice(0, dotIdx), MAX_FILENAME_UTF8_BYTES - extBytes);
        base = `${stem || "file"}${ext}`;
      } else {
        base = truncateUtf8(base, MAX_FILENAME_UTF8_BYTES);
      }
    } else {
      base = truncateUtf8(base, MAX_FILENAME_UTF8_BYTES);
    }
  }

  return base.length > 0 ? base : "download";
}
