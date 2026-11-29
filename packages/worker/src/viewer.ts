const VIEWER_CSS = `:root {
  color-scheme: light dark;
  --bg: #0f1115;
  --card: #181c23;
  --border: #2a313d;
  --text: #edf1f7;
  --muted: #98a2b3;
  --accent: #4f8cff;
  --accent-hover: #3b7bff;
  --danger: #e5484d;
  --danger-hover: #c9373c;
  --ok: #30a46c;
}
@media (prefers-color-scheme: light) {
  :root {
    --bg: #f6f8fb;
    --card: #ffffff;
    --border: #dde3ec;
    --text: #111827;
    --muted: #5b6472;
    --accent: #2563eb;
    --accent-hover: #1d4ed8;
    --danger: #dc2626;
    --danger-hover: #b91c1c;
    --ok: #15803d;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
}
main {
  width: 100%;
  max-width: 680px;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 24px;
  box-shadow: 0 8px 30px rgba(0, 0, 0, 0.16);
}
header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 16px;
}
h1 {
  margin: 0;
  font-size: 1.15rem;
  font-weight: 700;
  letter-spacing: -0.01em;
}
.badge {
  font-size: 0.75rem;
  color: var(--muted);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 3px 10px;
}
.status {
  font-size: 0.95rem;
  color: var(--muted);
  margin: 12px 0;
  line-height: 1.45;
}
.status.error { color: var(--danger); }
.status.ok { color: var(--ok); }
.meta {
  display: grid;
  gap: 6px;
  padding: 14px;
  border: 1px solid var(--border);
  border-radius: 10px;
  margin: 14px 0;
  font-size: 0.9rem;
}
.filename {
  font-weight: 600;
  font-size: 1rem;
  word-break: break-word;
}
.submeta {
  color: var(--muted);
  font-size: 0.85rem;
}
.preview {
  margin: 16px 0;
  text-align: center;
}
.preview img {
  max-width: 100%;
  max-height: 65vh;
  border-radius: 10px;
  border: 1px solid var(--border);
  object-fit: contain;
}
.actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-top: 16px;
}
.btn {
  appearance: none;
  border: 0;
  border-radius: 10px;
  padding: 11px 18px;
  font-size: 0.95rem;
  font-weight: 600;
  cursor: pointer;
  text-decoration: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}
.btn-primary {
  background: var(--accent);
  color: #ffffff;
}
.btn-primary:hover { background: var(--accent-hover); }
.btn-danger {
  background: transparent;
  color: var(--danger);
  border: 1px solid var(--danger);
}
.btn-danger:hover {
  background: var(--danger);
  color: #ffffff;
}
.btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}
.hidden { display: none; }
footer {
  margin-top: 18px;
  font-size: 0.78rem;
  color: var(--muted);
}`;

const VIEWER_JS = `(() => {
  "use strict";
  const MAGIC = [0x53, 0x4c, 0x55, 0x53, 0x31];
  const HEADER_BYTES = 29;
  const GCM_TAG_BYTES = 16;
  const MIN_CHUNK_SIZE = 4096;
  const MAX_CHUNK_SIZE = 4194304;
  const MAX_META_CIPHER_LEN = 65536;
  const SAFE_IMAGE_MIMES = new Set([
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "image/avif",
  ]);
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const LOOKUP = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64.length; i++) LOOKUP[B64.charCodeAt(i)] = i;

  const statusEl = document.getElementById("status");
  const cardEl = document.getElementById("card");
  const filenameEl = document.getElementById("filename");
  const submetaEl = document.getElementById("submeta");
  const previewEl = document.getElementById("preview");
  const downloadBtn = document.getElementById("download-btn");
  const burnBtn = document.getElementById("burn-btn");

  let activeBlobUrl = null;
  let burnTokenB64 = null;

  function setStatus(msg, cls) {
    statusEl.textContent = msg;
    statusEl.className = "status" + (cls ? " " + cls : "");
  }

  function encodeBase64Url(bytes) {
    let out = "";
    let i = 0;
    for (; i + 2 < bytes.length; i += 3) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out += B64[(n >>> 18) & 63] + B64[(n >>> 12) & 63] + B64[(n >>> 6) & 63] + B64[n & 63];
    }
    const rem = bytes.length - i;
    if (rem === 1) {
      const n = bytes[i] << 16;
      out += B64[(n >>> 18) & 63] + B64[(n >>> 12) & 63];
    } else if (rem === 2) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
      out += B64[(n >>> 18) & 63] + B64[(n >>> 12) & 63] + B64[(n >>> 6) & 63];
    }
    return out;
  }

  function decodeBase64Url32(str) {
    if (typeof str !== "string" || str.length !== 43) {
      throw new Error("Invalid decryption key in URL fragment.");
    }
    const out = new Uint8Array(32);
    let outIdx = 0;
    const at = (idx) => {
      const c = str.charCodeAt(idx);
      const v = c < 128 ? LOOKUP[c] : -1;
      if (v < 0) throw new Error("Invalid character in decryption key.");
      return v;
    };
    for (let i = 0; i < 40; i += 4) {
      const n = (at(i) << 18) | (at(i + 1) << 12) | (at(i + 2) << 6) | at(i + 3);
      out[outIdx++] = (n >>> 16) & 255;
      out[outIdx++] = (n >>> 8) & 255;
      out[outIdx++] = n & 255;
    }
    const c0 = at(40), c1 = at(41), c2 = at(42);
    if ((c2 & 3) !== 0) throw new Error("Non-canonical decryption key.");
    out[outIdx++] = (c0 << 2) | (c1 >>> 4);
    out[outIdx++] = ((c1 & 15) << 4) | (c2 >>> 2);
    return out;
  }

  function buildNonce(prefix, idx) {
    const buf = new Uint8Array(12);
    buf.set(prefix, 0);
    new DataView(buf.buffer).setBigUint64(4, idx, false);
    return buf;
  }

  function buildChunkAad(idx, isFinal) {
    const buf = new Uint8Array(9);
    new DataView(buf.buffer).setBigUint64(0, idx, false);
    buf[8] = isFinal ? 1 : 0;
    return buf;
  }

  async function hkdf(ikmKey, salt, infoStr, lenBytes) {
    const bits = await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt,
        info: new TextEncoder().encode(infoStr),
      },
      ikmKey,
      lenBytes * 8,
    );
    return new Uint8Array(bits);
  }

  function sanitizeFilename(name) {
    const base = String(name || "download").split(/[\\\\/]/).pop() || "download";
    const cleaned = base.replace(/[\\x00-\\x1f\\x7f\\u202a-\\u202e\\u2066-\\u2069]/g, "_").replace(/^\\.+/, "_");
    return cleaned.length > 0 ? cleaned.slice(0, 200) : "download";
  }

  function formatBytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(1) + " KiB";
    return (n / 1048576).toFixed(2) + " MiB";
  }

  async function decryptEnvelope(buf, masterKey) {
    const bytes = new Uint8Array(buf);
    if (bytes.byteLength < HEADER_BYTES) throw new Error("Encrypted payload is truncated.");
    for (let i = 0; i < 5; i++) {
      if (bytes[i] !== MAGIC[i]) throw new Error("Invalid sluss-v1 envelope header.");
    }
    const rawHeader = bytes.slice(0, HEADER_BYTES);
    const salt = rawHeader.slice(5, 21);
    const hv = new DataView(rawHeader.buffer);
    const chunkSize = hv.getUint32(21, false);
    const metaCipherLen = hv.getUint32(25, false);
    if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
      throw new Error("Invalid chunk size in header.");
    }
    if (metaCipherLen < GCM_TAG_BYTES || metaCipherLen > MAX_META_CIPHER_LEN) {
      throw new Error("Invalid metadata length in header.");
    }
    if (bytes.byteLength < HEADER_BYTES + metaCipherLen) {
      throw new Error("Encrypted metadata is truncated.");
    }

    const ikmKey = await crypto.subtle.importKey("raw", masterKey, "HKDF", false, ["deriveBits"]);
    const [metaRaw, dataRaw, noncePrefix, burnToken] = await Promise.all([
      hkdf(ikmKey, salt, "sluss-v1-meta", 32),
      hkdf(ikmKey, salt, "sluss-v1-data", 32),
      hkdf(ikmKey, salt, "sluss-v1-nonce", 4),
      hkdf(ikmKey, salt, "sluss-v1-burn", 32),
    ]);
    const [metaKey, dataKey] = await Promise.all([
      crypto.subtle.importKey("raw", metaRaw, { name: "AES-GCM" }, false, ["decrypt"]),
      crypto.subtle.importKey("raw", dataRaw, { name: "AES-GCM" }, false, ["decrypt"]),
    ]);

    const metaCipher = bytes.subarray(HEADER_BYTES, HEADER_BYTES + metaCipherLen);
    let metaPlain;
    try {
      metaPlain = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: buildNonce(noncePrefix, 0n), additionalData: rawHeader, tagLength: 128 },
        metaKey,
        metaCipher,
      );
    } catch {
      throw new Error("Decryption failed (wrong key or tampered file).");
    }

    const meta = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(metaPlain));
    if (!meta || meta.v !== 1 || typeof meta.name !== "string" || typeof meta.mime !== "string" || typeof meta.size !== "number") {
      throw new Error("Invalid decrypted metadata.");
    }

    let offset = HEADER_BYTES + metaCipherLen;
    let chunkIndex = 1n;
    let totalDecrypted = 0;
    let seenFinal = false;
    const parts = [];
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

    while (offset < bytes.byteLength) {
      if (offset + 4 > bytes.byteLength) throw new Error("Truncated chunk header.");
      const chunkCipherLen = view.getUint32(offset, false);
      offset += 4;
      if (chunkCipherLen < GCM_TAG_BYTES || chunkCipherLen > chunkSize + GCM_TAG_BYTES) {
        throw new Error("Invalid chunk length.");
      }
      if (offset + chunkCipherLen > bytes.byteLength) {
        throw new Error("Truncated chunk payload.");
      }
      const cipherChunk = bytes.subarray(offset, offset + chunkCipherLen);
      offset += chunkCipherLen;
      const isFinal = offset === bytes.byteLength;

      let plainChunk;
      try {
        plainChunk = await crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv: buildNonce(noncePrefix, chunkIndex),
            additionalData: buildChunkAad(chunkIndex, isFinal),
            tagLength: 128,
          },
          dataKey,
          cipherChunk,
        );
      } catch {
        throw new Error("Chunk integrity check failed (tampered, truncated, or trailing bytes).");
      }

      const plainBytes = new Uint8Array(plainChunk);
      totalDecrypted += plainBytes.byteLength;
      if (totalDecrypted > meta.size) throw new Error("Decrypted payload exceeds declared size.");
      parts.push(plainBytes);
      chunkIndex += 1n;
      if (isFinal) seenFinal = true;
    }

    if (!seenFinal) throw new Error("Stream ended without a verified final chunk.");
    if (totalDecrypted !== meta.size) throw new Error("Decrypted size mismatch.");

    return { meta, parts, burnToken };
  }

  async function run() {
    const dropId = location.pathname.replace(/^\\/+|\\/+$/g, "");
    if (!/^[A-Za-z0-9_-]{16,64}$/.test(dropId)) {
      setStatus("Invalid drop link.", "error");
      return;
    }

    const fragment = location.hash ? location.hash.slice(1) : "";
    let masterKey;
    try {
      masterKey = decodeBase64Url32(fragment);
    } catch (err) {
      setStatus(err instanceof Error ? err.message : "Missing decryption key in #fragment.", "error");
      return;
    }

    setStatus("Fetching encrypted drop...");
    let res;
    try {
      res = await fetch("/v1/drops/" + encodeURIComponent(dropId), {
        cache: "no-store",
        credentials: "omit",
        referrerPolicy: "no-referrer",
      });
    } catch {
      setStatus("Network error while fetching drop.", "error");
      return;
    }

    if (res.status === 404) {
      setStatus("Drop not found, already deleted, or expired.", "error");
      return;
    }
    if (!res.ok) {
      setStatus("Relay returned HTTP " + res.status + ".", "error");
      return;
    }

    setStatus("Decrypting locally in your browser...");
    let decrypted;
    try {
      const buf = await res.arrayBuffer();
      decrypted = await decryptEnvelope(buf, masterKey);
    } catch (err) {
      setStatus(err instanceof Error ? err.message : "Decryption failed.", "error");
      return;
    }

    const safeName = sanitizeFilename(decrypted.meta.name);
    const isSafeImage = SAFE_IMAGE_MIMES.has(decrypted.meta.mime.toLowerCase());
    const blobType = isSafeImage ? decrypted.meta.mime.toLowerCase() : "application/octet-stream";
    const blob = new Blob(decrypted.parts, { type: blobType });
    activeBlobUrl = URL.createObjectURL(blob);
    burnTokenB64 = encodeBase64Url(decrypted.burnToken);

    filenameEl.textContent = safeName;
    submetaEl.textContent = decrypted.meta.mime + " · " + formatBytes(decrypted.meta.size);
    downloadBtn.href = activeBlobUrl;
    downloadBtn.download = safeName;

    if (isSafeImage) {
      const img = document.createElement("img");
      img.src = activeBlobUrl;
      img.alt = safeName;
      previewEl.appendChild(img);
      previewEl.classList.remove("hidden");
    }

    burnBtn.addEventListener("click", async () => {
      if (!burnTokenB64) return;
      burnBtn.disabled = true;
      setStatus("Deleting drop from relay...");
      try {
        const delRes = await fetch("/v1/drops/" + encodeURIComponent(dropId), {
          method: "DELETE",
          headers: { "X-Sluss-Burn-Token": burnTokenB64 },
          cache: "no-store",
          credentials: "omit",
          referrerPolicy: "no-referrer",
        });
        if (delRes.ok || delRes.status === 404) {
          setStatus("Drop permanently deleted from relay.", "ok");
          burnBtn.classList.add("hidden");
          burnTokenB64 = null;
        } else {
          burnBtn.disabled = false;
          setStatus("Failed to delete drop (HTTP " + delRes.status + ").", "error");
        }
      } catch {
        burnBtn.disabled = false;
        setStatus("Network error while deleting drop.", "error");
      }
    });

    cardEl.classList.remove("hidden");
    setStatus("Decrypted & verified locally. Key never left this browser.", "ok");
  }

  window.addEventListener("pagehide", () => {
    if (activeBlobUrl) URL.revokeObjectURL(activeBlobUrl);
  });

  run();
})();`;

const VIEWER_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>sluss — Encrypted Drop</title>
<style>${VIEWER_CSS}</style>
</head>
<body>
<main>
  <header>
    <h1>sluss</h1>
    <span class="badge">Zero-Knowledge E2EE</span>
  </header>
  <p id="status" class="status">Initializing WebCrypto...</p>
  <section id="card" class="hidden">
    <div class="meta">
      <div id="filename" class="filename"></div>
      <div id="submeta" class="submeta"></div>
    </div>
    <div id="preview" class="preview hidden"></div>
    <div class="actions">
      <a id="download-btn" class="btn btn-primary" href="#">Download</a>
      <button id="burn-btn" class="btn btn-danger" type="button">Radera nu</button>
    </div>
  </section>
  <footer>Decrypted locally via WebCrypto API (sluss-v1). The server never sees the key or file contents.</footer>
</main>
<script>${VIEWER_JS}</script>
</body>
</html>`;

const textEncoder = new TextEncoder();

async function cspSha256(content: string): Promise<string> {
  const bytes = textEncoder.encode(content);
  const buf = new Uint8Array(bytes.byteLength);
  buf.set(bytes);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
  let bin = "";
  for (let i = 0; i < digest.length; i++) {
    bin += String.fromCharCode(digest[i]!);
  }
  return `'sha256-${btoa(bin)}'`;
}

let cachedCspPromise: Promise<string> | null = null;

export function getViewerCsp(): Promise<string> {
  if (!cachedCspPromise) {
    cachedCspPromise = Promise.all([cspSha256(VIEWER_JS), cspSha256(VIEWER_CSS)]).then(
      ([scriptHash, styleHash]) =>
        [
          "default-src 'none'",
          `script-src ${scriptHash}`,
          `style-src ${styleHash}`,
          "connect-src 'self'",
          "img-src blob:",
          "media-src blob:",
          "frame-ancestors 'none'",
          "base-uri 'none'",
          "form-action 'none'",
        ].join("; "),
    );
  }
  return cachedCspPromise;
}

export async function renderViewerResponse(): Promise<Response> {
  const csp = await getViewerCsp();
  return new Response(VIEWER_HTML, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": csp,
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Cache-Control": "no-store",
    },
  });
}
