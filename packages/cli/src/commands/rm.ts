import {
  deriveBurnToken,
  encodeBurnToken,
  HEADER_BYTES,
  parseHeader,
} from "@sluss/crypto";
import { loadConfig, normalizeRelayUrl } from "../config.ts";
import { parseRmTarget } from "../url.ts";

export interface RmOptions {
  target: string;
  url?: string;
  token?: string;
  json?: boolean;
}

async function fetchSaltFromDropHeader(origin: string, dropId: string): Promise<Uint8Array> {
  const res = await fetch(`${origin}/v1/drops/${encodeURIComponent(dropId)}`, {
    method: "GET",
    cache: "no-store",
    referrerPolicy: "no-referrer",
  });
  if (res.status === 404) {
    throw new Error(`Drop not found or already deleted: ${dropId}`);
  }
  if (!res.ok || !res.body) {
    throw new Error(`Failed to fetch drop header (HTTP ${res.status})`);
  }

  const reader = res.body.getReader();
  const buf = new Uint8Array(HEADER_BYTES);
  let offset = 0;
  try {
    while (offset < HEADER_BYTES) {
      const { done, value } = await reader.read();
      if (done) break;
      const take = Math.min(value.byteLength, HEADER_BYTES - offset);
      buf.set(value.subarray(0, take), offset);
      offset += take;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }

  if (offset < HEADER_BYTES) {
    throw new Error("Drop header truncated while deriving burn token");
  }
  const header = parseHeader(buf);
  return header.salt;
}

export async function runRm(opts: RmOptions): Promise<void> {
  const parsed = parseRmTarget(opts.target);
  const config = await loadConfig();

  const origin =
    parsed.origin ??
    (opts.url ? normalizeRelayUrl(opts.url) : config.url);
  if (!origin) {
    throw new Error(
      "Relay URL required when passing a bare drop ID. Run `sluss init` or pass --url.",
    );
  }

  const token = opts.token?.trim() || config.token;
  const deleteEndpoint = `${origin}/v1/drops/${encodeURIComponent(parsed.dropId)}`;

  // 1. Try Bearer auth first if token is available and either bare ID or matching configured relay
  const canTryBearer =
    Boolean(token) &&
    (parsed.origin === null ||
      opts.token !== undefined ||
      config.url === parsed.origin);

  if (canTryBearer && token) {
    const res = await fetch(deleteEndpoint, {
      method: "DELETE",
      headers: {
        Authorization: `Bearer ${token}`,
      },
      cache: "no-store",
      referrerPolicy: "no-referrer",
    });

    if (res.ok) {
      if (opts.json) {
        console.log(JSON.stringify({ deleted: true, id: parsed.dropId, auth: "bearer" }, null, 2));
      } else {
        console.log(`Deleted drop ${parsed.dropId}`);
      }
      return;
    }

    if (res.status === 404) {
      throw new Error(`Drop not found or already deleted: ${parsed.dropId}`);
    }

    // If unauthorized with Bearer and we have #key, fall through to burn_token auth
    if ((res.status !== 401 && res.status !== 403) || !parsed.masterKey) {
      const errText = await res.text().catch(() => "");
      throw new Error(`Failed to delete drop (HTTP ${res.status}): ${errText}`);
    }
  }

  // 2. Burn using #key-derived burn_token (works for receivers without an upload token)
  if (!parsed.masterKey) {
    throw new Error(
      "Cannot delete drop without either a matching upload token or the full URL including #<key>.",
    );
  }

  const salt = await fetchSaltFromDropHeader(origin, parsed.dropId);
  const burnToken = await deriveBurnToken(parsed.masterKey, salt);

  const burnRes = await fetch(deleteEndpoint, {
    method: "DELETE",
    headers: {
      "X-Sluss-Burn-Token": encodeBurnToken(burnToken),
    },
    cache: "no-store",
    referrerPolicy: "no-referrer",
  });

  if (burnRes.status === 404) {
    throw new Error(`Drop not found or already deleted: ${parsed.dropId}`);
  }
  if (!burnRes.ok) {
    const errText = await burnRes.text().catch(() => "");
    throw new Error(`Failed to delete drop with burn token (HTTP ${burnRes.status}): ${errText}`);
  }

  if (opts.json) {
    console.log(JSON.stringify({ deleted: true, id: parsed.dropId, auth: "burn_token" }, null, 2));
  } else {
    console.log(`Deleted drop ${parsed.dropId}`);
  }
}
