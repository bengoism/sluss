import { decodeMasterKey } from "@sluss/crypto";

export const DROP_ID_RE = /^[A-Za-z0-9_-]{16,64}$/;

export interface ParsedDropUrl {
  origin: string;
  dropId: string;
  masterKey: Uint8Array;
  encodedKey: string;
}

export interface ParsedRmTarget {
  origin: string | null;
  dropId: string;
  masterKey: Uint8Array | null;
}

/**
 * Parse a full drop URL of the form `https://<host>/<id>#<key>`.
 */
export function parseDropUrl(rawUrl: string): ParsedDropUrl {
  let url: URL;
  try {
    url = new URL(rawUrl.trim());
  } catch {
    throw new Error(`Invalid sluss drop URL: ${rawUrl}`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error(`Unsupported URL protocol: ${url.protocol}`);
  }
  const dropId = url.pathname.replace(/^\/+|\/+$/g, "");
  if (!DROP_ID_RE.test(dropId)) {
    throw new Error(`Invalid drop ID in URL path: '${dropId}'`);
  }
  const encodedKey = url.hash.startsWith("#") ? url.hash.slice(1) : "";
  if (!encodedKey) {
    throw new Error("Drop URL is missing decryption key in #fragment");
  }
  const masterKey = decodeMasterKey(encodedKey);
  return {
    origin: url.origin,
    dropId,
    masterKey,
    encodedKey,
  };
}

/**
 * Parse either a full drop URL (`https://<host>/<id>[#<key>]`) or a bare `<id>`.
 */
export function parseRmTarget(input: string): ParsedRmTarget {
  const trimmed = input.trim();
  if (DROP_ID_RE.test(trimmed)) {
    return {
      origin: null,
      dropId: trimmed,
      masterKey: null,
    };
  }

  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new Error(`Invalid drop URL or ID: ${input}`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error(`Unsupported URL protocol: ${url.protocol}`);
  }
  const dropId = url.pathname.replace(/^\/+|\/+$/g, "");
  if (!DROP_ID_RE.test(dropId)) {
    throw new Error(`Invalid drop ID in URL path: '${dropId}'`);
  }
  const encodedKey = url.hash.startsWith("#") ? url.hash.slice(1) : "";
  const masterKey = encodedKey ? decodeMasterKey(encodedKey) : null;

  return {
    origin: url.origin,
    dropId,
    masterKey,
  };
}
