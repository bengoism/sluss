import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export interface SlussConfig {
  url: string;
  token: string;
}

export function getConfigPath(): string {
  if (process.env.SLUSS_CONFIG && process.env.SLUSS_CONFIG.trim().length > 0) {
    return process.env.SLUSS_CONFIG.trim();
  }
  const xdg = process.env.XDG_CONFIG_HOME;
  if (xdg && xdg.trim().length > 0) {
    return join(xdg.trim(), "sluss", "config.json");
  }
  return join(homedir(), ".config", "sluss", "config.json");
}

export function normalizeRelayUrl(raw: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new Error(`Invalid relay URL: ${raw}`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Relay URL must use https:// (or http:// for local dev), got ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Relay URL must not include embedded credentials");
  }
  return parsed.origin;
}

export async function loadConfig(): Promise<Partial<SlussConfig>> {
  const path = getConfigPath();
  let fileConfig: Partial<SlussConfig> = {};
  try {
    const raw = await readFile(path, "utf8");
    const parsed = JSON.parse(raw) as unknown;
    if (typeof parsed === "object" && parsed !== null) {
      const obj = parsed as Record<string, unknown>;
      if (typeof obj.url === "string" && obj.url.trim()) {
        fileConfig.url = normalizeRelayUrl(obj.url);
      }
      if (typeof obj.token === "string" && obj.token.trim()) {
        fileConfig.token = obj.token.trim();
      }
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== "ENOENT") {
      throw new Error(`Failed to read config at ${path}: ${(err as Error).message}`);
    }
  }

  return {
    url: process.env.SLUSS_URL ? normalizeRelayUrl(process.env.SLUSS_URL) : fileConfig.url,
    token: process.env.SLUSS_TOKEN?.trim() || fileConfig.token,
  };
}

export async function saveConfig(config: SlussConfig): Promise<string> {
  const path = getConfigPath();
  const dir = dirname(path);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  await chmod(dir, 0o700).catch(() => {});

  const normalized: SlussConfig = {
    url: normalizeRelayUrl(config.url),
    token: config.token.trim(),
  };

  await writeFile(path, `${JSON.stringify(normalized, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  await chmod(path, 0o600);
  return path;
}

export function formatAgentSnippet(relayUrl: string): string {
  const host = new URL(relayUrl).host;
  return [
    `- When the user pastes a \`https://${host}/...#...\` link, run \`sluss get "<url>"\` to decrypt it to \`/tmp/sluss/\` (auto-extracts \`.zip\`) and inspect the resulting local file path(s).`,
    `- To send a local file/screenshot back to the user's phone, run \`sluss put <path>\` and paste the link.`,
  ].join("\n");
}
