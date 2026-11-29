import { createInterface } from "node:readline/promises";
import { formatAgentSnippet, normalizeRelayUrl, saveConfig } from "../config.ts";

export interface InitOptions {
  url?: string;
  token?: string;
  json?: boolean;
}

async function promptLine(question: string): Promise<string> {
  const rl = createInterface({
    input: process.stdin,
    output: process.stderr,
  });
  try {
    return (await rl.question(question)).trim();
  } finally {
    rl.close();
  }
}

export async function runInit(opts: InitOptions): Promise<void> {
  let url = opts.url ?? process.env.SLUSS_URL;
  let token = opts.token ?? process.env.SLUSS_TOKEN;

  if ((!url || !token) && process.stdin.isTTY) {
    if (!url) {
      url = await promptLine("Relay URL (e.g. https://sluss.example.com): ");
    }
    if (!token) {
      token = await promptLine("Upload token: ");
    }
  }

  if (!url) {
    throw new Error("Missing relay URL. Pass --url <url> or set SLUSS_URL.");
  }
  if (!token) {
    throw new Error("Missing upload token. Pass --token <token> or set SLUSS_TOKEN.");
  }

  const normalizedUrl = normalizeRelayUrl(url);
  const configPath = await saveConfig({ url: normalizedUrl, token });
  const snippet = formatAgentSnippet(normalizedUrl);

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          configPath,
          url: normalizedUrl,
          snippet,
        },
        null,
        2,
      ),
    );
    return;
  }

  console.log(`Saved sluss config to ${configPath} (mode 0600).`);
  console.log("");
  console.log("Add these lines to your AGENTS.md / CLAUDE.md:");
  console.log("");
  console.log(snippet);
}
