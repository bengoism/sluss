import { runGet } from "./commands/get.ts";
import { runInit } from "./commands/init.ts";
import { runPut } from "./commands/put.ts";
import { runRm } from "./commands/rm.ts";

export const CLI_VERSION = "0.1.0";

const HELP_TEXT = `sluss ${CLI_VERSION} — Zero-knowledge encrypted file airlock

Usage:
  sluss init [--url <url>] [--token <token>] [--json]
  sluss put <file> [--ttl 1h] [--burn] [--max-downloads N] [--json] [--url <url>] [--token <token>]
  sluss get <url> [--out <dir>] [--burn] [--no-extract] [--json]
  sluss rm <url-or-id> [--url <url>] [--token <token>] [--json]

Options:
  -h, --help      Show this help message
  -v, --version   Show version
`;

function nextFlagValue(args: string[], i: number, flag: string): string {
  const val = args[i + 1];
  if (val === undefined) {
    throw new Error(`Flag ${flag} requires a value`);
  }
  return val;
}

export async function runCli(argv: string[]): Promise<void> {
  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
    console.log(HELP_TEXT);
    return;
  }
  if (cmd === "-v" || cmd === "--version") {
    console.log(CLI_VERSION);
    return;
  }

  const rest = argv.slice(1);

  if (cmd === "init") {
    let url: string | undefined;
    let token: string | undefined;
    let json = false;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i]!;
      if (arg === "--url") {
        url = nextFlagValue(rest, i++, arg);
      } else if (arg === "--token") {
        token = nextFlagValue(rest, i++, arg);
      } else if (arg === "--json") {
        json = true;
      } else if (arg === "-h" || arg === "--help") {
        console.log("Usage: sluss init [--url <url>] [--token <token>] [--json]");
        return;
      } else {
        throw new Error(`Unknown argument for init: ${arg}`);
      }
    }

    await runInit({ url, token, json });
    return;
  }

  if (cmd === "put") {
    let filePath: string | undefined;
    let ttl: string | undefined;
    let burn = false;
    let maxDownloads: number | undefined;
    let json = false;
    let url: string | undefined;
    let token: string | undefined;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i]!;
      if (arg === "--ttl") {
        ttl = nextFlagValue(rest, i++, arg);
      } else if (arg === "--burn") {
        burn = true;
      } else if (arg === "--max-downloads") {
        const raw = nextFlagValue(rest, i++, arg);
        const parsed = Number(raw);
        if (!Number.isInteger(parsed) || parsed < 1) {
          throw new Error(`Invalid --max-downloads value: ${raw}`);
        }
        maxDownloads = parsed;
      } else if (arg === "--json") {
        json = true;
      } else if (arg === "--url") {
        url = nextFlagValue(rest, i++, arg);
      } else if (arg === "--token") {
        token = nextFlagValue(rest, i++, arg);
      } else if (arg === "-h" || arg === "--help") {
        console.log(
          "Usage: sluss put <file> [--ttl 1h] [--burn] [--max-downloads N] [--json] [--url <url>] [--token <token>]",
        );
        return;
      } else if (arg.startsWith("-")) {
        throw new Error(`Unknown flag for put: ${arg}`);
      } else if (!filePath) {
        filePath = arg;
      } else {
        throw new Error(`Unexpected positional argument for put: ${arg}`);
      }
    }

    if (!filePath) {
      throw new Error("Usage: sluss put <file> [--ttl 1h] [--burn] [--max-downloads N] [--json]");
    }

    await runPut({ filePath, ttl, burn, maxDownloads, json, url, token });
    return;
  }

  if (cmd === "get") {
    let url: string | undefined;
    let outDir: string | undefined;
    let burn = false;
    let noExtract = false;
    let json = false;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i]!;
      if (arg === "--out" || arg === "-o") {
        outDir = nextFlagValue(rest, i++, arg);
      } else if (arg === "--burn") {
        burn = true;
      } else if (arg === "--no-extract") {
        noExtract = true;
      } else if (arg === "--json") {
        json = true;
      } else if (arg === "-h" || arg === "--help") {
        console.log("Usage: sluss get <url> [--out <dir>] [--burn] [--no-extract] [--json]");
        return;
      } else if (arg.startsWith("-")) {
        throw new Error(`Unknown flag for get: ${arg}`);
      } else if (!url) {
        url = arg;
      } else {
        throw new Error(`Unexpected positional argument for get: ${arg}`);
      }
    }

    if (!url) {
      throw new Error("Usage: sluss get <url> [--out <dir>] [--burn] [--no-extract] [--json]");
    }

    await runGet({ url, outDir, burn, noExtract, json });
    return;
  }

  if (cmd === "rm") {
    let target: string | undefined;
    let url: string | undefined;
    let token: string | undefined;
    let json = false;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i]!;
      if (arg === "--url") {
        url = nextFlagValue(rest, i++, arg);
      } else if (arg === "--token") {
        token = nextFlagValue(rest, i++, arg);
      } else if (arg === "--json") {
        json = true;
      } else if (arg === "-h" || arg === "--help") {
        console.log("Usage: sluss rm <url-or-id> [--url <url>] [--token <token>] [--json]");
        return;
      } else if (arg.startsWith("-")) {
        throw new Error(`Unknown flag for rm: ${arg}`);
      } else if (!target) {
        target = arg;
      } else {
        throw new Error(`Unexpected positional argument for rm: ${arg}`);
      }
    }

    if (!target) {
      throw new Error("Usage: sluss rm <url-or-id> [--url <url>] [--token <token>] [--json]");
    }

    await runRm({ target, url, token, json });
    return;
  }

  throw new Error(`Unknown command: '${cmd}'. Run 'sluss --help' for usage.`);
}
