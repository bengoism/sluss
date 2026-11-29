#!/usr/bin/env bun
import { runCli } from "./index.ts";

try {
  await runCli(process.argv.slice(2));
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`sluss error: ${message}`);
  process.exit(1);
}
