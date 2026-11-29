import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { handleRequest } from "../../worker/src/index.ts";
import { createTestEnv } from "../../worker/tests/mock-env.ts";
import { createTestZip } from "./zip.test.ts";

const CLI_BIN_TS = resolve(import.meta.dir, "../src/bin.ts");
const UPLOAD_TOKEN = "e2e-secret-upload-token";

let server: ReturnType<typeof Bun.serve>;
let relayUrl: string;
let workDir: string;
let configPath: string;
let testState: ReturnType<typeof createTestEnv>;

async function runSluss(
  args: string[],
  envOverrides: Record<string, string | undefined> = {},
): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined) env[k] = v;
  }
  env.SLUSS_CONFIG = configPath;
  delete env.SLUSS_URL;
  delete env.SLUSS_TOKEN;
  for (const [k, v] of Object.entries(envOverrides)) {
    if (v === undefined) {
      delete env[k];
    } else {
      env[k] = v;
    }
  }

  const proc = Bun.spawn(["bun", "run", CLI_BIN_TS, ...args], {
    env,
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { stdout: stdout.trim(), stderr: stderr.trim(), exitCode };
}

beforeAll(async () => {
  workDir = await mkdtemp(join(tmpdir(), "sluss-e2e-"));
  configPath = join(workDir, "config", "config.json");
  testState = createTestEnv({ SLUSS_UPLOAD_TOKENS: UPLOAD_TOKEN });

  server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch(req) {
      return handleRequest(req, testState.env);
    },
  });
  relayUrl = `http://127.0.0.1:${server.port}`;
});

afterAll(async () => {
  server?.stop(true);
  if (workDir) {
    await rm(workDir, { recursive: true, force: true });
  }
});

describe("E2E: sluss CLI against local Worker relay", () => {
  test("sluss init writes 0600 config and prints 3-line agent snippet", async () => {
    const res = await runSluss(["init", "--url", relayUrl, "--token", UPLOAD_TOKEN]);
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toContain("AGENTS.md");
    expect(res.stdout).toContain(`127.0.0.1:${server.port}`);
    expect(existsSync(configPath)).toBe(true);

    const fileStat = await stat(configPath);
    expect(fileStat.mode & 0o777).toBe(0o600);
  });

  test("put -> get round-trip with Swedish UTF-8 filename and multi-chunk (>1 MiB) binary", async () => {
    // 1.3 MiB binary payload (spans 2 chunks at default 1 MiB chunk_size)
    const payload = new Uint8Array(1_350_000);
    for (let i = 0; i < payload.byteLength; i++) {
      payload[i] = (i * 73 + 19) & 0xff;
    }
    const srcFile = join(workDir, "skärmdump-åäö.png");
    await writeFile(srcFile, payload);

    const putRes = await runSluss(["put", srcFile, "--ttl", "15m", "--json"]);
    expect(putRes.exitCode).toBe(0);
    const putData = JSON.parse(putRes.stdout) as { id: string; url: string; size: number };
    expect(putData.size).toBe(payload.byteLength);
    expect(putData.url).toContain(`/${putData.id}#`);

    // Ensure R2 contains ciphertext, NOT plaintext filename or payload bytes
    const storedCipher = testState.bucket.objects.get(`drops/${putData.id}`);
    expect(storedCipher).toBeDefined();
    expect(new TextDecoder("latin1").decode(storedCipher!.subarray(0, 5))).toBe("SLUS1");
    expect(new TextDecoder("latin1").decode(storedCipher!)).not.toContain("skärmdump");

    // Get to custom --out dir
    const outDir = join(workDir, "out-img");
    const getRes = await runSluss(["get", putData.url, "--out", outDir, "--json"]);
    expect(getRes.exitCode).toBe(0);
    const getData = JSON.parse(getRes.stdout) as {
      path: string;
      name: string;
      mime: string;
      size: number;
      burned: boolean;
    };
    expect(getData.name).toBe("skärmdump-åäö.png");
    expect(getData.mime).toBe("image/png");
    expect(getData.size).toBe(payload.byteLength);
    expect(getData.burned).toBe(false);

    const downloaded = new Uint8Array(await readFile(getData.path));
    expect(downloaded).toEqual(payload);
  });

  test("put -> get auto-extracts .zip and supports --no-extract", async () => {
    const zipBytes = createTestZip([
      {
        name: "logs/app.log",
        data: new TextEncoder().encode("ERROR: something happened\n"),
        compress: true,
      },
      {
        name: "summary.txt",
        data: new TextEncoder().encode("All systems nominal\n"),
        compress: true,
      },
    ]);
    const srcZip = join(workDir, "bundle.zip");
    await writeFile(srcZip, zipBytes);

    const putRes = await runSluss(["put", srcZip]);
    expect(putRes.exitCode).toBe(0);
    const dropUrl = putRes.stdout;

    // Default get auto-extracts .zip
    const out1 = join(workDir, "out-zip-1");
    const get1 = await runSluss(["get", dropUrl, "--out", out1, "--json"]);
    expect(get1.exitCode).toBe(0);
    const data1 = JSON.parse(get1.stdout) as {
      path: string;
      extractedDir: string;
      extractedFiles: string[];
    };
    expect(data1.extractedDir).toBe(join(out1, "extracted"));
    expect(data1.extractedFiles).toHaveLength(2);
    expect(await readFile(join(out1, "extracted", "logs/app.log"), "utf8")).toBe(
      "ERROR: something happened\n",
    );

    // --no-extract keeps .zip unextracted
    const out2 = join(workDir, "out-zip-2");
    const get2 = await runSluss(["get", dropUrl, "--out", out2, "--json", "--no-extract"]);
    expect(get2.exitCode).toBe(0);
    const data2 = JSON.parse(get2.stdout) as { extractedDir: string | null };
    expect(data2.extractedDir).toBeNull();
    expect(existsSync(join(out2, "extracted"))).toBe(false);
  });

  test("get rejects malicious zip-slip .zip archive and does not burn on failure", async () => {
    const evilZip = join(workDir, "evil.zip");
    await writeFile(
      evilZip,
      createTestZip([
        {
          name: "../../escape.txt",
          data: new TextEncoder().encode("nope"),
          compress: true,
        },
      ]),
    );

    const putRes = await runSluss(["put", evilZip, "--json"]);
    expect(putRes.exitCode).toBe(0);
    const { id, url } = JSON.parse(putRes.stdout) as { id: string; url: string };

    const outDir = join(workDir, "out-evil");
    const getRes = await runSluss(["get", url, "--out", outDir, "--burn"]);
    expect(getRes.exitCode).not.toBe(0);
    expect(getRes.stderr).toContain("unsafe path segment");
    expect(existsSync(join(outDir, "extracted"))).toBe(false);
    // Drop was NOT burned because extraction failed before burn step
    expect(testState.bucket.objects.has(`drops/${id}`)).toBe(true);
  });

  test("get --burn deletes drop only after verified decryption", async () => {
    const src = join(workDir, "burn-me.txt");
    await writeFile(src, "burn after reading");

    const putRes = await runSluss(["put", src, "--json"]);
    expect(putRes.exitCode).toBe(0);
    const { id, url } = JSON.parse(putRes.stdout) as { id: string; url: string };

    const outDir = join(workDir, "out-burn");
    const get1 = await runSluss(["get", url, "--out", outDir, "--burn", "--json"]);
    expect(get1.exitCode).toBe(0);
    const data1 = JSON.parse(get1.stdout) as { path: string; burned: boolean };
    expect(data1.burned).toBe(true);
    expect(await readFile(data1.path, "utf8")).toBe("burn after reading");
    expect(testState.bucket.objects.has(`drops/${id}`)).toBe(false);

    // Second get fails with 404
    const get2 = await runSluss(["get", url, "--out", join(workDir, "out-burn-2")]);
    expect(get2.exitCode).not.toBe(0);
    expect(get2.stderr).toContain("not found");
  });

  test("sluss rm works both with #key burn_token (no upload token) and with bare ID (Bearer auth)", async () => {
    const src = join(workDir, "rm-test.txt");
    await writeFile(src, "remove me");

    // Case 1: receiver deletes via URL + #key without any upload token configured
    const put1 = await runSluss(["put", src, "--json"]);
    expect(put1.exitCode).toBe(0);
    const d1 = JSON.parse(put1.stdout) as { id: string; url: string };

    const rm1 = await runSluss(["rm", d1.url, "--json"], {
      SLUSS_CONFIG: join(workDir, "nonexistent-config.json"),
    });
    expect(rm1.exitCode).toBe(0);
    expect(JSON.parse(rm1.stdout)).toEqual({
      deleted: true,
      id: d1.id,
      auth: "burn_token",
    });
    expect(testState.bucket.objects.has(`drops/${d1.id}`)).toBe(false);

    // Case 2: uploader deletes via bare ID using configured Bearer token
    const put2 = await runSluss(["put", src, "--json"]);
    expect(put2.exitCode).toBe(0);
    const d2 = JSON.parse(put2.stdout) as { id: string };

    const rm2 = await runSluss(["rm", d2.id, "--json"]);
    expect(rm2.exitCode).toBe(0);
    expect(JSON.parse(rm2.stdout)).toEqual({
      deleted: true,
      id: d2.id,
      auth: "bearer",
    });
    expect(testState.bucket.objects.has(`drops/${d2.id}`)).toBe(false);
  });
});
