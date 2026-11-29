import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import {
  bytesToHex,
  computeBurnTokenHash,
  deriveSubkeys,
  encodeBurnToken,
  encodeMasterKey,
  encryptBytes,
  type SlussMetadata,
} from "../src/index.ts";

interface VectorSpec {
  id: string;
  description: string;
  masterKeyHex: string;
  saltHex: string;
  chunkSize: number;
  metadata: SlussMetadata;
  plaintext: Uint8Array;
}

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function deterministicBytes(length: number, seed: number): Uint8Array {
  const out = new Uint8Array(length);
  let state = seed >>> 0;
  for (let i = 0; i < length; i++) {
    // xorshift32
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    out[i] = state & 0xff;
  }
  return out;
}

const enc = new TextEncoder();

const SPECS: VectorSpec[] = [
  {
    id: "empty-file",
    description: "0-byte empty file (emits 1 empty data chunk with i=1, is_final=1)",
    masterKeyHex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    saltHex: "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
    chunkSize: 1048576,
    metadata: {
      v: 1,
      name: "empty.txt",
      mime: "text/plain",
      size: 0,
      createdAt: "2026-11-29T10:00:00Z",
    },
    plaintext: new Uint8Array(0),
  },
  {
    id: "small-text",
    description: "Small UTF-8 text payload in a single chunk",
    masterKeyHex: "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
    saltHex: "0123456789abcdef0123456789abcdef",
    chunkSize: 1048576,
    metadata: {
      v: 1,
      name: "hello.txt",
      mime: "text/plain; charset=utf-8",
      size: enc.encode("Hello from sluss-v1! Zero-knowledge airlock.\n").byteLength,
      createdAt: "2026-11-29T10:05:00Z",
    },
    plaintext: enc.encode("Hello from sluss-v1! Zero-knowledge airlock.\n"),
  },
  {
    id: "multi-chunk-4096",
    description: "Multi-chunk binary payload (10000 bytes with chunk_size=4096 -> 3 chunks)",
    masterKeyHex: "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef",
    saltHex: "f0e1d2c3b4a5968778695a4b3c2d1e0f",
    chunkSize: 4096,
    metadata: {
      v: 1,
      name: "payload.bin",
      mime: "application/octet-stream",
      size: 10000,
      createdAt: "2026-11-29T10:10:00Z",
    },
    plaintext: deterministicBytes(10000, 0x51a55101),
  },
  {
    id: "swedish-utf8-filename",
    description: "Swedish UTF-8 filename (skärmdump-åäö.png) with binary image-like header",
    masterKeyHex: "5a".repeat(16) + "a5".repeat(16),
    saltHex: "11223344556677889900aabbccddeeff",
    chunkSize: 4096,
    metadata: {
      v: 1,
      name: "skärmdump-åäö.png",
      mime: "image/png",
      size: 64,
      createdAt: "2026-11-29T10:15:00Z",
    },
    plaintext: (() => {
      const b = deterministicBytes(64, 0x89504e47);
      // PNG magic header bytes
      b.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
      return b;
    })(),
  },
];

async function main(): Promise<void> {
  const vectors = [];

  for (const spec of SPECS) {
    const masterKey = fromHex(spec.masterKeyHex);
    const salt = fromHex(spec.saltHex);
    const subkeys = await deriveSubkeys(masterKey, salt);
    const burnTokenHash = await computeBurnTokenHash(subkeys.burnToken);

    const encrypted = await encryptBytes(spec.plaintext, {
      masterKey,
      salt,
      chunkSize: spec.chunkSize,
      metadata: spec.metadata,
    });

    vectors.push({
      id: spec.id,
      description: spec.description,
      master_key_hex: spec.masterKeyHex,
      master_key_b64url: encodeMasterKey(masterKey),
      salt_hex: spec.saltHex,
      chunk_size: spec.chunkSize,
      derived: {
        meta_key_hex: bytesToHex(subkeys.metaKeyRaw),
        data_key_hex: bytesToHex(subkeys.dataKeyRaw),
        nonce_prefix_hex: bytesToHex(subkeys.noncePrefix),
        burn_token_hex: bytesToHex(subkeys.burnToken),
        burn_token_b64url: encodeBurnToken(subkeys.burnToken),
        burn_token_sha256_hex: burnTokenHash,
      },
      metadata: spec.metadata,
      plaintext_hex: bytesToHex(spec.plaintext),
      ciphertext_hex: bytesToHex(encrypted.ciphertext),
    });
  }

  const output = {
    format: "sluss-v1",
    version: 1,
    generated_by: "packages/crypto/scripts/generate-vectors.ts",
    vectors,
  };

  const outPath = resolve(import.meta.dir, "../../../spec/vectors.json");
  await mkdir(dirname(outPath), { recursive: true });
  await writeFile(outPath, `${JSON.stringify(output, null, 2)}\n`, "utf8");
  console.log(`Wrote ${vectors.length} golden vectors to ${outPath}`);
}

await main();
