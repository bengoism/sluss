import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  bytesToHex,
  computeBurnTokenHash,
  decodeBurnToken,
  decodeMasterKey,
  decryptBytes,
  deriveSubkeys,
  encodeBurnToken,
  encodeMasterKey,
  encryptBytes,
  hexToBytes,
  type SlussMetadata,
} from "../src/index.ts";

interface GoldenVector {
  id: string;
  description: string;
  master_key_hex: string;
  master_key_b64url: string;
  salt_hex: string;
  chunk_size: number;
  derived: {
    meta_key_hex: string;
    data_key_hex: string;
    nonce_prefix_hex: string;
    burn_token_hex: string;
    burn_token_b64url: string;
    burn_token_sha256_hex: string;
  };
  metadata: SlussMetadata;
  plaintext_hex: string;
  ciphertext_hex: string;
}

interface VectorFile {
  format: string;
  version: number;
  vectors: GoldenVector[];
}

const vectorsPath = resolve(import.meta.dir, "../../../spec/vectors.json");
const vectorFile = JSON.parse(readFileSync(vectorsPath, "utf8")) as VectorFile;

describe("spec/vectors.json golden vectors", () => {
  test("contains expected golden test cases", () => {
    expect(vectorFile.format).toBe("sluss-v1");
    expect(vectorFile.version).toBe(1);
    const ids = vectorFile.vectors.map((v) => v.id);
    expect(ids).toContain("empty-file");
    expect(ids).toContain("small-text");
    expect(ids).toContain("multi-chunk-4096");
    expect(ids).toContain("swedish-utf8-filename");
  });

  for (const vec of vectorFile.vectors) {
    test(`vector '${vec.id}': HKDF subkeys, encrypt determinism, and decrypt round-trip`, async () => {
      const masterKey = hexToBytes(vec.master_key_hex);
      const salt = hexToBytes(vec.salt_hex);
      const plaintext = hexToBytes(vec.plaintext_hex);
      const expectedCiphertext = hexToBytes(vec.ciphertext_hex);

      // Master key encoding
      expect(encodeMasterKey(masterKey)).toBe(vec.master_key_b64url);
      expect(decodeMasterKey(vec.master_key_b64url)).toEqual(masterKey);

      // HKDF subkey derivation
      const subkeys = await deriveSubkeys(masterKey, salt);
      expect(bytesToHex(subkeys.metaKeyRaw)).toBe(vec.derived.meta_key_hex);
      expect(bytesToHex(subkeys.dataKeyRaw)).toBe(vec.derived.data_key_hex);
      expect(bytesToHex(subkeys.noncePrefix)).toBe(vec.derived.nonce_prefix_hex);
      expect(bytesToHex(subkeys.burnToken)).toBe(vec.derived.burn_token_hex);
      expect(encodeBurnToken(subkeys.burnToken)).toBe(vec.derived.burn_token_b64url);
      expect(decodeBurnToken(vec.derived.burn_token_b64url)).toEqual(subkeys.burnToken);
      expect(await computeBurnTokenHash(subkeys.burnToken)).toBe(
        vec.derived.burn_token_sha256_hex,
      );

      // Deterministic encryption produces exact golden ciphertext
      const encrypted = await encryptBytes(plaintext, {
        masterKey,
        salt,
        chunkSize: vec.chunk_size,
        metadata: vec.metadata,
      });
      expect(bytesToHex(encrypted.ciphertext)).toBe(vec.ciphertext_hex);
      expect(encrypted.burnTokenHash).toBe(vec.derived.burn_token_sha256_hex);

      // Decryption of golden ciphertext reproduces exact metadata & plaintext
      const decrypted = await decryptBytes(expectedCiphertext, masterKey);
      expect(decrypted.metadata).toEqual(vec.metadata);
      expect(decrypted.plaintext).toEqual(plaintext);
      expect(decrypted.burnTokenHash).toBe(vec.derived.burn_token_sha256_hex);
    });
  }
});
