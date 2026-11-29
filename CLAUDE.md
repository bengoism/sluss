# CLAUDE.md — sluss

Read `SPEC.md` before making changes.

## Project Overview
`sluss` is a zero-knowledge end-to-end encrypted ephemeral file & screenshot airlock between mobile (iOS) and remote terminals / AI agents.

## Security & Crypto Rules (Non-Negotiable)
- The server (`packages/worker`) must **never** see plaintext file content, plaintext filenames, MIME types, or the master key (`#fragment`).
- Any change to the `sluss-v1` binary format must update `SPEC.md` and `spec/vectors.json` and keep TypeScript (`packages/crypto`) and Swift (`apps/ios`) bit-for-bit interoperable.
- Never allow anonymous uploads on the relay.
- `sluss get` must enforce strict zip-slip (no `..`, no absolute paths, no symlinks) and zip-bomb limits (250 MiB, 1,000 files) when extracting `.zip` files, and sanitize decrypted filenames before writing to disk.
- Never print upload tokens or `#key` secrets in server logs.

## Conventions
- Keep dependencies minimal; prefer standard WebCrypto APIs in TypeScript and Apple CryptoKit in Swift.
- Run typechecks and unit tests for all touched packages before finishing.
