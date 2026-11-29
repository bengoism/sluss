# sluss

**Zero-knowledge encrypted airlock between your phone and remote AI agents / terminals.**

Take a screenshot or share any file (`.zip`, `.pdf`, logs) on iPhone → encrypted client-side (chunked AES-256-GCM, key stays in `#fragment`) → short ephemeral URL copied straight to your clipboard → paste into `herdr`, SSH, Claude Code, Codex, agy or OpenCode → `sluss get <url>` decrypts locally (and safely extracts `.zip` archives). Works both ways (`sluss put` → open in mobile Safari).

## Architecture (Monorepo)

- `packages/crypto` — `sluss-v1` chunked AES-256-GCM + HKDF-SHA256 envelope (TypeScript, WebCrypto-compatible) + `spec/vectors.json` cross-platform test vectors
- `packages/worker` — Cloudflare Worker + R2 + Durable Objects zero-knowledge relay (presigned PUT, TTL auto-delete, minimal WebCrypto viewer page)
- `packages/cli` — `sluss` CLI (`get`, `put`, `init`) built with TypeScript + Bun (compiled single-file binaries)
- `apps/ios` — Native SwiftUI app + Share Extension + Action Button App Intent (Phase 2, Xcode / TestFlight)

See [SPEC.md](./SPEC.md) for the full v0.1 MVP specification.
