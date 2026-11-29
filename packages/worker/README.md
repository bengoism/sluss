# `@sluss/worker` — Cloudflare Worker + R2 + Durable Objects Relay

Zero-knowledge encrypted relay for `sluss`. Stores only opaque `sluss-v1` ciphertext in R2 and metadata-free drop state (expected size, TTL, download limit, `SHA256(burn_token)`) in a Durable Object (`DropRoom`).

## Local Development

```bash
cp .dev.vars.example .dev.vars
bunx wrangler dev
```

Without `R2_ACCOUNT_ID`/`R2_ACCESS_KEY_ID`/`R2_SECRET_ACCESS_KEY`, uploads automatically use the authenticated proxy path (`PUT /v1/uploads/:id/blob`) backed by the R2 binding — ideal for local dev and simple 1-click self-hosting.

## Production Deploy Guide

### 1. Create the R2 bucket + mandatory 24h lifecycle rule

Durable Object alarms delete drops immediately upon TTL expiry. As a defense-in-depth guarantee that no ciphertext ever survives >24h, configure an R2 lifecycle rule (`expire-days: 1`):

```bash
wrangler r2 bucket create sluss-drops

wrangler r2 bucket lifecycle add sluss-drops expire-after-24h "drops/" \
  --expire-days 1
```

### 2. Generate and set an upload token (hashed recommended)

```bash
# Generate a strong random token
TOKEN=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
HASH=$(printf '%s' "$TOKEN" | shasum -a 256 | awk '{print $1}')

echo "Save this token for 'sluss init --token': $TOKEN"
printf 'sha256:%s' "$HASH" | wrangler secret put SLUSS_UPLOAD_TOKENS
```

Multiple tokens can be comma-separated (`sha256:...,sha256:...`).

### 3. (Optional) Enable direct presigned R2 PUT URLs

For direct client → R2 uploads (bypassing Worker memory/CPU limits on 100 MiB uploads), create an R2 API token scoped to `sluss-drops` (Object Read & Write) in the Cloudflare dashboard and set:

```bash
wrangler secret put R2_ACCOUNT_ID
wrangler secret put R2_ACCESS_KEY_ID
wrangler secret put R2_SECRET_ACCESS_KEY
# Optional if bucket name differs from "sluss-drops":
# wrangler secret put R2_BUCKET_NAME
```

### 4. Deploy

```bash
wrangler deploy
```

### 5. Configure CLI

```bash
sluss init --url https://sluss-relay.<your-subdomain>.workers.dev --token "$TOKEN"
```

## Security Properties

- **No anonymous uploads:** `POST /v1/uploads`, `PUT /v1/uploads/:id/blob`, and `POST /v1/uploads/:id/commit` require a valid Bearer token verified in constant time against `SLUSS_UPLOAD_TOKENS`.
- **Per-token quotas:** Default 60 uploads/hour and 1 GiB/day per token.
- **Hard caps:** Max 100 MiB per drop, TTL `60..86400`s (default `3600`s).
- **Safe downloads:** `GET /v1/drops/:id` always returns `application/octet-stream`, `X-Content-Type-Options: nosniff`, `Content-Disposition: attachment`, `Cache-Control: no-store`. `HEAD` and known link-preview bots never increment download counts.
- **Strict CSP viewer:** `GET /:id` serves a self-contained WebCrypto decryption page with SHA-256 CSP hashes, zero third-party requests, and zero inline HTML/SVG execution.
- **No secret logging:** Bearer tokens, `#key` fragments, and `burn_token` values are never logged.
