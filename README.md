# Generator

Generator is a small Node.js/Express API for turning an access token into a safe, temporary link.

The raw access token is never placed in the URL. The API encrypts it server-side, returns an opaque link ID, and only releases the token through a redeem endpoint after validation.

## Security model

- Admin endpoints require `Authorization: Bearer <ADMIN_API_KEY>`.
- Access tokens are encrypted with AES-256-GCM before storage.
- Generated URLs contain only random UUIDs, not the token.
- Links expire after `ttlSeconds` and can be one-time-use.
- Links can be revoked.
- Optional passphrases protect redeeming a link.
- The current implementation uses in-memory storage, so use a database/Redis store before production deployment across multiple server instances.

## Requirements

- Node.js `>=20.19.0`
- npm

## Setup

```bash
npm install
cp .env.example .env
```

Generate a production encryption key:

```bash
node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))"
```

Set that value as `TOKEN_ENCRYPTION_KEY` in `.env`, and replace `ADMIN_API_KEY` with a long random secret.

## Run locally

```bash
npm run dev
```

Open the local web UI:

```text
http://localhost:3000
```

Health check:

```bash
curl http://localhost:3000/health
```

## Local web UI

The web UI lets you create, redeem, and revoke token links from your own browser. It calls the same API endpoints documented below.

Do not paste real third-party credentials into chat tools. Paste tokens only into your own locally running UI or trusted deployment.

## API

### Create a token link

```bash
curl -X POST http://localhost:3000/api/links \
  -H "authorization: Bearer $ADMIN_API_KEY" \
  -H "content-type: application/json" \
  -d '{
    "accessToken": "access-token-owned-by-your-app",
    "ttlSeconds": 900,
    "oneTime": true,
    "passphrase": "optional-passphrase"
  }'
```

Example response:

```json
{
  "id": "72b9c980-aea4-4d87-8e7b-79ed5fd40fa6",
  "expiresAt": "2026-05-14T12:30:00.000Z",
  "oneTime": true,
  "redeemed": false,
  "revoked": false,
  "url": "http://localhost:3000/r/72b9c980-aea4-4d87-8e7b-79ed5fd40fa6"
}
```

### Redeem a token link

```bash
curl -X POST http://localhost:3000/r/<id>/redeem \
  -H "content-type: application/json" \
  -d '{"passphrase":"optional-passphrase"}'
```

Response:

```json
{
  "accessToken": "access-token-owned-by-your-app"
}
```

### Inspect a link

```bash
curl http://localhost:3000/api/links/<id> \
  -H "authorization: Bearer $ADMIN_API_KEY"
```

### Revoke a link

```bash
curl -X DELETE http://localhost:3000/api/links/<id> \
  -H "authorization: Bearer $ADMIN_API_KEY"
```

## Scripts

```bash
npm run dev
npm run build
npm run start
npm run lint
npm run typecheck
npm test
```
