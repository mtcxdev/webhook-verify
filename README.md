# Webhook Verify

Dependency-free TypeScript HMAC verification for server-side Node.js 20+ and Web Crypto-compatible edge runtimes. Source implementation on main; not published or independently security-audited.

## Architecture

**Runtime:** Dependency-free server-side TypeScript library.

`src/index.ts` selects explicit provider protocols, validates bounded inputs, constructs signed payloads and delegates HMAC verification to native Web Crypto. No storage, network calls or automatic event processing.

## Capabilities

Verify raw-body webhook signatures, enforce supported freshness windows, rotate signing keys and handle custom symmetric HMAC protocols.

## Get started

```sh
git clone https://github.com/mtcxdev/webhook-verify.git
cd webhook-verify
npm install
npm test
npm pack
```

## Usage

```ts
import { verifyWebhook } from '@mtcxdev/webhook-verify';

const raw = new Uint8Array(await request.arrayBuffer());
const result = await verifyWebhook({
  provider: 'stripe',
  body: raw,
  headers: request.headers,
  secret: process.env.STRIPE_WEBHOOK_SECRET!,
});
if (!result.valid) return new Response('Invalid webhook', { status: 401 });
// Only now parse and process the payload.
```

Use the provider-specific signing secret, never a client/public key. Supply the original request bytes. A string is UTF-8 encoded; prefer bytes if exact transport encoding matters. Secret arrays support rotation; every supplied key must be valid. Never choose provider or secret from an untrusted header. Verify before JSON parsing; validate event schema, recipient, event type, and business invariants independently. Do not log secrets or raw sensitive payloads.

## Adapters

| Adapter | Protocol | Default freshness |
|---|---|---|
| stripe | Stripe-Signature, v1 HMAC-SHA256, t.body | 300s |
| github | X-Hub-Signature-256, sha256=hex | None |
| shopify | X-Shopify-Hmac-SHA256, base64 | None |
| polar | Standard headers, original Polar UTF-8 secret | 300s |
| polar-standard | Standard headers, decoded whsec_ secret | 300s |
| standard | Standard Webhooks symmetric v1 HMAC-SHA256 | 300s |
| svix / clerk / resend | Svix header names, decoded whsec_ secret | 300s |
| gitlab | Signing token / Standard headers (not static token) | 300s |
| paystack | Paystack-Signature, t.body, SHA512, full whsec_ secret | 300s |
| paystack-legacy | X-Paystack-Signature, raw body SHA512 | None |
| flutterwave | v4 flutterwave-signature, base64 HMAC-SHA256 | None |
| razorpay | X-Razorpay-Signature, hex SHA256 | None |
| lemonsqueezy | X-Signature, hex SHA256 | None |
| slack | X-Slack-Signature v0, v0:timestamp:body | 300s |
| linear | Linear-Signature, signed webhookTimestamp milliseconds | 60s |
| paddle | Paddle-Signature, h1, ts:body | 5s |
| custom | verifyHmac(), SHA256 or SHA512, hex or base64 | None |

Version selection is explicit. No automatic downgrade to older headers or token-based authentication. Flutterwave v3 verif-hash and GitLab's legacy token are intentionally unsupported because they do not authenticate the body. Polar supports two explicit key interpretations: select the correct mode based on your endpoint and provider documentation. Paystack key IDs are syntactic identifiers, not independently authenticated; never use them as authorization data.

## API

verifyWebhook(options) returns a promise of {valid:true,provider} or {valid:false,provider,code}. Options: provider, body (string/Uint8Array/ArrayBuffer), headers (Fetch Headers or case-insensitive record with single-value arrays), secret (string or array), now (trusted Unix seconds), toleranceSeconds (0–3600). Timestamps are checked in both directions. Do not accept clock settings from requests. For simple raw-body HMAC providers, timestamp options do not add freshness.

verifyGitHub({body,signature,secret}) is a convenience wrapper. verifyHmac({body,signature,secret,algorithm,encoding}) handles custom body-only HMACs. The latter does not validate a timestamp.

Native SubtleCrypto.verify handles digest comparison. No JS equality comparison of expected signatures is used. Input limits: 2 MiB body, 8 KiB per relevant header, up to 8 secrets and 16 signatures. Duplicate case variants and multi-value arrays rejected; Fetch Headers may have already coalesced duplicate headers, so reject ambiguous duplicates at the HTTP ingress where possible. Standard asymmetric signatures are not supported. For production use, prefer provider SDKs where they satisfy the requirements; this library requires independent security review before reliance.

Timestamp checks do not stop repeated delivery inside the tolerance or replay for providers without signed timestamps. Use durable event deduplication, idempotent handlers, request size limits at ingress, and provider-specific payment reconciliation. Never treat a verified signature as proof a payment succeeded.

See [protocol references](docs/protocols.md). No network or persistent storage is used.

## Development

```sh
npm install
npm test
npm pack --dry-run
```

Source-level verification: 226 tests passed against commit 822567c on Node.js 24.22.1 using native TypeScript execution and independent Node crypto fixtures. npm and tsc were unavailable in that environment; Hosted test, package dry-run and CommonJS import checks passed; broader Node and edge-runtime compatibility remain unverified. No live provider deliveries were tested.

MIT licensed.

## Support development

This project is MIT licensed. All implemented functionality is available without a donation, paid tier or license check. If it helps you, consider [sponsoring mtcxdev on GitHub](https://github.com/sponsors/mtcxdev) to support maintenance, documentation and future improvements. Sponsorship is entirely optional.
