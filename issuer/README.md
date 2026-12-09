# CapCert issuer

HTTP service that issues [caar.capcert/v0](../DESIGN.md) certificates for **one TEN party**. TEN vendors `typescript/` at 0.6.0 and verifies those certificates with `TenTrustBackend`: `issuer_id` is the party, each issuer key has `alg` (`EdDSA` or `ES256`, or, on the preview demo only, `ML-DSA-65` or `ML-DSA-65-Ed25519`) and `key_id`, and TEN may add relationships that narrow role, subject, scopes, and tools. Subject keys stay Ed25519 or P-256.

The service signs with `issueCapcertAsync` (the async `Signer` path). It does not run tools, touch the filesystem, or open outbound connections. Toy `echo` / `time` / `add` tools exist only when demo mode is turned on explicitly, and they are a separate set of routes.

This is the party's issuer, not a certificate authority for arbitrary names, and not the rest of the CAAR runtime.

## Hosted service

The production deployment is [https://issuer.caar-mcp.dev](https://issuer.caar-mcp.dev). If that name does not resolve, the same service is at [https://caar-issuer-production.up.railway.app](https://caar-issuer-production.up.railway.app).

Public reads:

* [https://issuer.caar-mcp.dev/health](https://issuer.caar-mcp.dev/health)
* [https://issuer.caar-mcp.dev/version](https://issuer.caar-mcp.dev/version)
* [https://issuer.caar-mcp.dev/v1/trust](https://issuer.caar-mcp.dev/v1/trust)
* [https://issuer.caar-mcp.dev/v1/revocations](https://issuer.caar-mcp.dev/v1/revocations)

The trust document published there at the time of this note is party `caar-issuer`, epoch `0`, key id `ed-2026-11`, algorithm `EdDSA`, public key `PYQkT519shx-JbQY6Tna7d_etkbjw3Q2bXu8IaU-9xk` (unpadded base64url). Verifiers pin from `GET /v1/trust` and check that document's signature. Do not treat this paragraph as the trust anchor. Rotation and revocation change the live document without a README edit.

## Try it: public demo issuer

A separate demo issuer is at [https://demo.caar-mcp.dev](https://demo.caar-mcp.dev). If that name does not resolve, the same service is at [https://caar-issuer-demo-production.up.railway.app](https://caar-issuer-demo-production.up.railway.app). It is not the production deployment above. It only serves the toy tools.

Fetch [https://demo.caar-mcp.dev/v1/trust](https://demo.caar-mcp.dev/v1/trust) every time you pin the issuer. The demo signing key is ephemeral and changes on every restart. Do not pin a key copied from this README.

Certificates from this demo use party `caar-demo`, epoch `1`, subject `demo-caller`, tools `echo`, `time`, and `add`, scope `demo.echo`, a TTL of at most 600 seconds, and audience `caar-demo-server`.

The API key below is a **public demo-only key**. It can only issue 10-minute certificates for those toy tools. It never works against the production issuer, and it may be rotated at any time.

```text
demo-public-mVjFxEtoHBWoQQbSbVZCLBEULWetDbo2FIJ_7FOJyDI
```

Node.js 22.13 or newer:

```bash
curl -L https://codeload.github.com/edmondying-hash/caar-mcp/tar.gz/main | tar xz
cd caar-mcp-main/typescript && npm ci && npm run build
cd ../issuer && npm ci
export ISSUER_URL=https://demo.caar-mcp.dev
export API_KEY=demo-public-mVjFxEtoHBWoQQbSbVZCLBEULWetDbo2FIJ_7FOJyDI
npx tsx examples/demo-call.ts
```

`demo-call.ts` should print:

```text
success 200 {"text":"hello"}
replay 400 replay
tamper 400 args_digest_mismatch
```

Then, in the same `issuer/` directory:

```bash
SUBJECT_ID=demo-caller SCOPES=demo.echo TOOLS=echo npx tsx examples/issue-capcert.ts
```

Questions and feedback: [GitHub issues](https://github.com/edmondying-hash/caar-mcp/issues).

## Post-quantum preview

This is a separate Railway environment and a separate service from production and from the Ed25519 demo above. Set `CAAR_ISSUER_DEMO_ALG=ML-DSA-65-Ed25519` (or `ML-DSA-65`). Leave `CAAR_ISSUER_KEYS` unset so demo mode mints an ephemeral signer with key id `ephemeral`. Generate fresh `CAAR_ISSUER_ADMIN_KEY`, `CAAR_ISSUER_KEY_PEPPER`, and, if you enable the toy tools, `CAAR_ISSUER_DEMO_CLIENT_KEY`. Do not reuse production keys or `DATABASE_URL`. If the preview stores anything, give it a new Postgres database. `CAAR_ISSUER_STORE=memory` is also allowed in demo mode and drops state, including the ephemeral key, on restart. Pin `GET /v1/trust` from that process. The public key changes every time the process starts.

`CAAR_ISSUER_DEMO_ALG` does nothing in production. Production still requires `CAAR_ISSUER_KEYS` and still signs with those keys.

`GET /version` and `GET /demo` report `issuer_alg`, `subject_alg`, `x_caar_hop_bytes`, and `x_caar_present_bytes`. They measure one sample `caar.hop/v1` token with an Ed25519 subject (`X-CAAR-Hop`, about 540 bytes for any issuer alg, since the token references the CapCert by digest) and the one-time `X-CAAR-Present` that carries that CapCert (about 1 KB for an EdDSA issuer, about 7 KB for `ML-DSA-65-Ed25519`). A post-quantum subject key is rejected unless demo mode has `CAAR_ISSUER_ALLOW_PQ_SUBJECTS=1` (below); `/version` reports `pq_subjects`.

`CAAR_ISSUER_ALLOW_PQ_SUBJECTS=1` is demo-only. Demo mode then certifies `ML-DSA-65`, `ML-DSA-65-Ed25519`, and `SLH-DSA-SHA2-128s` subject keys. Production mode ignores the variable and logs a warning; subject keys stay Ed25519 or P-256. The request must name the alg in `subject_alg`; a PQ key is never typed by its length. Client policies may then pin PQ subject keys. `X-CAAR-PoP` is signed by the PQ subject key and its length cap follows the declared alg (4412, 4498, and 10475 characters; 512 for Ed25519 and P-256). An `ML-DSA-65` or hybrid subject makes a hop of about 4.9 KB, which fits one header line. An `SLH-DSA-SHA2-128s` subject makes a hop of about 11 KB. The HTTP header path refuses those hops. Use MCP `_meta` or the function-call body. `SLH-DSA-SHA2-128f` is not offered.

`issuer/Dockerfile` uses `node:24-bookworm-slim` for the build and the runtime. ML-DSA in `node:crypto` needs Node 24.7 or later. `package.json` still allows Node >= 22.13, and a classical issuer still runs there. On Node 22 a post-quantum `CAAR_ISSUER_DEMO_ALG` fails closed at startup. The Dockerfile is shared, so the production service moves to Node 24 on its next build. That build does not turn on the preview algorithm and does not change the production keys.

## Run locally (production shape)

Node.js >= 22.13. Postgres must already be running. Build the library first so `file:../typescript` packs `dist/`.

```bash
cd typescript && npm ci && npm run build
cd ../issuer && npm ci && npm test && npm run build
```

Generate encrypted PKCS#8 keys with the library keygen (do not commit the PEMs):

```bash
cd typescript
CAAR_ISSUER_PASSPHRASE='choose-a-long-passphrase' npm run keygen -- --out /tmp/ed-2026-01.pem
CAAR_ISSUER_PASSPHRASE='choose-another-passphrase' npm run keygen -- --out /tmp/p256-2026-01.pem --alg ES256
```

Put the encrypted PEMs in `CAAR_ISSUER_KEYS` (newlines as `\n`) or in a file referenced by `CAAR_ISSUER_KEYS_FILE`. Passphrases can sit inline or in `passphrase_env`. A revoked key is public-only: do not include its private PEM.

```bash
export CAAR_ISSUER_MODE=production
export CAAR_ISSUER_PARTY_ID=pty_example
export CAAR_ISSUER_EPOCH=1
export CAAR_ISSUER_ADMIN_KEY='replace-with-32-plus-url-safe-chars'
export CAAR_ISSUER_KEY_PEPPER='replace-with-a-stable-pepper'
export DATABASE_URL='postgres://caar:caar@127.0.0.1:5432/caar_issuer'
export CAAR_ISSUER_KEYS="$(cat /tmp/issuer-keys.json)"
export CAAR_ISSUER_ALLOW_LOCAL_KEYS=1   # PEM keys; not needed when every signing key is in KMS
export PORT=8080
node dist/index.js
```

The process listens on `0.0.0.0:$PORT`. `GET /health` is the liveness check.

Create a client (the API key is returned once):

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/admin/clients \
  -H "authorization: Bearer $CAAR_ISSUER_ADMIN_KEY" \
  -H 'content-type: application/json' \
  -d '{
    "client_id": "ten-exchange",
    "policy": {
      "rules": [{
        "subject_id": "adapter-1",
        "subject_public_keys": ["<canonical-base64url-public-key>"],
        "roles": ["caller"],
        "scopes": ["trade.read"],
        "tools": ["book.top"],
        "max_ttl_seconds": 900
      }]
    }
  }'
```

Then:

```bash
ISSUER_URL=http://127.0.0.1:8080 API_KEY=cak_... \
  SUBJECT_ID=adapter-1 SCOPES=trade.read TOOLS=book.top \
  npx tsx examples/issue-capcert.ts
```

## Run locally (explicit demo)

Demo mode is the only mode that will generate an issuer key when none is configured. That key lives in process memory, is logged only as a public key, and dies on exit. Do not point TEN at it.

```bash
export CAAR_ISSUER_MODE=demo
export CAAR_ISSUER_PARTY_ID=pty_demo
export CAAR_ISSUER_ADMIN_KEY='replace-with-32-plus-url-safe-chars'
export CAAR_ISSUER_STORE=memory
export CAAR_ISSUER_DEMO_TOOLS=1
export CAAR_ISSUER_DEMO_CLIENT_KEY='replace-with-another-32-plus-token'
export PORT=8080
node dist/index.js
```

`CAAR_ISSUER_DEMO_CLIENT_KEY` seeds client id `demo` with subject `demo-caller`, tools `echo`/`time`/`add`, scopes `demo.echo`/`demo.time`/`demo.add`, any subject key (possession is still proved), and a max TTL of 10 minutes. Production refuses to start if this variable or `CAAR_ISSUER_DEMO_TOOLS` is set.

The demo server's own CapCert lasts one hour and is re-issued before it expires, including after the process has been up longer than that. That lifetime does not follow `CAAR_ISSUER_MAX_TTL_SECONDS`. Caller certificates from `POST /v1/capcerts` still do. Production mode does not mount these routes.

```bash
ISSUER_URL=http://127.0.0.1:8080 API_KEY="$CAAR_ISSUER_DEMO_CLIENT_KEY" \
  npx tsx examples/demo-call.ts
```

`POST /demo/call` takes `X-CAAR-Hop`, a `caar.hop/v1` token bound to `ctx = "http:POST /demo/call"`, to the demo audience, and to SHA-256 of the raw body. The first call from a caller also sends `X-CAAR-Present` with its CapCert. The demo keeps a bounded `ArtifactCache` (1024 entries, 64 KiB each, 1 hour, never past the cert), so later calls send only the token. A cold call without the CapCert fails with `artifact_unknown` and `missing: ["capcert:<sha256>"]` and does not spend the hop's `jti`. A presentation too large for one header goes to `POST /demo/present` as the JSON body first; it is verified all-or-nothing and cached.

That script prints a successful echo, then `replay`, then `args_digest_mismatch`. A replay of the successful hop is rejected. A second hop signed over the original body, sent with a different body, is rejected for the argument digest. The same nonce is consumed when the digest check fails inside `verifyRequestHop`, so the tamper demonstration uses a new hop.

`GET /demo` is 404 unless demo tools are on.

## API

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| GET | `/health` | no | `{ "ok": true }` or 503 |
| GET | `/version` | no | service version, CAAR `0.6.0`, party, epoch, active key id, `issuer_alg`, `subject_alg`, `x_caar_hop_bytes` and `x_caar_present_bytes` for one Ed25519-subject hop, `pq_subjects` |
| GET | `/` | no | endpoint index |
| GET | `/v1/trust` | no | party keys for `TenTrustBackend`, signed by every non-revoked key |
| GET | `/v1/revocations` | no | `{ "v": "caar.revocations/v0", "revoked": ["cert-id"] }` |
| GET | `/v1/revocations/:certId` | no | `{ "cert_id", "revoked": true/false }` |
| POST | `/v1/capcerts` | client + PoP | issue a certificate |
| POST | `/v1/revocations` | client or admin | revoke a cert id this client issued (admin: any) |
| POST | `/v1/admin/clients` | admin | create a client; returns `api_key` once |
| GET | `/v1/admin/clients` | admin | client ids and policies, no key hashes |
| POST | `/v1/admin/clients/:id/disable` | admin | `{ "disabled": true }` or `false` |
| GET | `/v1/admin/audit` | admin | recent issuance, denial, and revocation events |

Unknown routes are 404. Failures are `{ "ok": false, "error", "message", "request_id" }` with no stack. `error` is stable (`unauthorized`, `pop_invalid`, `scope_not_allowed`, `tool_not_allowed`, `ttl_exceeds_policy`, `role_not_allowed`, `subject_not_allowed`, `subject_key_not_allowed`, `tool_digests_required`, `key_not_active`, `client_disabled`, `replay`, `args_digest_mismatch`, …).

### Issuance

`POST /v1/capcerts` requires:

- `Authorization: Bearer <api key>`
- `Content-Type: application/json`
- `X-CAAR-PoP`: unpadded base64url of the subject key's signature over the **raw** request body (Ed25519, or ES256 low-S `r || s`; with `CAAR_ISSUER_ALLOW_PQ_SUBJECTS=1`, the declared PQ `subject_alg`)
- optional `Idempotency-Key` (the same body returns the same cert; a different body is 409)

```json
{
  "subject_id": "adapter-1",
  "subject_public_key": "<32-byte Ed25519 or 65-byte P-256 point, base64url>",
  "subject_alg": "EdDSA",
  "role": "caller",
  "allowed_scopes": ["trade.read"],
  "allowed_tools": ["book.top"],
  "tool_digests": { "book.top": "<64 lowercase hex>" },
  "ttl_seconds": 300,
  "not_before": "2026-11-30T21:00:00Z",
  "issuer_key_id": "ed-2026-01"
}
```

`subject_alg` and `not_before` and `issuer_key_id` and `tool_digests` are optional. Omitted `subject_alg` follows the key (`EdDSA` is written explicitly because issuance sets `includeAlg`). Omitted `not_before` is now. Omitted `issuer_key_id` is the active key. Any other key id is `key_not_active`: only the active key signs. A server role, or a rule with `require_tool_digests`, must pin a sha256 digest for every tool. The issuer stores that digest; it does not have the tool code and cannot tell whether the digest matches a binary TEN will later run.

The certificate always sets `anchor: "ten"`, `issuer_id` and `issuer_party_id` to `CAAR_ISSUER_PARTY_ID`, `epoch` to `CAAR_ISSUER_EPOCH`, `alg`, `subject_alg`, and `issuer_key_id`.

There is no anonymous issuance. An empty policy issues nothing. Requested scopes and tools must be subsets of the one rule for that subject and role. Subject keys are an allow-list unless the rule sets `allow_any_subject_key: true` (the demo client does; production rules should not). `max_ttl_seconds` cannot exceed `CAAR_ISSUER_MAX_TTL_SECONDS` (default 24 hours, hard ceiling 7 days).

A client can revoke only certificates it was issued. Missing and not-owned cert ids both return 404. Admin can revoke any issued id. Public revocation output is the id list only.

If the revocation list would exceed `CAAR_ISSUER_REVOCATION_CAP` (default 10_000), `GET /v1/revocations` returns 503 instead of a partial list.

## What TEN configures

TEN does not trust this process's URL by itself. Pin the party out of band, then verify each fetch. The hosted party is [https://issuer.caar-mcp.dev](https://issuer.caar-mcp.dev). Fetch `/v1/trust` from that origin. The key printed under [Hosted service](#hosted-service) is a snapshot.

1. Deploy this service for the party, or use the hosted origin above. Note `CAAR_ISSUER_PARTY_ID` and `CAAR_ISSUER_EPOCH` from `/version` or `/v1/trust`, not from memory.
2. `GET /v1/trust`. Confirm `party_id`, `epoch`, and `active_key_id` with the operator. Verify `signatures[]` under a key you already pin: the signature is over the RFC 8785 bytes of the document **without** the `signatures` field (`canonicalize` in this package). A signature check detects a changed revocation flag or a swapped key. It is not permission to install a new key automatically.
3. Register each pinned key:

```ts
import { PartyIssuerKey, TenTrustBackend, TrustAnchorRegistry, verifyCapcert } from "caar-mcp";

const parties = trust.keys
  .filter((key) => pinnedKeyIds.has(key.key_id))
  .map((key) => new PartyIssuerKey(trust.party_id, key.public_key, key.epoch, {
    alg: key.alg,       // "EdDSA" or "ES256"
    keyId: key.key_id,  // required; certs always set issuer_key_id
    revoked: key.revoked,
  }));
const anchor = new TrustAnchorRegistry([new TenTrustBackend(null, { parties, relationships })]);
```

`relationships` are TEN's, not this service's. The trust document does not carry them. An empty relationship list on `TenTrustBackend` denies every certificate. Omit `relationships` (leave them `null`) to treat the CapCert itself as the grant, or pass `TenRelationship` values that name `party_id`, `subject_id`, the subject public key, `role`, and the allowed scope and tool sets. A certificate must be a subset of one relationship.

4. Ask the operator to create a client whose rules name TEN's subject ids, the subject public keys TEN will prove, the roles, the scope and tool ceilings, and the max TTL. Store the returned API key as a TEN secret. It is not recoverable later.
5. On each issuance, TEN generates or loads the subject key, builds the JSON body, and sets `X-CAAR-PoP` to `signBytes(subjectPrivateKey, rawBody)`. The public key inside the body must be that key. `examples/issue-capcert.ts` is the request.
6. Before every `verifyCapcert`, fetch `GET /v1/revocations` and pass `{ revoked: new Set(body.revoked) }`. The list matches the shape `loadRevocationList` accepts (`{ "revoked": ["cert-id"] }`). Poll at least as often as the shortest TTL you accept. A verifier that skips the list is relying on expiry alone. `Cache-Control` on this route is `no-store`.
7. Rotation: the operator adds the new key to `CAAR_ISSUER_KEYS` while the old key is still `active_key_id`, redeploys, and you see both keys in `/v1/trust`. After you pin the new `key_id`, `alg`, and `public_key`, the operator changes `active_key_id` and redeploys. Certificates already signed by the old key keep verifying until you set `"revoked": true` on that key (public key only; do not leave the private PEM on the service) or until their TTL. Revoking the key makes `TenTrustBackend` return `revoked` for every cert that selected it. Bumping `CAAR_ISSUER_EPOCH` invalidates every certificate for the party; it is not how you rotate a key.
8. Cert-id revocation is the deny-list for the remaining TTL. Key revocation is the `revoked` flag on `/v1/trust`. TEN must honor both.

## Environment

| Variable | Required | Meaning |
| --- | --- | --- |
| `CAAR_ISSUER_MODE` | production if unset | `production` or `demo`. Demo is the only mode that may mint an ephemeral key. |
| `CAAR_ISSUER_PARTY_ID` | yes | `issuer_id` and `issuer_party_id`. This is the TEN party. |
| `CAAR_ISSUER_EPOCH` | production | Non-negative integer. Demo defaults to 1. |
| `CAAR_ISSUER_KEYS` | production | JSON key set. Secret. See below. Mutually exclusive with the file form. |
| `CAAR_ISSUER_KEYS_FILE` | production, alternative | Path to that JSON. Mode `0600` on the host. |
| `CAAR_ISSUER_ALLOW_LOCAL_KEYS` | production with PEM keys | `1` allows encrypted PKCS#8 signing keys in production. Without it, production requires every signing key to be in KMS. Logs a warning when used. |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | with kms keys, on a host without a role | Read by the AWS SDK default chain. Secret. Never in `CAAR_ISSUER_KEYS`. |
| `CAAR_ISSUER_AWS_KMS_SDK` | Docker build argument | Exact `@aws-sdk/client-kms` version to add to the image. Unset: no AWS SDK in the image. |
| `CAAR_ISSUER_ADMIN_KEY` | yes | 32–256 URL-safe characters (`A-Za-z0-9._~+-`), at least 8 distinct. Admin bearer token. |
| `CAAR_ISSUER_KEY_PEPPER` | recommended | Mixed into API-key hashes. Stable for the life of the clients. Rotating it invalidates every client key. |
| `DATABASE_URL` or `CAAR_ISSUER_DATABASE_URL` | production | Postgres. The second name wins if both are set. |
| `CAAR_ISSUER_STORE` | no | `postgres` (default) or `memory`. Memory is refused in production. |
| `CAAR_ISSUER_PGSSL` | no | Unset (leave the URL alone), `disable`, `require`, or `require-insecure` (skip CA verification). Railway's private URL needs nothing. |
| `PORT` | Railway sets it | Default 8080. Bind address is always `0.0.0.0`. |
| `CAAR_ISSUER_TRUST_PROXY` | no | `1` to rate-limit on the first `X-Forwarded-For` hop. Set this only behind Railway (or another proxy the client cannot bypass). |
| `CAAR_ISSUER_MAX_TTL_SECONDS` | no | Policy ceiling. Default 86400. Range 60–604800. |
| `CAAR_ISSUER_NOT_BEFORE_SKEW_SECONDS` | no | How far `not_before` may sit from now. Default 60. |
| `CAAR_ISSUER_MAX_BODY_BYTES` | no | Default 65536. |
| `CAAR_ISSUER_REQUEST_TIMEOUT_MS` | no | Default 5000. |
| `CAAR_ISSUER_IP_READ_LIMIT` | no | Reads per window per IP. Default 120. |
| `CAAR_ISSUER_IP_WRITE_LIMIT` | no | Writes per window per IP. Default 30. |
| `CAAR_ISSUER_CLIENT_WRITE_LIMIT` | no | Writes per window per client. Default 20. |
| `CAAR_ISSUER_RATE_WINDOW_MS` | no | Default 60000. |
| `CAAR_ISSUER_RATE_MAX_KEYS` | no | Cap on the in-memory limiter. A full map fails closed. Default 10000. |
| `CAAR_ISSUER_REVOCATION_CAP` | no | Above this, the public list is 503. Default 10000. |
| `CAAR_ISSUER_DEMO_TOOLS` | no | `1` enables `/demo`. Refused in production. |
| `CAAR_ISSUER_ALLOW_PQ_SUBJECTS` | no | Demo only. `1` accepts `ML-DSA-65`, `ML-DSA-65-Ed25519`, and `SLH-DSA-SHA2-128s` subject keys (explicit `subject_alg` required). Off by default. Production ignores it and logs a warning. Needs Node 24.7+. |
| `CAAR_ISSUER_DEMO_CLIENT_KEY` | no | Seeds the demo client. Requires demo mode and demo tools. Refused in production. |
| `CAAR_ISSUER_DEMO_ALG` | no | Demo only: `EdDSA` (default), `ML-DSA-65`, or `ML-DSA-65-Ed25519`. Mints the ephemeral issuer key when no key material is set. Ignored in production. Needs Node 24.7+ for the post-quantum values. |

`CAAR_ISSUER_KEYS` shape:

```json
{
  "active_key_id": "ed-2026-01",
  "keys": [
    {
      "key_id": "ed-2026-01",
      "alg": "EdDSA",
      "encrypted_pkcs8_pem": "-----BEGIN ENCRYPTED PRIVATE KEY-----\n...\n-----END ENCRYPTED PRIVATE KEY-----",
      "passphrase_env": "CAAR_ISSUER_KEY_ED_2026_01"
    },
    {
      "key_id": "p256-2026-01",
      "alg": "ES256",
      "encrypted_pkcs8_pem": "-----BEGIN ENCRYPTED PRIVATE KEY-----\n...\n-----END ENCRYPTED PRIVATE KEY-----",
      "passphrase": "only-if-you-keep-the-whole-json-secret"
    },
    {
      "key_id": "ed-2025-01",
      "alg": "EdDSA",
      "revoked": true,
      "public_key": "<base64url>"
    }
  ]
}
```

Signing keys are AWS KMS keys (see [Issuer keys in AWS KMS](#issuer-keys-in-aws-kms)) or encrypted PKCS#8 (`BEGIN ENCRYPTED PRIVATE KEY`) with a passphrase of at least 8 characters. Production accepts PKCS#8 keys only with `CAAR_ISSUER_ALLOW_LOCAL_KEYS=1`. Unencrypted keys are rejected. Revoked entries must not include a private key; the process will not decrypt one. At most 8 keys. `active_key_id` must name a non-revoked key. Private keys and passphrases are never logged. Startup logs key ids, algorithms, and public keys.

## Issuer keys in AWS KMS

A signing entry can name an AWS KMS asymmetric key instead of a PEM. The private key never leaves KMS. The issuer calls `kms:GetPublicKey` once at startup and `kms:Sign` once per signature. Production mode expects this: a local PEM key in production needs `CAAR_ISSUER_ALLOW_LOCAL_KEYS=1` (see [Local keys in production](#local-keys-in-production)).

| `alg` | KMS `KeySpec` | KMS `SigningAlgorithm` | `MessageType` | Notes |
| --- | --- | --- | --- | --- |
| `ES256` | `ECC_NIST_P256` | `ECDSA_SHA_256` | `DIGEST` (the issuer sends SHA-256 of the document) | KMS returns DER. The issuer converts it to the 64-byte low-S `r‖s` that every CAAR verifier requires. Recommended. |
| `EdDSA` | `ECC_NIST_EDWARDS25519` | `ED25519_SHA_512` | `RAW` | KMS signs at most 4096 bytes in `RAW` mode. A larger document is refused, not truncated or prehashed: issuance returns `503`, and a trust document over the limit stops startup. Use `ES256` if your trust document can grow past 4 KB (several post-quantum keys, for example). |

ML-DSA and hybrid issuer keys in KMS are not in this release. Use a PEM or the demo ephemeral key for those.

### Key set entry

```json
{
  "active_key_id": "p256-kms-2026-01",
  "keys": [
    {
      "key_id": "p256-kms-2026-01",
      "alg": "ES256",
      "public_key": "<65-byte uncompressed P-256 point, unpadded base64url>",
      "kms": {
        "provider": "aws",
        "key_arn": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "timeout_ms": 5000
      }
    }
  ]
}
```

* `key_id` is the short local id that goes into `/v1/trust` and into every CapCert as `issuer_key_id`. It cannot contain `:` or `/`, so an ARN cannot be used as one. The ARN is never written into a signed document.
* `key_arn` must be a full key ARN. Aliases (`alias/...`) are refused: an alias can be repointed to another key without a configuration change.
* `public_key` is required. It is the pin. At startup the issuer checks that `GetPublicKey` returns the same ARN, the expected `KeySpec`, `KeyUsage` `SIGN_VERIFY`, the expected signing algorithm, and exactly the pinned public key. Then it signs a probe and verifies it under the pin. Any mismatch, or KMS being unreachable, stops the process (`issuer_config_rejected`).
* `timeout_ms` (100–30000, default 5000) bounds each KMS call. The SDK makes at most three attempts within that budget.
* A kms entry takes only `key_id`, `alg`, `public_key`, and `kms`. A PEM, a passphrase, or AWS credentials in the entry are refused. To revoke a KMS key, replace the entry with the usual public-only form (`key_id`, `alg`, `"revoked": true`, `public_key`) and drop `kms`.
* Every signature KMS returns is verified under the pin before it is used. If KMS is down, times out, or returns something that does not verify, issuance returns `503 unavailable`, nothing is stored, no `issued` audit row is written, and the log line is `signer_unavailable` with the local key id and a code (`kms_unavailable`, `kms_bad_response`, `kms_message_too_large`). A retry with the same `Idempotency-Key` is safe.
* Startup logs show `source: "aws-kms"` and a reference of the form `aws-kms:<region>:<hash>` (a SHA-256 prefix of the ARN), never the ARN or the account id. Any ARN that reaches a log line is rewritten to `arn:aws:kms:<region>:[account]:[redacted]`.

Get the pin from KMS (run this yourself with the AWS CLI; the issuer does not need it):

```bash
ARN='arn:aws:kms:us-east-1:111122223333:key/1234abcd-...'
# ES256: last 65 bytes of the SPKI DER are the uncompressed point. EdDSA: use tail -c 32.
aws kms get-public-key --key-id "$ARN" --query PublicKey --output text \
  | base64 -d | tail -c 65 | basenc --base64url | tr -d '=\n'; echo
```

Create the key with `aws kms create-key --key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY --policy file://key-policy.json` (or `ECC_NIST_EDWARDS25519`). Compare the pin with a second person before you put it in `CAAR_ISSUER_KEYS` and before TEN pins it.

### SDK and credentials

The AWS SDK is not part of the default install or image, so a PEM-only issuer has no AWS dependency. Build the image with the build argument `CAAR_ISSUER_AWS_KMS_SDK` set to an exact `@aws-sdk/client-kms` version (for example `3.1187.0`). On Railway, a service variable with that name is passed to the Docker build. Locally: `npm install --no-save @aws-sdk/client-kms@3.1187.0`. A kms entry without the package fails at startup with a clear error.

Credentials come from the SDK's default chain: `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` as service variables on a host without a role (Railway), or the container or instance role elsewhere. The region comes from the ARN. Never put credentials in `CAAR_ISSUER_KEYS`. The issuer does not log the environment.

### IAM policy (issuer principal)

Give the issuer its own IAM user or role, used for nothing else. It needs two actions on one key:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CaarIssuerSign",
      "Effect": "Allow",
      "Action": "kms:Sign",
      "Resource": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
      "Condition": {
        "StringEquals": {
          "kms:SigningAlgorithm": "ECDSA_SHA_256",
          "kms:MessageType": "DIGEST"
        }
      }
    },
    {
      "Sid": "CaarIssuerReadPublicKey",
      "Effect": "Allow",
      "Action": "kms:GetPublicKey",
      "Resource": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    }
  ]
}
```

For an `EdDSA` key use `ED25519_SHA_512` and `RAW`. `kms:GetPublicKey` is a separate statement because the signing conditions do not exist on that call. No wildcards, no `kms:Decrypt`, `kms:CreateGrant`, or key administration.

### KMS key policy

The key policy is the outer boundary. This one lets a named admin role manage the key but not sign, and lets only the issuer principal sign:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "KeyAdministration",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:role/caar-kms-admin" },
      "Action": [
        "kms:Describe*", "kms:List*", "kms:Get*", "kms:PutKeyPolicy", "kms:UpdateKeyDescription",
        "kms:EnableKey", "kms:DisableKey", "kms:TagResource", "kms:UntagResource",
        "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CaarIssuerSign",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:user/caar-issuer" },
      "Action": "kms:Sign",
      "Resource": "*",
      "Condition": {
        "StringEquals": { "kms:SigningAlgorithm": "ECDSA_SHA_256", "kms:MessageType": "DIGEST" }
      }
    },
    {
      "Sid": "CaarIssuerReadPublicKey",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:user/caar-issuer" },
      "Action": "kms:GetPublicKey",
      "Resource": "*"
    }
  ]
}
```

In a key policy `"Resource": "*"` means this key. This policy has no `arn:aws:iam::111122223333:root` statement, so IAM policies alone cannot grant use of the key; the admin role must keep `kms:PutKeyPolicy` or the key becomes unmanageable (KMS warns about this when you set the policy). If you keep AWS's default root statement instead, the IAM policy above is what grants the issuer access, and any other IAM policy in the account that allows `kms:*` also does. The admin role should require MFA and should not be the role your CI uses.

### Restricting to Railway's static outbound IPs

By default a Railway service has no fixed outbound address. Railway's **Static Outbound IPs** (Pro plan; service **Settings → Networking**, or `railway outbound-network static-ip enable --service <service>`, then redeploy) give the service a fixed set of IPv4 addresses (currently three, load balanced). With those, deny signing from anywhere else. Add this statement to the key policy:

```json
{
  "Sid": "DenyIssuerOutsideRailwayEgress",
  "Effect": "Deny",
  "Principal": { "AWS": "arn:aws:iam::111122223333:user/caar-issuer" },
  "Action": ["kms:Sign", "kms:GetPublicKey"],
  "Resource": "*",
  "Condition": {
    "NotIpAddress": { "aws:SourceIp": ["203.0.113.10/32", "203.0.113.11/32", "203.0.113.12/32"] }
  }
}
```

Copy all of the addresses Railway shows for the service. Caveats:

* Railway documents that these addresses may be shared with other Railway customers. The condition stops a stolen access key from being used from a laptop or another cloud. It does not stop another Railway tenant on the same addresses; credentials are still the control.
* The addresses change if the service moves to another region, and are tied to that one service. Update the policy first, or startup will fail closed.
* A Deny like this is evaluated before any Allow, so it also holds if someone later widens the IAM policy. `aws:SourceIp` only applies to calls over the public KMS endpoint (it is what Railway uses); a call through a VPC endpoint carries no public source IP.
* Enabling static IPs can keep the service from sleeping. That is fine for an issuer.

### CloudTrail and CloudWatch alerting

KMS `Sign` and `GetPublicKey` are recorded by CloudTrail as management events. Make sure the trail does not exclude AWS KMS events, and send it to CloudWatch Logs. Then add metric filters and alarms:

* Sign volume. Filter `{ ($.eventSource = "kms.amazonaws.com") && ($.eventName = "Sign") && ($.requestParameters.keyId = "<key ARN>") }`, metric sum over 5 minutes. One issuance is one `Sign`; each restart adds two (the probe and the trust document). Alarm above a small multiple of the policy's write rate (`CAAR_ISSUER_CLIENT_WRITE_LIMIT`), and treat a burst outside your issuance pattern as a possible compromise.
* Unexpected source. Filter `{ ($.eventSource = "kms.amazonaws.com") && ($.userIdentity.arn = "<issuer principal ARN>") && ($.sourceIPAddress != "203.0.113.10") && ($.sourceIPAddress != "203.0.113.11") && ($.sourceIPAddress != "203.0.113.12") }`, alarm on any match. Without static IPs, alarm on any source that is not an AWS address range your provider documents, or at least on any `AccessDenied` (`$.errorCode = "AccessDenied*"`) for that principal.
* Key changes. Alarm on `PutKeyPolicy`, `DisableKey`, `ScheduleKeyDeletion`, and `CreateGrant` for the key ARN, and on `CreateAccessKey` for the issuer user.
* On the issuer side, alert on the `signer_unavailable` and `issuer_config_rejected` log events.

A `Sign` you cannot match to an `issued` audit row means someone else signed with the issuer key. Any CapCert from that window could be forged: rotate the KMS key (below), mark the old `key_id` revoked, and have TEN re-pin.

### Credential rotation

The access key is not the issuer key. Rotating it does not change any certificate or pin.

1. Create a second access key for the issuer user (an IAM user can hold two).
2. Set `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` on the service to the new pair and redeploy. Confirm `issuer_kms_verified` in the startup log and one successful issuance.
3. Check the old key's "last used" time in IAM stops moving, then deactivate it. Delete it after a few days.

Rotate on a schedule (90 days is common) and at once on any suspicion. To cut off a leaked key immediately, deactivate it first: issuance then fails closed with `503` until step 2 is done. Never paste the secret into chat, tickets, or `CAAR_ISSUER_KEYS`.

Rotating the KMS key itself is a key rotation in CAAR terms. KMS automatic rotation does not apply to asymmetric keys. Create a new KMS key, add it as a new kms entry with a new `key_id` and pin, and follow step 7 of [What TEN configures](#what-ten-configures). After the overlap, replace the old entry with its public-only revoked form, remove the issuer's `kms:Sign` permission on the old key, and schedule its deletion only after every certificate it signed has expired.

### Local keys in production

`CAAR_ISSUER_ALLOW_LOCAL_KEYS=1` lets production start with encrypted PKCS#8 keys held in process memory. Without it, production refuses any signing key that is not in KMS. When it is set, startup logs a warning (`issuer_local_keys_allowed`) naming the local key ids. A service that already runs on PEM keys must set the variable before it is redeployed on this version, or it will not start.

## Railway

Do not deploy until this change is reviewed. Nothing in this repo auto-deploys.

An existing production service on PEM keys must have `CAAR_ISSUER_ALLOW_LOCAL_KEYS=1` set before it is redeployed with this version, or it will refuse to start.

1. In the Railway project, create a service from this GitHub repository. Leave **Root Directory** empty (the repository root). The config file is `railway.toml` at that root. It selects `issuer/Dockerfile`, health check `GET /health`, and **one replica**. A second replica would not share the in-memory rate limit; revocations and audit rows are shared through Postgres. The image is Node 24. The next production build uses that image. It does not set `CAAR_ISSUER_DEMO_ALG`. A post-quantum preview belongs in its own Railway environment and service, with fresh secrets, and must not reuse this service's keys or `DATABASE_URL`. See [Post-quantum preview](#post-quantum-preview).
2. Add a Postgres plugin. On the issuer service, set `DATABASE_URL` to the plugin's `DATABASE_URL` reference (Railway's private URL, no TLS). Do not set `CAAR_ISSUER_PGSSL` for that URL. If you use the public proxy URL instead, set `CAAR_ISSUER_PGSSL=require` (or `require-insecure` if the proxy presents a certificate Node will not chain).
3. Set the production variables from the table: `CAAR_ISSUER_MODE=production`, `CAAR_ISSUER_PARTY_ID`, `CAAR_ISSUER_EPOCH`, `CAAR_ISSUER_ADMIN_KEY`, `CAAR_ISSUER_KEY_PEPPER`, `CAAR_ISSUER_KEYS` (or mount `CAAR_ISSUER_KEYS_FILE`). For KMS keys, set `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and the build variable `CAAR_ISSUER_AWS_KMS_SDK`, and consider [static outbound IPs](#restricting-to-railways-static-outbound-ips). For PEM keys, set one passphrase variable per `passphrase_env` and `CAAR_ISSUER_ALLOW_LOCAL_KEYS=1`. Set `CAAR_ISSUER_TRUST_PROXY=1`. Do not set `CAAR_ISSUER_STORE=memory`, `CAAR_ISSUER_DEMO_TOOLS`, or `CAAR_ISSUER_DEMO_CLIENT_KEY`. Railway sets `PORT`.
4. Deploy. Confirm `https://<domain>/health` is `{"ok":true}` and `https://<domain>/v1/trust` shows the party and key ids you expect. The image listens on `0.0.0.0` and `process.env.PORT`.
5. Create the TEN client with `POST /v1/admin/clients` over HTTPS, using the admin key. Give TEN the API key, the pinned keys, the party id, and the epoch, as in [What TEN configures](#what-ten-configures).

Migrations run on startup (`issuer/migrations/001_init.sql`) under a Postgres advisory lock.

## Threat model (short)

The issuer key is the ability to mint grants for this party. With a KMS key, the private key stays in KMS: a memory or environment read yields AWS credentials that can sign until they are revoked (bound them with the key policy, source-IP condition, and alerting above), but not the key itself, and every signature is logged by CloudTrail. With a PEM key, it is an encrypted PKCS#8 PEM plus a passphrase, both only in the environment or a `0600` file, decrypted into process memory at boot, and a memory read forges certificates for as long as the key is trusted. The database stores client-key hashes (SHA-256 of pepper and key), policies, certificate JSON, the revocation list, and an audit log. It does not store API keys, passphrases, or private keys. A database read does not let someone issue. A database write can change a policy or delete a revocation; treat Postgres as trusted for that state and keep it on Railway's private network.

Stolen API keys can request only what that client's rules allow, and only for a subject key the thief can sign with (`X-CAAR-PoP`). Pin subject public keys in the rule when you know them. `allow_any_subject_key` means any key the caller can prove, bound to that subject id.

Audit lines and HTTP errors omit secrets and stacks. Unauthenticated failures are not written to the audit table (the IP limiter covers probes). Authenticated denials are.

Rate limits are per process. Body size and request time are capped. A full rate-limit map or a full nonce cache on the demo tools fails closed. The demo nonce store is in-memory, bounded, and only exists in demo mode.

TEN must pin keys and must load the revocation list. This service cannot push either into TEN.

See [SECURITY.md](../SECURITY.md) and [DESIGN.md](../DESIGN.md).
