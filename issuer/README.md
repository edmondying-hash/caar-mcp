# CapCert issuer

HTTP service that issues [caar.capcert/v0](../DESIGN.md) certificates for **one TEN party**. TEN vendors `typescript/` at 0.7.0, pins the party's **root key** once, and verifies those certificates with `rootedTenBackend` (a `TenTrustBackend` over the issuing keys that the root has delegated; see [Two-tier root](#two-tier-root-070)): `issuer_id` is the party, each issuer key has `alg` (`EdDSA` or `ES256`, or, on the preview demo only, `ML-DSA-65` or `ML-DSA-65-Ed25519`) and `key_id`, and TEN may add relationships that narrow role, subject, scopes, and tools. Subject keys stay Ed25519 or P-256.

The service signs with `issueCapcertAsync` (the async `Signer` path). It does not run tools, touch the filesystem, or open outbound connections. Toy `echo` / `time` / `add` tools exist only when demo mode is turned on explicitly, and they are a separate set of routes.

This is the party's issuer, not a certificate authority for arbitrary names, and not the rest of the CAAR runtime.

## Hosted service

The production deployment is [https://issuer.caar-mcp.dev](https://issuer.caar-mcp.dev). If that name does not resolve, the same service is at [https://caar-issuer-production.up.railway.app](https://caar-issuer-production.up.railway.app).

Public reads:

* [https://issuer.caar-mcp.dev/health](https://issuer.caar-mcp.dev/health)
* [https://issuer.caar-mcp.dev/version](https://issuer.caar-mcp.dev/version)
* [https://issuer.caar-mcp.dev/v1/trust](https://issuer.caar-mcp.dev/v1/trust)
* [https://issuer.caar-mcp.dev/v1/revocations](https://issuer.caar-mcp.dev/v1/revocations)

The trust document published there at the time of this note (0.6.x, before the root ceremony) is party `caar-issuer`, epoch `0`, key id `ed-2026-11`, algorithm `EdDSA`, public key `PYQkT519shx-JbQY6Tna7d_etkbjw3Q2bXu8IaU-9xk` (unpadded base64url). From 0.7.0 verifiers pin the party's root key out of band and accept issuing keys only through root-signed delegations in `GET /v1/trust`; production needs a root ceremony before it runs 0.7.0 (see [Deploy prerequisites for 0.7.0](#deploy-prerequisites-for-070)). Do not treat this paragraph as the trust anchor. Rotation and revocation change the live document without a README edit.

## Try it: public demo issuer

A separate demo issuer is at [https://demo.caar-mcp.dev](https://demo.caar-mcp.dev). If that name does not resolve, the same service is at [https://caar-issuer-demo-production.up.railway.app](https://caar-issuer-demo-production.up.railway.app). It is not the production deployment above. It only serves the toy tools.

The demo's issuer key and its root (`demo-root`) are ephemeral: they are minted in memory and change on every restart. Since 0.7.0 the trust document is `caar.ten-trust/v1`, and the examples check it against a root pin (`CAAR_ROOT_PIN`).

**Getting the root pin.**

* `GET /v1/trust`: the `root` object is `{ "key_id", "alg", "public_key" }`. Copy it whole.
* The issuer's startup log line `issuer_root_ephemeral` (demo) or `issuer_root_loaded` (configured root) has `root_key_id`, `root_alg`, and `root_public_key_sha256`. That is SHA-256 of the decoded root public key, unpadded base64url. The log does not carry the key itself, because a post-quantum root key is about 2.6 KB and log systems may cut long values.
* Compute the fingerprint yourself and compare it with the log:
  * `curl -s https://demo.caar-mcp.dev/v1/trust | jq -r .root.public_key | tr -- '-_' '+/' | base64 -d 2>/dev/null | openssl dgst -sha256 -binary | basenc --base64url | tr -d =`
  * or `npm run ceremony -- verify --pin root.json`, which prints `root_public_key_sha256` for a pin file `root.json`.

For the public demos there is no out-of-band channel, so this comparison only shows that the served document and the running process agree; it is not a pin. A real party gets its root pin from the operator out of band (see [What TEN configures](#what-ten-configures)). Without `CAAR_ROOT_PIN` the examples trust the root they were just served (trust on first use) and print a warning with that root's fingerprint:

```text
warning: no CAAR_ROOT_PIN; trust on first use of the root served by this issuer (demo-root EdDSA sha256=...)
```

A `CAAR_ROOT_PIN` that differs from the served root stops the example (`root pin mismatch`, exit 1).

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
warning: no CAAR_ROOT_PIN; trust on first use of the root served by this issuer (demo-root EdDSA sha256=...)
success 200 {"text":"hello"} (X-CAAR-Hop 543 B, X-CAAR-Present 859 B in header)
replay 400 replay
tamper 400 args_digest_mismatch
```

The header sizes vary by a few bytes between runs. To use a pin, save the root first: `curl -s https://demo.caar-mcp.dev/v1/trust | jq .root > root.json && CAAR_ROOT_PIN="$(cat root.json)" npx tsx examples/demo-call.ts`. The warning line is then absent.

Then, in the same `issuer/` directory:

```bash
SUBJECT_ID=demo-caller SCOPES=demo.echo TOOLS=echo npx tsx examples/issue-capcert.ts
```

Questions and feedback: [GitHub issues](https://github.com/edmondying-hash/caar-mcp/issues).

## Post-quantum preview

This is a separate Railway environment and a separate service from production and from the Ed25519 demo above. Set `CAAR_ISSUER_DEMO_ALG=ML-DSA-65-Ed25519` (or `ML-DSA-65`). Leave `CAAR_ISSUER_KEYS` and `CAAR_ISSUER_ROOT` unset so demo mode mints an ephemeral signer with key id `ephemeral` and an in-memory root of the same alg (key id `demo-root`) that delegates it. Generate fresh `CAAR_ISSUER_ADMIN_KEY`, `CAAR_ISSUER_KEY_PEPPER`, and, if you enable the toy tools, `CAAR_ISSUER_DEMO_CLIENT_KEY`. Do not reuse production keys or `DATABASE_URL`. If the preview stores anything, give it a new Postgres database. `CAAR_ISSUER_STORE=memory` is also allowed in demo mode and drops state, including the ephemeral key, on restart. Pin `GET /v1/trust` from that process. The public key changes every time the process starts.

`CAAR_ISSUER_DEMO_ALG` does nothing in production. Production still requires `CAAR_ISSUER_KEYS` and still signs with those keys.

`GET /version` and `GET /demo` report `issuer_alg`, `subject_alg`, `x_caar_hop_bytes`, and `x_caar_present_bytes`. They measure one sample `caar.hop/v1` token with an Ed25519 subject (`X-CAAR-Hop`, about 540 bytes for any issuer alg, since the token references the CapCert by digest) and the one-time `X-CAAR-Present` that carries that CapCert (about 1 KB for an EdDSA issuer, about 7 KB for `ML-DSA-65-Ed25519`). A post-quantum subject key is rejected unless demo mode has `CAAR_ISSUER_ALLOW_PQ_SUBJECTS=1` (below); `/version` reports `pq_subjects`.

`CAAR_ISSUER_ALLOW_PQ_SUBJECTS=1` is demo-only. Demo mode then certifies `ML-DSA-65`, `ML-DSA-65-Ed25519`, and `SLH-DSA-SHA2-128s` subject keys. Production mode ignores the variable and logs a warning; subject keys stay Ed25519 or P-256. The request must name the alg in `subject_alg`; a PQ key is never typed by its length. Client policies may then pin PQ subject keys. `X-CAAR-PoP` is signed by the PQ subject key and its length cap follows the declared alg (4412, 4498, and 10475 characters; 512 for Ed25519 and P-256). An `ML-DSA-65` or hybrid subject makes a hop of about 4.9 KB, which fits one header line. An `SLH-DSA-SHA2-128s` subject makes a hop of about 11 KB. The HTTP header path refuses those hops. Use MCP `_meta` or the function-call body. `SLH-DSA-SHA2-128f` is not offered.

**PQ subjects end to end.** The presentation (the CapCert by value) for a PQ subject, or under a PQ issuer, can be larger than one header line (about 7.6 KB for an `ML-DSA-65` subject on the hybrid preview). Send it first as the JSON body of `POST /demo/present`, then call `POST /demo/call` with only `X-CAAR-Hop`. `demo-call.ts` does this automatically when `requestHeaders` leaves `X-CAAR-Present` out, and it can certify a PQ subject with `SUBJECT_ALG`:

```bash
# post-quantum preview, ML-DSA-65 subject (Node 24.7+)
ISSUER_URL=https://pq-demo.caar-mcp.dev API_KEY=<preview demo client key> SUBJECT_ALG=ML-DSA-65 npx tsx examples/demo-call.ts
```

```text
warning: no CAAR_ROOT_PIN; trust on first use of the root served by this issuer (demo-root ML-DSA-65-Ed25519 sha256=...)
success 200 {"text":"hello"} (X-CAAR-Hop 4875 B, X-CAAR-Present body 7638 B via POST /demo/present)
replay 400 replay
tamper 400 args_digest_mismatch
```

`SUBJECT_ALG` accepts `EdDSA` (default), `ML-DSA-65`, and `ML-DSA-65-Ed25519`. A PQ subject on an issuer without `CAAR_ISSUER_ALLOW_PQ_SUBJECTS=1` is refused at issuance.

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

Put the encrypted PEMs in `CAAR_ISSUER_KEYS` (newlines as `\n`) or in a file referenced by `CAAR_ISSUER_KEYS_FILE`. Passphrases can sit inline or in `passphrase_env`.

Production also needs a root and a delegation for every signing key. Locally, a software root stands in for KMS (never do this for a real party):

```bash
cd issuer
export CAAR_ROOT_PASSPHRASE='choose-a-third-long-passphrase'
npm run ceremony -- keygen --out /tmp/root.pem
npm run ceremony -- pin --root software:/tmp/root.pem --key-id root-local --out /tmp/root.json
npm run ceremony -- delegate --root software:/tmp/root.pem --pin /tmp/root.json \
  --party pty_example --epoch 1 --key-id ed-2026-01 --alg EdDSA --public-key <base64url> --append /tmp/delegations.json
export CAAR_ISSUER_ADMIN_TOTP_SECRET="$(head -c 20 /dev/urandom | base32)"
```

```bash
export CAAR_ISSUER_MODE=production
export CAAR_ISSUER_PARTY_ID=pty_example
export CAAR_ISSUER_EPOCH=1
export CAAR_ISSUER_ADMIN_KEY='replace-with-32-plus-url-safe-chars'
export CAAR_ISSUER_KEY_PEPPER='replace-with-a-stable-pepper'
export DATABASE_URL='postgres://caar:caar@127.0.0.1:5432/caar_issuer'
export CAAR_ISSUER_KEYS="$(cat /tmp/issuer-keys.json)"
export CAAR_ISSUER_ROOT="$(cat /tmp/root.json)"
export CAAR_ISSUER_DELEGATIONS_FILE=/tmp/delegations.json
export CAAR_ISSUER_ALLOW_LOCAL_KEYS=1   # PEM keys; not needed when every signing key is in KMS
export PORT=8080
node dist/index.js
```

The process listens on `0.0.0.0:$PORT`. `GET /health` is the liveness check.

Create a client (the API key is returned once). Admin calls work only inside the [admin window](#admin-window-and-totp) (for a local test set `CAAR_ISSUER_ADMIN_WINDOW` to a minute or two ahead, `HH:MM`) and need a TOTP code:

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/admin/clients \
  -H "authorization: Bearer $CAAR_ISSUER_ADMIN_KEY" \
  -H "x-caar-admin-totp: $(oathtool --totp -b "$CAAR_ISSUER_ADMIN_TOTP_SECRET")" \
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

Demo mode is the only mode that will generate an issuer key (and a software root to delegate it) when none is configured. That key lives in process memory, is logged only as a public key, and dies on exit. Do not point TEN at it.

```bash
export CAAR_ISSUER_MODE=demo
export CAAR_ISSUER_PARTY_ID=pty_demo
export CAAR_ISSUER_ADMIN_KEY='replace-with-32-plus-url-safe-chars'
export CAAR_ISSUER_STORE=memory
export CAAR_ISSUER_DEMO_TOOLS=1
export CAAR_ISSUER_DEMO_CLIENT_KEY='replace-with-another-32-plus-token'
export CAAR_ISSUER_ADMIN_WINDOW=always   # demo only; production requires a configured window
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
| GET | `/version` | no | service version, CAAR `0.7.0`, party, epoch, active key id, `issuer_alg`, `subject_alg`, `x_caar_hop_bytes` and `x_caar_present_bytes` for one Ed25519-subject hop, `pq_subjects` |
| GET | `/` | no | endpoint index |
| GET | `/v1/trust` | no | `caar.ten-trust/v1`: root public key, current root delegations, root revocations, signed by the delegated issuing keys |
| GET | `/v1/revocations` | no | `{ "v": "caar.revocations/v0", "revoked": ["cert-id"] }` |
| GET | `/v1/revocations/:certId` | no | `{ "cert_id", "revoked": true/false }` |
| POST | `/v1/capcerts` | client + PoP | issue a certificate |
| POST | `/v1/revocations` | client, or admin + TOTP in the window | revoke a cert id this client issued (admin: any) |
| POST | `/v1/root/revocations` | root signature | break-glass: a root-signed `caar.root-revocation/v1`, accepted any time |
| POST | `/v1/admin/session` | admin + TOTP | session token for the rest of the window (at most 5 minutes) |
| POST | `/v1/admin/clients` | admin + TOTP or session | create a client; returns `api_key` once |
| GET | `/v1/admin/clients` | admin + TOTP or session | client ids and policies, no key hashes |
| POST | `/v1/admin/clients/:id/disable` | admin + TOTP or session | `{ "disabled": true }` or `false` |
| GET | `/v1/admin/audit` | admin + TOTP or session | recent issuance, denial, and revocation events |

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

Admin rows are accepted only inside the [admin window](#admin-window-and-totp); outside it the admin key gets the plain 404. Admin routes without the admin key, bait paths, the decoy admin key, and flagged sources go to the decoy or get the plain 404 (see [Deception](#deception-decoy-and-alerts)). Issuance and public reads run 24/7. A trust or issuance call while the active key's delegation has lapsed or the key is root-revoked returns `503`.

If the revocation list would exceed `CAAR_ISSUER_REVOCATION_CAP` (default 10_000), `GET /v1/revocations` returns 503 instead of a partial list.

## What TEN configures

TEN does not trust this process's URL by itself. Pin the party's **root key** out of band, once, then verify each fetch against it. The hosted party is [https://issuer.caar-mcp.dev](https://issuer.caar-mcp.dev). Fetch `/v1/trust` from that origin.

1. Deploy this service for the party, or use the hosted origin above. Note `CAAR_ISSUER_PARTY_ID` and `CAAR_ISSUER_EPOCH` from `/version` or `/v1/trust`, not from memory.
2. Get the root pin (`{key_id, alg, public_key}`, the output of the ceremony `pin` command) from the operator over a channel you already trust, and compare it with `root` in `GET /v1/trust`. A different root in the document is an attack or a re-keyed party, never something to accept automatically.
3. On every fetch of `/v1/trust`, build the backend from the verified document:

```ts
import { RootKey, TrustAnchorRegistry, rootedTenBackend, verifyCapcert } from "caar-mcp";

const root = RootKey.fromJson(pinnedRoot); // { key_id, alg, public_key }
const backend = rootedTenBackend(trust, root, { partyId: "caar-issuer", relationships });
const anchor = new TrustAnchorRegistry([backend]);
```

`rootedTenBackend` (Python: `rooted_ten_backend`) checks that the document is `caar.ten-trust/v1`, that its root equals your pin, that every delegation verifies under the root (alg-agile: `EdDSA`, `ES256`, `ML-DSA-65`, or `ML-DSA-65-Ed25519`), that no delegation is longer than 90 days (pass `maxLifetimeSeconds` to tighten it), that every root revocation verifies, and that the issuing-key signatures cover the body. Each delegated, non-revoked key becomes a `PartyIssuerKey` with its delegation window, so a CapCert fails as `delegation_expired` when verified outside the window, `delegation_invalid` when it outlives the delegation, and `revoked` when its key is root-revoked. Refetch at least daily and before the earliest `not_after`.

`relationships` are TEN's, not this service's. The trust document does not carry them. An empty relationship list denies every certificate. Omit `relationships` (leave them `null`) to treat the CapCert itself as the grant, or pass `TenRelationship` values that name `party_id`, `subject_id`, the subject public key, `role`, and the allowed scope and tool sets. A certificate must be a subset of one relationship.

4. Ask the operator to create a client whose rules name TEN's subject ids, the subject public keys TEN will prove, the roles, the scope and tool ceilings, and the max TTL. Store the returned API key as a TEN secret. It is not recoverable later.
5. On each issuance, TEN generates or loads the subject key, builds the JSON body, and sets `X-CAAR-PoP` to `signBytes(subjectPrivateKey, rawBody)`. The public key inside the body must be that key. `examples/issue-capcert.ts` is the request.
6. Before every `verifyCapcert`, fetch `GET /v1/revocations` and pass `{ revoked: new Set(body.revoked) }`. The list matches the shape `loadRevocationList` accepts (`{ "revoked": ["cert-id"] }`). Poll at least as often as the shortest TTL you accept. A verifier that skips the list is relying on expiry alone. `Cache-Control` on this route is `no-store`.
7. Rotation needs no re-pinning. The operator delegates the new issuing key in a root ceremony, adds it to `CAAR_ISSUER_KEYS` while the old key is still `active_key_id`, and redeploys; `/v1/trust` then lists both delegations. Later the operator switches `active_key_id`. Certificates signed by the old key keep verifying until its delegation ends, until their TTL, or until the root revokes the key. Bumping `CAAR_ISSUER_EPOCH` invalidates every certificate for the party; it is not how you rotate a key.
8. Cert-id revocation is the deny-list for the remaining TTL. Key revocation is a root-signed `caar.root-revocation/v1` in `/v1/trust` `revocations`. TEN must honor both. A revocation the operator sends you directly can be checked with `verifyRootRevocation(doc, root)`.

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
| `CAAR_ISSUER_ROOT` | production | Root pin JSON `{ "key_id", "alg", "public_key" }` from the ceremony `pin` command. Public, but it is the party's trust anchor. Demo without it mints an in-memory root. |
| `CAAR_ISSUER_DELEGATIONS` | production | JSON list of `caar.issuing-delegation/v1` documents (or `{ "delegations": [...] }`). Every signing key needs a valid one; startup fails otherwise. Mutually exclusive with the file form. |
| `CAAR_ISSUER_DELEGATIONS_FILE` | production, alternative | Path to that JSON. |
| `CAAR_ISSUER_ROOT_REVOCATIONS` | no | JSON list of `caar.root-revocation/v1` documents applied at startup (in addition to those posted to `/v1/root/revocations`, which are stored in Postgres). |
| `CAAR_ISSUER_MAX_DELEGATION_DAYS` | no | Longest delegation accepted. Default 30, at most 90. |
| `CAAR_ISSUER_ADMIN_TOTP_SECRET` | production | Base32 TOTP secret (at least 16 bytes) for admin calls. Secret. Demo may omit it (warning). |
| `CAAR_ISSUER_ADMIN_WINDOW` | production | Admin window start, `HH:MM` 24h. Operator-configured, no production default. `always` is demo-only. |
| `CAAR_ISSUER_ADMIN_WINDOW_TZ` | production | IANA zone (DST-aware). Operator-configured. |
| `CAAR_ISSUER_ADMIN_WINDOW_SECONDS` | production | Window length in seconds. Range 10–3600. |
| `CAAR_ISSUER_ADMIN_WINDOW_SKEW_SECONDS` | production | Clock skew allowed on each side, in seconds. Range 0–120. |
| `CAAR_ISSUER_DECOY_URL` | no | Base URL of the decoy service. `https`, or `http` only for localhost or `*.railway.internal`. Unset: routed requests get the plain 404. |
| `CAAR_ISSUER_DECOY_RELAY_TOKEN` | no | Shared secret sent as `x-caar-decoy-relay`; set the same value as `DECOY_RELAY_TOKEN` on the decoy. |
| `CAAR_ISSUER_DECOY_TIMEOUT_MS` | no | Proxy timeout. Default 3000. |
| `CAAR_ISSUER_DECOY_ADMIN_KEY` | no | Canary admin key. Any use is routed to the decoy and alerted. Must differ from the admin key. |
| `CAAR_ISSUER_BAIT_PATHS` | no | Comma-separated extra bait paths (added to the built-in list). |
| `CAAR_ISSUER_FAILURE_THRESHOLD` | no | Auth failures per source before it is flagged. Default 10. |
| `CAAR_ISSUER_FAILURE_WINDOW_SECONDS` | no | Counting window. Default 600. |
| `CAAR_ISSUER_FAILURE_FLAG_SECONDS` | no | How long a source stays flagged. Default 3600. |
| `CAAR_ISSUER_FAILURE_MAX_TRACKED` | no | Bound on tracked sources (oldest evicted). Default 10000. |
| `CAAR_ISSUER_ALERT_WEBHOOK_URL` | no | Slack or Discord incoming webhook (`https`). Secret; never logged. |
| `CAAR_ISSUER_ALERT_MAX_PER_MINUTE` | no | Alert rate limit. Default 10. |
| `CAAR_ISSUER_ALERT_TIMEOUT_MS` | no | Webhook timeout. Default 3000. |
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
    }
  ]
}
```

Signing keys are AWS KMS keys (see [Issuer keys in AWS KMS](#issuer-keys-in-aws-kms)) or encrypted PKCS#8 (`BEGIN ENCRYPTED PRIVATE KEY`) with a passphrase of at least 8 characters. Production accepts PKCS#8 keys only with `CAAR_ISSUER_ALLOW_LOCAL_KEYS=1`. Unencrypted keys are rejected. At most 8 keys. A `"revoked": true` entry is refused since 0.7.0: revoke a key with a root-signed revocation (`CAAR_ISSUER_ROOT_REVOCATIONS` or `POST /v1/root/revocations`), and drop a retired key from the set once its delegation has ended. Every key needs a valid delegation from `CAAR_ISSUER_DELEGATIONS`; a root-revoked key cannot be `active_key_id`. Private keys and passphrases are never logged. Startup logs key ids, algorithms, and public keys.

## Issuer keys in AWS KMS

A signing entry can name an AWS KMS asymmetric key instead of a PEM. The private key never leaves KMS. The issuer calls `kms:GetPublicKey` once at startup and `kms:Sign` once per signature. Production mode expects this: a local PEM key in production needs `CAAR_ISSUER_ALLOW_LOCAL_KEYS=1` (see [Local keys in production](#local-keys-in-production)).

| `alg` | KMS `KeySpec` | KMS `SigningAlgorithm` | `MessageType` | Notes |
| --- | --- | --- | --- | --- |
| `ES256` | `ECC_NIST_P256` | `ECDSA_SHA_256` | `DIGEST` (the issuer sends SHA-256 of the document) | KMS returns DER. The issuer converts it to the 64-byte low-S `r‖s` that every CAAR verifier requires. Recommended. |
| `EdDSA` | `ECC_NIST_EDWARDS25519` | `ED25519_SHA_512` | `RAW` | KMS signs at most 4096 bytes in `RAW` mode. A larger document is refused, not truncated or prehashed: issuance returns `503`, and a trust document over the limit stops startup. Use `ES256` if your trust document can grow past 4 KB. The 0.7.0 trust document is about 820 bytes with one EdDSA delegation, and each further delegation or root revocation adds about 330 bytes, so an `EdDSA` KMS issuing key fits about nine of them; post-quantum delegations do not fit. If a rebuild exceeds the limit, the issuer keeps serving the previous document and logs and alerts `trust_rebuild_failed`; switch to `ES256` before that. |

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
* A kms entry takes only `key_id`, `alg`, `public_key`, and `kms`. A PEM, a passphrase, or AWS credentials in the entry are refused. To revoke a KMS key, sign a root revocation (see [break-glass revocation](#runbook-break-glass-revocation)); after the overlap, remove the entry.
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

A `Sign` you cannot match to an `issued` audit row means someone else signed with the issuer key. Any CapCert from that window could be forged: revoke the old `key_id` with a root-signed revocation ([break-glass](#runbook-break-glass-revocation)), then rotate the KMS key (below). TEN does not need to re-pin anything; the root stays the same.

### Credential rotation

The access key is not the issuer key. Rotating it does not change any certificate or pin.

1. Create a second access key for the issuer user (an IAM user can hold two).
2. Set `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` on the service to the new pair and redeploy. Confirm `issuer_kms_verified` in the startup log and one successful issuance.
3. Check the old key's "last used" time in IAM stops moving, then deactivate it. Delete it after a few days.

Rotate on a schedule (90 days is common) and at once on any suspicion. To cut off a leaked key immediately, deactivate it first: issuance then fails closed with `503` until step 2 is done. Never paste the secret into chat, tickets, or `CAAR_ISSUER_KEYS`.

Rotating the KMS key itself is a key rotation in CAAR terms. KMS automatic rotation does not apply to asymmetric keys. Create a new KMS key, delegate it in a root ceremony, add it as a new kms entry with a new `key_id`, and follow step 7 of [What TEN configures](#what-ten-configures). After the overlap, root-revoke the old key if needed and remove its entry, remove the issuer's `kms:Sign` permission on the old key, and schedule its deletion only after every certificate it signed has expired.

### Local keys in production

`CAAR_ISSUER_ALLOW_LOCAL_KEYS=1` lets production start with encrypted PKCS#8 keys held in process memory. Without it, production refuses any signing key that is not in KMS. When it is set, startup logs a warning (`issuer_local_keys_allowed`) naming the local key ids. A service that already runs on PEM keys must set the variable before it is redeployed on this version, or it will not start.

## Two-tier root (0.7.0)

The party has two kinds of key:

* **Root key.** Held in AWS KMS, **disabled** at rest. Only a human IAM role with MFA can enable it, sign, and disable it again. No server credential can use it. TEN pins this key, once, out of band. It signs two kinds of document, both over `"caar.root-signed/v1\n" || JCS(document without signature)`:
  * `caar.issuing-delegation/v1`: one issuing public key, its `alg`, `key_id`, the party, the epoch, `not_before`, and `not_after`. The lifetime is at most `CAAR_ISSUER_MAX_DELEGATION_DAYS` (default 30). Every verifier also enforces a hard cap of 90 days.
  * `caar.root-revocation/v1`: revokes one issuing key (matched by `key_id` or public key).
* **Issuing key.** The online issuer holds only this key (in KMS, or an encrypted PEM). It signs CapCerts and the trust document. It refuses to start without a valid, unexpired root delegation that matches it, and it stops issuing (`503` plus an alert) when that delegation lapses or the key is root-revoked. A CapCert's `not_after` is clamped to the delegation's `not_after`.

`GET /v1/trust` (`caar.ten-trust/v1`) publishes the root public key, the current (unexpired) delegations, and every root revocation. `signatures[]` by the issuing keys bind `active_key_id` and `issued_at`, but they do not enroll a key; only a root delegation does. Verifiers (`verifyTrustDocument` / `rootedTenBackend` in TypeScript, `verify_trust_document` / `rooted_ten_backend` in Python) check CapCert → delegation → root on every verification: the delegation must verify under the pinned root, the verification time must sit inside the delegation window (`delegation_expired`), the CapCert must not outlive the delegation (`delegation_invalid`), and a root-revoked key fails as `revoked`.

Nothing in a hop changes: the delegation never travels in `X-CAAR-Hop`, `X-CAAR-Present`, or a CapCert (sizes in [DESIGN.md](../DESIGN.md#two-tier-root-070)).

The root `alg` is pluggable: any supported signature algorithm verifies through the same code path, including `ML-DSA-65` and the hybrid `ML-DSA-65-Ed25519` (tests cover both in software). AWS KMS does not hold hybrid keys, so a KMS root is `EdDSA` or `ES256` in this release; a hybrid KMS root is future work.

### Root key in KMS

Create an asymmetric `SIGN_VERIFY` key (`ECC_NIST_EDWARDS25519` for an `EdDSA` root, or `ECC_NIST_P256` for `ES256`) in the party's AWS account, in a region you will remember. Then disable it (`aws kms disable-key`). Give it this key policy (replace the account id and the role names). It is the policy that was tested in a real AWS setup on Dec 9, 2026:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AccountAdminsManageButNeverSign",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:root" },
      "Action": [
        "kms:Describe*", "kms:Get*", "kms:List*", "kms:PutKeyPolicy", "kms:UpdateKeyDescription",
        "kms:TagResource", "kms:UntagResource", "kms:DisableKey",
        "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
        "kms:CreateAlias", "kms:UpdateAlias", "kms:DeleteAlias"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CeremonyRoleWithFreshMfa",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:role/caar-root-ceremony" },
      "Action": ["kms:EnableKey", "kms:DisableKey", "kms:Sign", "kms:GetPublicKey", "kms:DescribeKey"],
      "Resource": "*"
    },
    {
      "Sid": "SafetyNetMayOnlyDisable",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:role/caar-root-safety-net" },
      "Action": ["kms:DisableKey", "kms:DescribeKey"],
      "Resource": "*"
    }
  ]
}
```

The policy has no explicit `Deny`. It only names who may do what, and KMS denies anything that no statement allows. `kms:EnableKey` and `kms:Sign` appear in exactly one statement, the one for `caar-root-ceremony`. So only that role can enable the root or sign with it. The account admins keep management, including `DisableKey` and the alias actions, but they cannot enable or sign. No issuer IAM user, Railway variable, or CI secret is granted anything on this key.

**Where the MFA check lives.** The key policy does not check MFA. The ceremony role's **trust policy** does. It lets only one dedicated IAM user assume the role, and only with MFA present and less than 15 minutes old:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CeremonyUserWithFreshMfa",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:user/ceremony-operator" },
      "Action": "sts:AssumeRole",
      "Condition": {
        "Bool": { "aws:MultiFactorAuthPresent": "true" },
        "NumericLessThan": { "aws:MultiFactorAuthAge": "900" }
      }
    }
  ]
}
```

That user (`ceremony-operator` here) has no console password and no other permissions. Its only policy is `sts:AssumeRole` on `arn:aws:iam::111122223333:role/caar-root-ceremony`, and it has a virtual MFA device. Ceremony sessions are requested with `--duration-seconds 900`, so they expire after 15 minutes:

```bash
eval "$(aws sts assume-role --profile ceremony-user \
  --role-arn arn:aws:iam::111122223333:role/caar-root-ceremony \
  --role-session-name "ceremony-$(date +%Y%m%dT%H%M)" --duration-seconds 900 \
  --serial-number arn:aws:iam::111122223333:mfa/ceremony-operator --token-code 123456 \
  --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text |
  awk '{printf "export AWS_ACCESS_KEY_ID=%s AWS_SECRET_ACCESS_KEY=%s AWS_SESSION_TOKEN=%s\n",$1,$2,$3}')"
```

The role itself needs no IAM policies, because its KMS rights come from the key policy. The key-policy statement for the role keeps the name `CeremonyRoleWithFreshMfa` from the earlier version, but the statement itself has no MFA condition.

**Why not MFA conditions or denies in the key policy.** An earlier version of this page had an Allow for the ceremony role conditioned on `aws:MultiFactorAuthPresent` and `aws:MultiFactorAuthAge < 900`, plus two explicit denies: `NobodyElseUsesTheRoot` and `NoUseWithoutMfa`. In the Dec 9, 2026 setup, that version refused `kms:EnableKey` from a ceremony session that had been assumed with a fresh MFA code:

1. The deny `NobodyElseUsesTheRoot` used `NotPrincipal` with the role ARN. An assumed-role session is a different principal (`arn:aws:sts::...:assumed-role/caar-root-ceremony/<session>`), so `NotPrincipal` did not recognize the role's own sessions and denied them.
2. Rewriting that deny as `Principal: "*"` with `ArnNotEquals`/`ArnNotLike` on `aws:PrincipalArn` did not help. The explicit denies and the MFA-conditioned Allow still refused the role session. KMS did not see the session's MFA context when it evaluated the key policy, so no statement with an MFA condition matched.

The fix was to drop both denies and every MFA condition from the key policy, and to enforce MFA where it is evaluated reliably: in the role's trust policy, together with the 15-minute session length. Do not add `NotPrincipal` denies or MFA conditions back to this key policy.

Notes:

* The account root principal can change the key policy, which is how AWS prevents an unmanageable key. A changed policy could grant `EnableKey` or `Sign` to someone else, so alert on `PutKeyPolicy` (below). Protect the account root with hardware MFA and do not use it day to day.
* `kms:Sign` on a disabled key fails (`DisabledException`), so a leaked ceremony credential still cannot sign unless the root has been enabled, and the safety net disables it again within five minutes.

### Safety net: auto-disable after any EnableKey

If a ceremony is interrupted after `EnableKey`, the root must not stay enabled. Add a CloudTrail-driven net:

**A CloudTrail trail is required.** EventBridge only receives "AWS API Call via CloudTrail" events when a trail is logging management events in the account. If the account has no trail, create one (multi-region, management events read and write) before you create the rules.

1. EventBridge rule on the default bus:

```json
{
  "source": ["aws.kms"],
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "eventSource": ["kms.amazonaws.com"],
    "eventName": ["EnableKey"],
    "$or": [
      { "resources": { "ARN": ["arn:aws:kms:us-east-1:111122223333:key/<root-key-id>"] } },
      { "requestParameters": { "keyId": ["arn:aws:kms:us-east-1:111122223333:key/<root-key-id>", "<root-key-id>", "alias/caar-root"] } }
    ]
  }
}
```

  The `$or` matches the root key whether the event carries it in `resources` or in `requestParameters.keyId` (by ARN, key id, or alias).

2. Target: a Step Functions state machine running as `caar-root-safety-net`. It does a `Wait` of 300 seconds, then calls the SDK integration `arn:aws:states:::aws-sdk:kms:disableKey` with `{"KeyId": "<root key ARN>"}` (retry 3 times), then `arn:aws:states:::sns:publish` to an alert topic ("root key auto-disabled; was a ceremony running?"). If `DisableKey` still fails after the retries, it publishes an URGENT alert instead. The role `caar-root-safety-net` is trusted by `states.amazonaws.com` and may only `kms:DisableKey`/`kms:DescribeKey` on the root key and `sns:Publish` to the alert topic. EventBridge starts the state machine through its own role, which may only `states:StartExecution` on that state machine. A Lambda with the same three steps works as well.
3. A second rule, the alert rule, publishes to the SNS alert topic on `EnableKey`, `PutKeyPolicy`, `ScheduleKeyDeletion`, `CancelKeyDeletion`, `DisableKey`, and `Sign` for the root key, using the same `$or` match. Create this rule with state `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS`. `Sign` is a read-only management event, and a rule in the normal `ENABLED` state does not receive read-only events, so `Sign` alerts would never arrive.

This setup was tested end to end on Dec 9, 2026. The ceremony role enabled the root at 2:26:54 PM EST, the alert emails arrived, and the safety net disabled the root at 2:31:55 PM EST and sent its own "auto-disabled" alert.

Disabling an already disabled key is harmless, so the net also fires after normal ceremonies. A root that is enabled for more than five minutes is either a ceremony in progress or an incident. A root alert that you did not expect, especially `PutKeyPolicy` or `Sign`, is an incident.

### Ceremony CLI

`npm run ceremony -- <command>` in `issuer/` (or `node dist/ceremony.js` after `npm run build`). It runs on Edmond's machine with his own MFA'd AWS session (for example `aws sts assume-role ... --serial-number ... --token-code ...` or an SSO profile that requires MFA). It needs `@aws-sdk/client-kms` (`npm install --no-save @aws-sdk/client-kms`). It prints documents to stdout or `--out`, progress to stderr, and never prints secrets or the full key ARN (it shows a short label).

| Command | What it does |
| --- | --- |
| `pin --root kms:<ARN> --key-id root-2026 --alg EdDSA --out root.json` | Enable → GetPublicKey → disable. Writes `{key_id, alg, public_key}` for `CAAR_ISSUER_ROOT` and for TEN. Compare it out of band before publishing. |
| `delegate --root kms:<ARN> --pin root.json --party <party> --epoch <n> --key-id <id> --alg <alg> --public-key <b64u> [--days 30] [--not-before <RFC 3339>] [--append delegations.json]` | DescribeKey (must be Disabled, or Enabled with a loud warning) → EnableKey → wait for Enabled → verify the key against the pin (spec, usage, probe signature) → sign → **`finally`: DisableKey, retried, confirmed by DescribeKey**. `--append` keeps only still-valid delegations and adds the new one. |
| `revoke --root kms:<ARN> --pin root.json --party <party> --key-id <id> --alg <alg> --public-key <b64u> --reason <text> [--out revocation.json]` | Same enable/sign/disable flow for a `caar.root-revocation/v1`. |
| `verify --pin root.json [--delegations f] [--revocations f] [--trust f] [--party p]` | Offline check of documents (no AWS). Shows `root_public_key_sha256` (the log's root fingerprint), `valid_now`, and `days_left`. |
| `keygen --out root.pem [--alg EdDSA\|ES256\|ML-DSA-65]` | **Software root** for tests and demos only: an encrypted PKCS#8 file, passphrase in `CAAR_ROOT_PASSPHRASE`. Use `--root software:root.pem` with the other commands. Never for production. |

If the CLI cannot confirm the root is disabled it exits with status 3 and prints the `aws kms disable-key` command to run; the safety net disables it within five minutes anyway.

A demo issuer with no `CAAR_ISSUER_ROOT` mints an in-memory software root (key id `demo-root`, same alg as the demo issuer key, so the PQ preview runs an `ML-DSA-65` or hybrid root) and re-delegates itself before each delegation ends. That root dies with the process. Production refuses to start without `CAAR_ISSUER_ROOT`.

### Runbook: monthly ceremony

Delegations last 30 days. Renew every month, a few days before the current one ends (the issuer alerts `delegation_expiring` from 7 days out and `/v1/trust` shows `not_after`). Plan the session to overlap the admin window if you also need admin calls.

1. Shortly before the configured admin window starts, start a 15-minute MFA session for `caar-root-ceremony` from the ceremony-operator user: `eval "$(aws sts assume-role ... --duration-seconds 900 --serial-number ... --token-code CODE ...)"`, as in [Root key in KMS](#root-key-in-kms). The session expires after 15 minutes, so finish the signing before then.
2. Fetch the live trust document and the issuing key's public key from it, or from `CAAR_ISSUER_KEYS` (`public_key` of the kms entry). Confirm `party_id` and `epoch`.
3. `npm run ceremony -- verify --pin root.json --trust <(curl -s https://issuer.caar-mcp.dev/v1/trust)`. It must verify.
4. `npm run ceremony -- delegate --root kms:$ROOT_ARN --pin root.json --party <party> --epoch <epoch> --key-id <issuing key id> --alg <alg> --public-key <b64u> --not-before <current not_after minus 3 days> --append delegations.json`. Starting the new window inside the old one keeps the published window continuous.
5. Check the CLI said `root ... is disabled again`, and in the console that the key state is `Disabled`.
6. `npm run ceremony -- verify --pin root.json --delegations delegations.json`. Each listed key must be `valid_now: true` (or start before the current one ends).
7. Set `CAAR_ISSUER_DELEGATIONS` (or the file behind `CAAR_ISSUER_DELEGATIONS_FILE`) to the new `delegations.json` and redeploy. Confirm `/v1/trust` lists the new `not_after` and that the startup log `issuer_root_loaded` shows `active_delegation_days_left` near 30.
8. Rotating the issuing key is the same ceremony with a new key: delegate the new key, deploy with both keys (old still active), let TEN see both, switch `active_key_id`, then revoke the old one (below) once its CapCerts have expired.

### Runbook: break-glass revocation

Use when an issuing key may be compromised. It works at any time, outside the admin window, with no admin credential.

1. MFA session as above.
2. `npm run ceremony -- revoke --root kms:$ROOT_ARN --pin root.json --party <party> --key-id <id> --alg <alg> --public-key <b64u> --reason "compromise suspected" --out revocation.json`.
3. `curl -sS -X POST https://issuer.caar-mcp.dev/v1/root/revocations -H 'content-type: application/json' --data @revocation.json`. The issuer verifies it under the pinned root, stores it (`root_revocations` table), republishes `/v1/trust` immediately, and alerts `root_revocation_applied`. Posting it again returns `"already": true`. If the revoked key is the active key, issuance returns `503` from then on. A restart refuses to start while the revoked key is still in `CAAR_ISSUER_KEYS`, so remove it (and set a new, delegated active key) at the next deploy.
4. Also add the document to `CAAR_ISSUER_ROOT_REVOCATIONS` at the next deploy (belt and braces; the stored copy is re-verified and applied at every start).
5. Give the document to TEN directly as well. Verifiers that only cache an older trust document learn of the revocation when they next fetch.
6. Delegate a replacement issuing key (monthly runbook, step 8).

## Admin window and TOTP

Admin calls (`/v1/admin/*`, and any request carrying the real admin key, including `POST /v1/revocations`) are accepted only inside the deployment's configured admin window: a short wall-clock window with configured skew. The window follows the configured zone's wall clock, so it remains DST-aware. The start time, time zone, length, and skew are deployment settings and are not published in this repository. Outside the window the admin key gets the plain 404 and an alert. Without the admin key, admin routes answer the same at any time, so the window cannot be found by probing. Someone who holds the real admin key can still tell. CapCert issuance (`POST /v1/capcerts`), the trust document, and the revocation list are available 24/7. A root-signed revocation is accepted at any time.

Inside the window an admin call needs the admin key **and** a fresh TOTP code (RFC 6238, HMAC-SHA-1, 6 digits, 30-second steps, ±1 step) in `X-CAAR-Admin-TOTP`. A code is single-use: a code from the same or an earlier step is refused as a replay and alerted (`admin_totp_replayed`). For several calls in one window, `POST /v1/admin/session` (admin key + TOTP) returns a session token for `X-CAAR-Admin-Session`, valid until the window closes (at most 5 minutes); it still needs the admin key alongside. Sessions are kept hashed in memory (at most 8) and do not survive a restart.

```bash
code=$(oathtool --totp -b "$CAAR_ISSUER_ADMIN_TOTP_SECRET")
curl -sS https://issuer.caar-mcp.dev/v1/admin/clients \
  -H "authorization: Bearer $CAAR_ISSUER_ADMIN_KEY" -H "x-caar-admin-totp: $code"
```

Production refuses to start without `CAAR_ISSUER_ADMIN_TOTP_SECRET` (base32, at least 16 bytes; generate with `head -c 20 /dev/urandom | base32`, and load it into an authenticator app). It also refuses to start unless all four `CAAR_ISSUER_ADMIN_WINDOW*` settings are set; there is no built-in production window. Demo mode may run without the TOTP secret (admin key only, with a warning) and may set `CAAR_ISSUER_ADMIN_WINDOW=always`.

## Deception, decoy, and alerts

Requests are routed to the decoy, and alerted, when:

* an admin route is requested without the real admin key, at any time of day;
* the **decoy admin key** (`CAAR_ISSUER_DECOY_ADMIN_KEY`) is used anywhere;
* a bait path is requested (`/admin`, `/.env`, `/.git/config`, `/.aws/credentials`, `/wp-login.php`, `/v1/admin/keys/export`, `/v1/admin/export`, `/v1/admin/root`, and others; extend with `CAAR_ISSUER_BAIT_PATHS`);
* one source IP, or one API client, passes `CAAR_ISSUER_FAILURE_THRESHOLD` (default 10) failures within `CAAR_ISSUER_FAILURE_WINDOW_SECONDS` (600): failed API-key or admin auth, failed TOTP, or failed CapCert proof of possession. It then stays flagged for `CAAR_ISSUER_FAILURE_FLAG_SECONDS` (3600). Public reads (`/health`, `/version`, `/v1/trust`, `/v1/revocations`) keep working for flagged sources. The tracker holds at most `CAAR_ISSUER_FAILURE_MAX_TRACKED` (10,000) sources and evicts the oldest, so memory is bounded and a flood cannot lock out real users for long.

The **real admin key** outside the window, on a bait path, or from a flagged source is alerted but never sent to the decoy. It gets the normal 404, so a fabricated success can never mislead the operator. Revocation requests are never sent to the decoy either. A 404 on a revocation always means nothing was revoked.

Routing is a server-side proxy, never a redirect. The issuer forwards the method, path, body, and a few safe headers (`user-agent`, `accept`, `content-type`, ...) plus `x-caar-decoy-reason`, `x-caar-decoy-source-ip`, `x-caar-decoy-request-id`, `x-caar-decoy-auth-fp` (first 16 hex of SHA-256 of the presented bearer token), and `x-caar-decoy-relay` (`CAAR_ISSUER_DECOY_RELAY_TOKEN`, so the decoy can trust the forwarded IP). It never forwards `Authorization`, TOTP, session, PoP, or cookie headers. With `CAAR_ISSUER_DECOY_URL` unset, or when the decoy fails or times out, the response is exactly the normal 404 body; the alert still fires.

Alerts go to `CAAR_ISSUER_ALERT_WEBHOOK_URL` as `{"text": ..., "content": ..., "username": "caar-issuer"}`, which Slack incoming webhooks (`text`) and Discord webhooks (`content`) both accept. Delivery is fire-and-forget with a timeout, at most `CAAR_ISSUER_ALERT_MAX_PER_MINUTE` (10) per minute (the next one reports how many were suppressed), never follows redirects, and never blocks or fails a request. The URL is a secret and is never logged. Every alert is also a structured `alert` log line. Events: `decoy_routed`, `failure_threshold`, `admin_totp_replayed`, `admin_second_factor_failed`, `admin_session_opened`, `root_revocation_applied`, `issuing_key_revoked`, `delegation_expiring`, `delegation_expired`, `trust_rebuild_failed`.

The decoy itself is [`decoy/`](../decoy/README.md): a separate, dependency-free Node service, deployed as its own Railway project, holding no real keys. Run it on the same Railway project's private network (`http://caar-decoy.railway.internal:8080`) or on its own domain over HTTPS.

### Canaries

Plant credentials that are worthless but loud, so a thief who gets past the decoy shows themselves when they try them:

* **AWS honeytoken.** Create an IAM user `caar-backup-ops` with **no permissions** and one access key. Any use shows in CloudTrail as `AccessDenied` (or `GetCallerIdentity`). Add an EventBridge rule on `{"detail": {"userIdentity": {"userName": ["caar-backup-ops"]}}}` (CloudTrail events) to an SNS topic, or use a free AWS key token from canarytokens.org, which emails you on use without any setup in your account. Put the pair on the decoy as `DECOY_CANARY_AWS_ACCESS_KEY_ID` / `DECOY_CANARY_AWS_SECRET_ACCESS_KEY` (served from `/.env` and `/.aws/credentials`), and optionally as unused variables on the issuer (`AWS_BACKUP_ACCESS_KEY_ID`, ...) so an environment dump contains them too.
* **Decoy key file.** Generate a throwaway encrypted PKCS#8 key (`CAAR_ROOT_PASSPHRASE=... npm run ceremony -- keygen --out decoy.pem`), never delegate it, and set it as `DECOY_CANARY_KEY_FILE_PEM` (served from `/v1/admin/keys/export`). A CapCert signed with it fails at every verifier as an unknown key; if it appears anywhere, someone exfiltrated it from the decoy. A canarytokens.org "custom file" or DNS token embedded in the PEM comment works as well.
* **Decoy admin key.** Set `CAAR_ISSUER_DECOY_ADMIN_KEY` to a realistic-looking but different value (the issuer refuses to start if it equals the real one) and leave it where a careless leak would put it (an old `.env.example`, a CI variable named `CAAR_ISSUER_ADMIN_KEY_OLD`). Any use is routed to the decoy and alerted. Set the same value as `DECOY_CANARY_ADMIN_KEY` so `/.env` on the decoy serves it.

Log and report only. Neither the issuer nor the decoy scans, probes, or attacks a source ("hack-back"). Hand logs to the platform, the AWS abuse team, or law enforcement.

## Railway

Do not deploy until this change is reviewed. Nothing in this repo auto-deploys.

An existing production service on PEM keys must have `CAAR_ISSUER_ALLOW_LOCAL_KEYS=1` set before it is redeployed with this version, or it will refuse to start.

1. In the Railway project, create a service from this GitHub repository. Leave **Root Directory** empty (the repository root). The config file is `railway.toml` at that root. It selects `issuer/Dockerfile`, health check `GET /health`, and **one replica**. A second replica would not share the in-memory rate limit; revocations and audit rows are shared through Postgres. The image is Node 24. The next production build uses that image. It does not set `CAAR_ISSUER_DEMO_ALG`. A post-quantum preview belongs in its own Railway environment and service, with fresh secrets, and must not reuse this service's keys or `DATABASE_URL`. See [Post-quantum preview](#post-quantum-preview).
2. Add a Postgres plugin. On the issuer service, set `DATABASE_URL` to the plugin's `DATABASE_URL` reference (Railway's private URL, no TLS). Do not set `CAAR_ISSUER_PGSSL` for that URL. If you use the public proxy URL instead, set `CAAR_ISSUER_PGSSL=require` (or `require-insecure` if the proxy presents a certificate Node will not chain).
3. Set the production variables from the table: `CAAR_ISSUER_MODE=production`, `CAAR_ISSUER_PARTY_ID`, `CAAR_ISSUER_EPOCH`, `CAAR_ISSUER_ADMIN_KEY`, `CAAR_ISSUER_KEY_PEPPER`, `CAAR_ISSUER_KEYS` (or mount `CAAR_ISSUER_KEYS_FILE`). For KMS keys, set `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and the build variable `CAAR_ISSUER_AWS_KMS_SDK`, and consider [static outbound IPs](#restricting-to-railways-static-outbound-ips). For PEM keys, set one passphrase variable per `passphrase_env` and `CAAR_ISSUER_ALLOW_LOCAL_KEYS=1`. Set `CAAR_ISSUER_TRUST_PROXY=1`. Do not set `CAAR_ISSUER_STORE=memory`, `CAAR_ISSUER_DEMO_TOOLS`, or `CAAR_ISSUER_DEMO_CLIENT_KEY`. Railway sets `PORT`.
4. Deploy. Confirm `https://<domain>/health` is `{"ok":true}` and `https://<domain>/v1/trust` shows the party and key ids you expect. The image listens on `0.0.0.0` and `process.env.PORT`.
5. Create the TEN client with `POST /v1/admin/clients` over HTTPS, using the admin key. Give TEN the API key, the pinned keys, the party id, and the epoch, as in [What TEN configures](#what-ten-configures).

Migrations run on startup (`issuer/migrations/001_init.sql`, `002_root_revocations.sql`) under a Postgres advisory lock.

The decoy is a separate Railway service in the same project (root directory `decoy/`, config path `/decoy/railway.toml`), reached by the issuer over the private network. See [decoy/README.md](../decoy/README.md).

### Deploy prerequisites for 0.7.0

0.7.0 changes the trust document to `caar.ten-trust/v1`. **Production cannot run 0.7.0 until a root ceremony has happened.** Do these in order; until step 6 the running 0.6.x service is untouched.

1. Create the root KMS key with the policy above, disable it, and create the ceremony-operator user (MFA device) and the ceremony role (trust policy requires fresh MFA), plus the CloudTrail trail, the alert rule and the safety-net rule and roles. Confirm the safety net by enabling and watching it disable the key within five minutes.
2. `pin` the root; send `root.json` to TEN out of band (TEN pins it instead of the issuing key).
3. `delegate` the current issuing key (key id and public key from `/v1/trust` or `CAAR_ISSUER_KEYS`), `--party caar-issuer --epoch 0` for the hosted party. Keep `delegations.json`.
4. Generate `CAAR_ISSUER_ADMIN_TOTP_SECRET` and enroll it in an authenticator.
5. Optional but recommended: deploy `decoy/` as its own Railway project, generate `CAAR_ISSUER_DECOY_RELAY_TOKEN` and `CAAR_ISSUER_DECOY_ADMIN_KEY`, create the Slack or Discord webhook, and plant the canaries.
6. On the issuer service set `CAAR_ISSUER_ROOT` (contents of `root.json`), `CAAR_ISSUER_DELEGATIONS` (or `_FILE`), `CAAR_ISSUER_ADMIN_TOTP_SECRET`, the four `CAAR_ISSUER_ADMIN_WINDOW*` settings, and the optional `CAAR_ISSUER_DECOY_URL`, `CAAR_ISSUER_DECOY_RELAY_TOKEN`, `CAAR_ISSUER_DECOY_ADMIN_KEY`, `CAAR_ISSUER_ALERT_WEBHOOK_URL`. Remove any `"revoked": true` entry from `CAAR_ISSUER_KEYS` (0.7.0 refuses them; revoke with a root revocation instead). Then deploy.
7. Confirm `issuer_root_loaded` in the log, `/v1/trust` shows `"v": "caar.ten-trust/v1"` with the root and one delegation, and `/version` reports `caar: "0.7.0"`. TEN must run caar-mcp 0.7.0 to read v1.
8. Calendar the monthly ceremony.

Migration `002_root_revocations.sql` runs on startup with the others.

## Threat model (short)

The issuer key is the ability to mint grants for this party. With a KMS key, the private key stays in KMS: a memory or environment read yields AWS credentials that can sign until they are revoked (bound them with the key policy, source-IP condition, and alerting above), but not the key itself, and every signature is logged by CloudTrail. With a PEM key, it is an encrypted PKCS#8 PEM plus a passphrase, both only in the environment or a `0600` file, decrypted into process memory at boot, and a memory read forges certificates for as long as the key is trusted. The database stores client-key hashes (SHA-256 of pepper and key), policies, certificate JSON, the revocation list, and an audit log. It does not store API keys, passphrases, or private keys. A database read does not let someone issue. A database write can change a policy or delete a revocation; treat Postgres as trusted for that state and keep it on Railway's private network.

Stolen API keys can request only what that client's rules allow, and only for a subject key the thief can sign with (`X-CAAR-PoP`). Pin subject public keys in the rule when you know them. `allow_any_subject_key` means any key the caller can prove, bound to that subject id.

Audit lines and HTTP errors omit secrets and stacks. Unauthenticated failures are not written to the audit table (the IP limiter covers probes). Authenticated denials are.

Rate limits are per process. Body size and request time are capped. A full rate-limit map or a full nonce cache on the demo tools fails closed. The demo nonce store is in-memory, bounded, and only exists in demo mode.

The root key is the ability to delegate issuing keys. It is in KMS, disabled at rest, usable only by an MFA'd human role during a ceremony, and auto-disabled by the safety net within five minutes. A full compromise of the issuer process or its AWS credentials yields at most the current issuing key until its delegation ends (30 days by default), and a root revocation cuts that short. It cannot extend a delegation, add a key, or remove a revocation from what verifiers accept.

Admin access needs the admin key, a fresh TOTP code, and the configured admin window. Outside the window the admin key is a tripwire: its use gets a 404 and is alerted. Posting a root revocation needs no admin credential at all, so it works when the admin path is unavailable or compromised.

TEN must pin the root and must load the revocation lists. This service cannot push either into TEN.

See [SECURITY.md](../SECURITY.md) and [DESIGN.md](../DESIGN.md).
