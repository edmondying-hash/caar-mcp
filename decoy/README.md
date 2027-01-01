# caar-decoy

A deception endpoint for the [CAAR issuer](../issuer/README.md). It holds **no real keys and no real data**. Every response is fabricated, and every request is logged and reported.

The issuer proxies a request here (server-side, never a redirect) when it sees an admin route requested without the real admin key, the decoy admin key, a bait path, or a source over the failure threshold. The decoy can also be exposed on its own domain to catch scanners directly.

## What it does

* Answers plausible fakes: an empty `/v1/admin/clients` list, a fake client `api_key`, fake admin session tokens, a fake audit log, `401`/`404` on unknown admin routes, a login page for `/admin` and `/wp-login.php`, and canaries on `/.env`, `/.aws/credentials`, `/.git/config`, and `/v1/admin/keys/export`.
* Adds a small random delay (`DECOY_DELAY_MS`, default 120 ms plus jitter).
* Writes one JSON line per request on stdout (`event: "decoy_hit"`): request id, issuer request id, routing reason, source IP and where it came from, method, path, query, user agent, the issuer's bearer-token fingerprint (first 16 hex of SHA-256; never the token), a header allow-list (credential headers are dropped), body size and SHA-256 (not the body), status, and timing.
* Sends a short alert to `DECOY_ALERT_WEBHOOK_URL` (Slack and Discord JSON), asynchronously, rate-limited (`DECOY_ALERT_MAX_PER_MINUTE`, default 10), never blocking a response.

It trusts `x-caar-decoy-source-ip` and the other `x-caar-decoy-*` headers only when `x-caar-decoy-relay` equals `DECOY_RELAY_TOKEN`; otherwise it logs the socket address (`ip_source: "socket"`) and treats the request as direct.

**Log and report only.** It never scans, probes, fingerprints back, or attacks a source ("hack-back"), and it never executes anything it receives. Hand logs to the hosting platform, the AWS abuse team, or law enforcement.

It never claims that a certificate was revoked, and the issuer never sends it the real admin key's requests.

## Environment

| Variable | Meaning |
| --- | --- |
| `PORT` | Default 8080. |
| `DECOY_RELAY_TOKEN` | Shared secret; same value as `CAAR_ISSUER_DECOY_RELAY_TOKEN` on the issuer. |
| `DECOY_ALERT_WEBHOOK_URL` | Slack or Discord incoming webhook. Secret; never logged. |
| `DECOY_ALERT_MAX_PER_MINUTE` | Default 10. |
| `DECOY_DELAY_MS` | Base response delay. Default 120. `0` disables. |
| `DECOY_CANARY_ADMIN_KEY` | The issuer's `CAAR_ISSUER_DECOY_ADMIN_KEY`, served in `/.env`. |
| `DECOY_CANARY_AWS_ACCESS_KEY_ID`, `DECOY_CANARY_AWS_SECRET_ACCESS_KEY` | Honeytoken AWS key (an IAM user with no permissions and a CloudTrail alert, or a canarytokens.org AWS token). Served in `/.env` and `/.aws/credentials`. |
| `DECOY_CANARY_KEY_FILE_PEM` | A throwaway, never-delegated encrypted key (newlines as `\n`), served from the key export bait route. |

Without canary variables it serves obviously random placeholder values. Never put a real credential here; see [Canaries](../issuer/README.md#canaries).

## Run and test

No dependencies. Node 22 or 24.

```bash
cd decoy
npm test
PORT=8081 node src/server.js
```

## Deploy (Railway)

A separate service in the issuer's Railway project: root directory `decoy/`, config file `/decoy/railway.toml` (Dockerfile build, `GET /health` check, one replica). Give it a private-network name (`caar-decoy`) and set `CAAR_ISSUER_DECOY_URL=http://caar-decoy.railway.internal:8080` on the issuer. A public domain is optional. It needs no database and no AWS credentials.
