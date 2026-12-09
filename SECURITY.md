# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.7.x | Yes. This is the current line. |
| 0.6.x | No. Upgrade to 0.7.x (trust document format changed). |
| Older pre-1.0 releases (0.5.x, 0.4.x, 0.3.x, 0.2.x, and earlier) | No |

There is no 1.0 release. Fixes land on 0.7.x. 0.7.0 adds a two-tier root (a pinned, normally offline root key that signs issuing-key delegations and revocations; `caar.ten-trust/v1`), the issuer admin window with TOTP, and decoy routing. 0.6.0 replaced `caar.hop/v0` with `caar.hop/v1` and adds optional post-quantum signatures (`ML-DSA-65`, `ML-DSA-65-Ed25519`, `SLH-DSA-SHA2-128s`, and experimental `SLH-DSA-SHA2-128f`).

## Reporting a vulnerability

Report vulnerabilities privately through GitHub private vulnerability reporting. Do not open a public GitHub issue, discussion, or pull request for a suspected vulnerability.

Use the repository **Security** tab, then **Report a vulnerability**:

https://github.com/edmondying-hash/caar-mcp/security/advisories/new

Include:

* the affected version (a 0.7.x release, or a git commit if you built from source)
* a reproduction (steps, inputs, and the code path)
* the impact (what an attacker can do if the bug is real)

There is no bug bounty.

Acknowledgement is best effort within 7 days. That window is not a guarantee of a fix date.

## Coordinated disclosure

Please allow up to 90 days after the report before any public disclosure, so a fix can ship on 0.7.x first. If you plan to publish earlier, say so in the report.

## Scope

In scope:

* bypasses of signature, CapCert, role, audience, algorithm binding, hop-v1 claim binding, or tool-manifest verification (`alg` must match the trusted key; `none` is rejected; a hybrid or post-quantum subject must not verify as Ed25519)
* replay of a hop or nonce (same-server or cross-server) that the verifier should have rejected
* races in the nonce store that accept the same nonce twice
* digest collisions or other ways to bypass a tool, function, or manifest pin
* key handling that lets a caller, service, or issuer signature verify under a key the trust anchor did not authorize, including trusting `issuer_key_id` or `server_key_id` as a key
* accepting a CapCert anchor the verifier's policy did not allow, or trusting one issuer key from two backends
* accepting an issuing key without a valid root delegation, outside its delegation window, past the 90-day cap, under a root other than the pinned one, or after a valid root revocation; or a root signature that verifies as any other CAAR document (or the reverse)

Out of scope:

Behavior that [README.md](README.md) and [docs/FUNCTIONS.md](docs/FUNCTIONS.md) already state as a limit. That includes the example HTTP and ASGI servers, which do not terminate TLS, and a tool description or schema that was already malicious when the issuer signed the digest. Also out of scope are the other documented limits: MCP `tools/list` is not signed and MCP `resources/read` / `prompts/get` are not gated; the binding digest is not a measured boot and does not prove runtime behavior; changes outside source, bytecode, recursive code metadata, defaults, and closure cells (for example mutated module globals or C extensions) are not detected; the library's shipped signers are in-process (a remote `Signer` is an interface; the only bundled remote signer is the issuer service's AWS KMS signer, and there is no HSM, TPM, or other KMS integration); the nonce store is one process or one SQLite file; call arguments are checked for Python signature binding (`inspect.signature`) rather than a full JSON Schema type validator; this is not the rest of the CAAR runtime (no shell sandbox, SQL hash chain, federation, or AI self-healing). Those are design limits, not undisclosed vulnerabilities. SLH-DSA hop subjects are body-only: `X-CAAR-Hop` and `X-CAAR-Present` refuse them, and MCP `_meta` or the function-call body is the transport. A parent hop's audience is not required to equal the child subject, and the artifact cache is per process. Both are documented future options, not 0.7.0 behavior.

## CapCert issuer service

`issuer/` issues CapCerts for one party. The hosted deployment is `https://issuer.caar-mcp.dev` (`/health`, `/version`, `/v1/trust`, `/v1/revocations`). Pin the party's root key out of band and verify the live `/v1/trust` document against it (`rootedTenBackend`). A party id, epoch, or public key copied from the README is not the pin.

It is in scope for this policy when a bug lets a caller obtain a certificate the party's policy did not allow, forge or swap a signature, skip the subject-key proof, read a private key or API key from a response or log, or make `GET /v1/revocations` omit an id that was revoked and is still inside the cap. Also in scope: starting or issuing without a valid delegation, or after a stored root revocation; an admin call succeeding outside the admin window, without a valid TOTP code, or with a replayed code; a request routed to the decoy carrying the caller's credentials or receiving real data; and the alert webhook URL, TOTP secret, or relay token appearing in a response or log.

Out of scope for the issuer, in addition to the library limits above:

* A verifier that does not pin the root, or does not pass `/v1/revocations` into `verifyCapcert`. Expiry is then the only bound.
* A database administrator changing policies or deleting revocation rows. Postgres is trusted for that state. It does not hold issuer private keys or raw API keys.
* Demo mode (`CAAR_ISSUER_MODE=demo`), ephemeral issuer keys, the in-memory store, and `/demo` toy tools. Those are refused in production. Do not point TEN at a demo process. `CAAR_ISSUER_ALLOW_PQ_SUBJECTS` is demo-only: production ignores it and logs a warning. Post-quantum subject certificates from a demo issuer are not a production trust anchor.
* Rate limits, which are per process. Run one replica, as `railway.toml` does.
* Compromise of the root ceremony principal together with its MFA device, of the AWS account root, or of the operator's machine during a ceremony. The KMS key policy, the five-minute safety net, and CloudTrail alerts are the controls.
* The decoy service's fake responses and canary credentials, and what an attacker does with them. They are bait by design. The issuer and decoy log and report; they do not probe or attack sources.
* The admin window, failure tracker, and sessions are per process and in memory, like the rate limits.
* A subject digest the client supplied. The issuer binds it into the cert and does not evaluate tool code.
* `allow_any_subject_key` on a rule the operator chose. Possession of the API key plus any subject key is then enough for that subject id.

Issuer signing keys are either AWS KMS keys, pinned by public key and checked at startup, or encrypted PKCS#8 decrypted only in process memory; production accepts the second only with `CAAR_ISSUER_ALLOW_LOCAL_KEYS=1`. Private keys, passphrases, AWS credentials, and key ARNs are never logged. Production will not generate a key. In scope for the KMS signer: a signature that KMS returned for a different key, algorithm, or message being accepted; an ES256 signature leaving the issuer in a form other than 64-byte low-S `r‖s`; issuance continuing after a KMS failure; and an ARN or account id appearing in a certificate, the trust document, a response, or a log line. Out of scope: AWS account compromise, and misuse of valid AWS credentials within the IAM and key policies the operator set. Report issuer vulnerabilities the same way as library vulnerabilities, privately.
