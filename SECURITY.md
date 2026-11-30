# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.5.x | Yes. This is the current line. |
| Older pre-1.0 releases (0.4.x, 0.3.x, 0.2.x, and earlier) | No |

There is no 1.0 release. Fixes land on 0.5.x.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub private vulnerability reporting. Do not open a public GitHub issue, discussion, or pull request for a suspected vulnerability.

Use the repository **Security** tab, then **Report a vulnerability**:

https://github.com/edmondying-hash/caar-mcp/security/advisories/new

Include:

* the affected version (a 0.5.x release, or a git commit if you built from source)
* a reproduction (steps, inputs, and the code path)
* the impact (what an attacker can do if the bug is real)

There is no bug bounty.

Acknowledgement is best effort within 7 days. That window is not a guarantee of a fix date.

## Coordinated disclosure

Please allow up to 90 days after the report before any public disclosure, so a fix can ship on 0.5.x first. If you plan to publish earlier, say so in the report.

## Scope

In scope:

* bypasses of signature, CapCert, role, audience, algorithm binding, or tool-manifest verification (`alg` must match the trusted key; `none` is rejected)
* replay of a hop or nonce (same-server or cross-server) that the verifier should have rejected
* races in the nonce store that accept the same nonce twice
* digest collisions or other ways to bypass a tool, function, or manifest pin
* key handling that lets a caller, service, or issuer signature verify under a key the trust anchor did not authorize, including trusting `issuer_key_id` or `server_key_id` as a key
* accepting a CapCert anchor the verifier's policy did not allow, or trusting one issuer key from two backends

Out of scope:

Behavior that [README.md](README.md) and [docs/FUNCTIONS.md](docs/FUNCTIONS.md) already state as a limit. That includes the example HTTP and ASGI servers, which do not terminate TLS, and a tool description or schema that was already malicious when the issuer signed the digest. Also out of scope are the other documented limits: MCP `tools/list` is not signed and MCP `resources/read` / `prompts/get` are not gated; the binding digest is not a measured boot and does not prove runtime behavior; changes outside source, bytecode, recursive code metadata, defaults, and closure cells (for example mutated module globals or C extensions) are not detected; the shipped signers are in-process (a remote `Signer` is an interface, not a bundled HSM, TPM, or KMS); the nonce store is one process or one SQLite file; call arguments are checked for Python signature binding (`inspect.signature`) rather than a full JSON Schema type validator; this is not the rest of the CAAR runtime (no shell sandbox, SQL hash chain, federation, or AI self-healing). Those are design limits, not undisclosed vulnerabilities.
