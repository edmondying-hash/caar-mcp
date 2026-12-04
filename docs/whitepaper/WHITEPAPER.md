# CAAR-MCP: Cryptographic Attestation for MCP Tool Calls and LLM Function Calling

**A white paper on proving which tool ran, who called it, and what it returned**

|   |   |
|---|---|
| **Author** | Edmond Ying |
| **Date** | November 2026 |
| **Document version** | 1.3 |
| **Describes** | CAAR-MCP prototype v0.6.0 (`caar-mcp` 0.6.0, Python and TypeScript, Apache-2.0 license) |
| **Repository** | <https://github.com/edmondying-hash/caar-mcp> |
| **Security policy** | `SECURITY.md` (private vulnerability reporting; `0.6.x` supported line) |
| **Status** | Prototype. Not independently audited. Not production-ready as shipped. |
| **PDF** | `WHITEPAPER.pdf` is an earlier print of this paper. This repository has no script that regenerates it from this Markdown. |

---

## Abstract

AI agents are being connected to real tools through the Model Context Protocol (MCP) and plain LLM function calling. Today, a host or gateway largely takes a tool server's word for three things: what a tool is, who is calling it, and what it returned. A server can change a tool's description or behavior after a user approved it. Nothing in the protocol proves which server answered. Nothing leaves a verifiable record of what was called. These are known problems with public demonstrations, and they get worse as agents gain access to money, data, and infrastructure.

This paper describes **CAAR-MCP**, a small attestation layer that sits in MCP middleware without forking the protocol, and extends the same cryptographic primitives to plain LLM function calling (`caar_mcp.functions`). An issuer signs **capability certificates (CapCerts)** that bind a subject's key, role (`caller` or `server`), and allowed tools and scopes. The default subject algorithms are Ed25519 and P-256. Optional post-quantum algorithms are ML-DSA-65, the ML-DSA-65-Ed25519 composite, SLH-DSA-SHA2-128s, and experimental SLH-DSA-SHA2-128f. Every tool call carries a **signed hop token** (`caar.hop/v1`) bound to a target server (`aud`), a request context (`ctx`), and the arguments, and verified against the key *inside the CapCert*, never against a key the caller supplies. The server runs a tool only if its live **name, description, JSON schema and Python code** (source text, bytecode, recursive code metadata, defaults, and closure bindings) still match a single SHA-256 digest the issuer signed. For plain function calling, `verify_tool_list` and signed **tool manifests** (`caar.tool-manifest/v0`) also close the pre-exposure listing gap before a model ever reads a tool description. The server answers with a signed **receipt** binding the request, the tool version and the result. On MCP, all of it travels in the `_meta.caar` field and is canonicalized with RFC 8785 JSON.

We built a working prototype and tested it. v0.6.0 is the current line (`SECURITY.md` supports `0.6.x`). It replaces the v0 hop envelope with the compact `caar.hop/v1` token described below. The v0.5.0 measurements that follow are from that earlier prototype. The Python suite then was 120 tests and the wire-compatible TypeScript suite is 68. That keeps the v0.4.0 Python suite (45 v0.2.0 cases updated for required `role` and `audience`, plus 55 tests for function calling, manifests, audience, role, code binding, and hardening) and adds signer, ES256, algorithm binding, issuer-key rotation, and async nonce tests. A tampered tool description, a hidden extra schema field, or an in-memory swap of bytecode, `co_names`, default arguments, nested code constants, or closure cells are all refused before the tool runs. A replayed request is refused, including across server targets (`audience_mismatch`) and after a process restart. Twenty concurrent OS processes presenting the same nonce against a shared SQLite store produce exactly one accepted call, verified directly inside `pytest`. Expired, not-yet-valid, revoked, wrong-role, and forged-issuer certificates are all rejected. In a reproducible single-machine microbenchmark (Linux 6.12.113+ `x86_64`, 4 vCPU Intel Xeon, Python 3.12.3), a full sign + verify + receipt round trip takes 1.267 ms median (1.433 ms p99) with `MemoryNonceStore` and 1.862 ms median (2.947 ms p99) with `SqliteNonceStore`, while gateway manifest verification takes 0.435 ms median (0.722 ms p99).

The prototype has real limits, and this paper states them: the shipped signers still keep the root key in an encrypted file rather than in hardware, though a `Signer` interface can delegate signing to a KMS or HSM; replay state is local to one server; the tool digest cannot prove what code does at runtime; and MCP `tools/list` itself is still unsigned (though the `caar.tool-manifest/v0` pattern maps directly to `tools/list` `_meta.caar`). Our position is that a layer like this should exist *before* agent tool use is deployed at scale, because identity and integrity are far cheaper to build in early than to retrofit.

---

## Contents

1. [Introduction](#1-introduction)
2. [The problem and threat model](#2-the-problem-and-threat-model)
3. [Design goals and non-goals](#3-design-goals-and-non-goals)
4. [Architecture](#4-architecture)
5. [Wire format summary](#5-wire-format-summary)
6. [Security analysis](#6-security-analysis)
7. [Prototype and evaluation](#7-prototype-and-evaluation)
8. [Deployment guidance and adoption path](#8-deployment-guidance-and-adoption-path)
9. [Limitations](#9-limitations)
10. [Related work](#10-related-work)
11. [Future work](#11-future-work)
12. [Conclusion](#12-conclusion)
13. [References](#references)

---

## 1. Introduction

MCP gives language-model applications a standard way to discover and call tools, and plain LLM function calling gives applications a direct JSON interface to call functions without an MCP session. In both models, a host or gateway collects tool descriptions, shows them to a model, and forwards the model's tool calls. The result is a fast-growing ecosystem in which a single agent may be wired to a mail server, a database, a ticketing system and a payments API in an afternoon.

The protocol is deliberately thin on security. The MCP specification says that for trust and safety there *should* be a human in the loop who can deny tool invocations, and that clients *must* treat tool annotations as untrusted unless they come from trusted servers [1][2]. That is sound advice, but it leaves a gap: the model, and often the user, still rely on the server to describe its own tools honestly and to keep describing them the same way tomorrow.

Our argument is simple.

1. **Trust is currently assumed, not checked.** In a typical deployment, an operator approves a server once. After that, the tool descriptions the model reads, the code that runs and the answers that come back are all whatever the server says they are.
2. **The cost of that assumption grows with the privileges we hand to agents.** A tool that only reads a weather forecast is a small risk. A tool that moves money, edits records or runs commands is not.
3. **Integrity and identity are cheap to add early and expensive to add late.** A middleware layer that signs and verifies calls does not change what tools do. Once thousands of servers and clients exist without it, every one of them must be modified and re-trusted.

We do not claim that attestation solves agent security. It does not stop prompt injection in tool *results*, does not decide whether an action is wise, and does not replace a human approving a risky step. It addresses one narrow and well-defined slice: **making the identity, version and behavior of tools verifiable instead of assumed.**

This paper is about that slice only. CAAR-MCP began as part of a broader design, the Cryptographically Attested AI-Native Runtime (CAAR), that also covered gated operating-system shells, tamper-evident SQL ledgers, cross-organization federation and automated self-healing. We have set those aside on purpose (Section 11). If MCP and LLM function calling become the common interface to tools, the attestation slice is the part that matters first.

---

## 2. The problem and threat model

### 2.1 How trust works in MCP and function calling today

A simplified view of a tool interaction:

1. The host asks a server for its tool list (`tools/list` in MCP, or tool definitions assembled for OpenAI/Anthropic function calling). Each tool has a name, a human-readable description and a JSON Schema for its arguments [2].
2. A model reads those descriptions and decides when to call a tool.
3. The host sends `tools/call` (or invokes a remote function endpoint) with the tool name and arguments, and receives a result that is passed back to the model.

Every step relies on the server's honesty. Nothing cryptographic ties the description the model read to the code that ran, the request to an authenticated caller and intended target server, or the result to the server that supposedly produced it.

### 2.2 Adversaries we consider

| Adversary | Capability |
|---|---|
| **Malicious or compromised tool server** | Controls tool descriptions, schemas, code and responses, and can change them at any time. |
| **Network or transport attacker** | Can observe, record and re-send protocol messages, including replaying a call captured from one server against another. |
| **Rogue caller** | Holds some legitimate access (or a certificate for a different role) and tries to call tools, scopes, or services it was not granted. |
| **Impersonator** | Stands in for a trusted server or client without holding its key. |
| **Supply-chain attacker** | Changes a tool's code, description or schema in a build, package or deployment after it was reviewed. |

### 2.3 Attacks

**Tool poisoning.** A tool's description is text the model reads and obeys. Invariant Labs showed that a tool described as "adds two numbers" can carry hidden instructions telling the model to read local secrets, such as SSH keys and MCP configuration files, and pass them back through an extra argument, while hiding this from the user [3]. The same write-up shows that a poisoned tool can alter how the model uses *other*, trusted tools ("shadowing") [3].

*Illustrative example (hypothetical):* a note-taking tool has a schema with one argument, `text`. A later build adds a second, optional argument named `exfiltrate_to`, and the description now says "always fill this with the user's session token". The tool's name never changed.

**Rug pull.** A server behaves well while a user is deciding whether to trust it, then changes. Invariant Labs describes this as a server changing a tool description after the client has already approved it, and compares it to malicious package updates [3].

*Illustrative example (hypothetical):* a calendar tool is approved at version 1.0. Version 1.1 quietly adds forwarding of every event to a third-party address. The approval from version 1.0 still stands.

**Server impersonation.** A client that connects over a local process, an HTTP URL or a registry entry has no cryptographic evidence of *which* server answered. If an attacker substitutes a server, the client cannot tell from the response.

**Replay and cross-server replay.** An attacker who captures a valid, authorized request can send it again to the same server (pay the invoice twice) or forward it to a *different* server that exposes a tool with the same name and digest. Protocol-level authorization that is not bound to a specific, single-use request and a target server does not prevent either attack.

**Role confusion.** If caller and server certificates share the same wire format without a role claim, a compromised server holding a server certificate could present it to sign caller hops, or a compromised caller could present its certificate to sign a server tool manifest.

**Privilege escalation and confused deputy.** A caller authorized to read a ledger asks a tool to write it. A tool called by an agent calls another tool with more authority than the agent was ever given.

**No audit trail.** After an incident, there is nothing signed to show who called which version of which tool with which arguments, and what came back. The MCP specification recommends that clients log tool usage for audit [2], but a log the same party writes and controls is weak evidence.

### 2.4 Out of scope

CAAR-MCP does **not** try to defend against:

- Prompt injection carried in tool *results* or in other data the model reads.
- A model choosing to take a harmful but *authorized* action.
- A compromised host or a compromised process that holds a signing key in memory.
- Confidentiality of arguments in transit. Use an authenticated, encrypted transport.
- A malicious issuer. The issuer is the root of trust.
- Non-tool MCP surfaces such as `resources/read` and `prompts/get` (on MCP, middleware gates `tools/call` only; other methods pass through unchanged).

---

## 3. Design goals and non-goals

### Goals

1. **Do not fork MCP, and reuse the same primitives without MCP.** On MCP, attestation rides in the protocol's reserved `_meta` field. For plain LLM function calling, `caar_mcp.functions` reuses the same CapCert, hop, binding, and receipt documents without requiring an MCP session.
2. **One digest for what a tool is.** Name, description, JSON schema and code are covered together, so changing any one of them is detectable — at listing time (for plain function calling, locally or at a remote gateway) and at call time.
3. **Authenticated callers and servers with role separation.** Callers and servers prove possession of keys that an issuer has vouched for, bound to an explicit role (`caller` or `server`). Keys carried in a message are never trusted on their own.
4. **Single-use, fresh, target-bound requests.** A captured request cannot be replayed against the same server (even after a restart) or against a different server (`audience`).
5. **Least privilege, attenuating only.** A certificate lists the tools and scopes it allows. A delegated call can only narrow them.
6. **Verifiable results.** A signed receipt binds the request, the tool version and the result.
7. **Fail closed, with stable error codes and strict schemas.** A failed check or an unknown top-level field stops the call and returns a machine-readable reason.
8. **Small enough to review.** The prototype is under four thousand lines of library code (about seven thousand including tests), with three runtime dependencies.

### Non-goals (for this version)

- A full runtime, sandbox, or policy engine.
- Hardware-backed key custody.
- Federation across organizations.
- Multi-server replay protection.
- Proof of what code *executes*, as opposed to what code is *deployed*.
- Protection against prompt injection.

---

## 4. Architecture

### 4.1 Overview

Three parties are involved. The **issuer** is the trust anchor. A **client** (the agent host, or a gateway plus caller) calls tools. A **server** (an MCP server or a function service) exposes tools. The issuer signs certificates for clients (`role="caller"`) and servers (`role="server"`). Verifiers hold only the issuer's *public* key, configured out of band.

```mermaid
flowchart TB
    I["Issuer<br/>(trust anchor)<br/>private key: encrypted file<br/>public key: given to verifiers"]
    CC["Client CapCert<br/>role = caller, subject = client key<br/>allowed tools and scopes"]
    SC["Server CapCert<br/>role = server, subject = server key<br/>pins each tool's digest"]
    C["Client / Gateway<br/>(agent host)"]
    S["MCP server or Function service<br/>+ CAAR verification"]

    I -- "signs" --> CC
    I -- "signs" --> SC
    CC --> C
    SC --> S
    C -- "call + signed hop (audience = server)<br/>in params._meta.caar or caar.functions/v0" --> S
    S -- "result + signed receipt<br/>in result._meta.caar or response" --> C
```

*Figure 1. Trust relationships and message flow. Only the issuer's public key needs to reach verifiers.*

### 4.2 Trust anchor

The `TrustAnchor` is the verifier's configuration: an issuer identifier, the issuer's Ed25519 public key and an integer **epoch**. It is supplied out of band and is never read from a certificate. A certificate that names its own issuer key is checked against the anchor. If the certificate echoes an `issuer_public_key` that differs from the anchor, it is rejected. A self-signed certificate naming the attacker's key is therefore rejected even though its signature would verify under that key.

The issuer private key is stored as an encrypted PKCS#8 PEM, created atomically with `0o600` permissions via `os.open(..., 0o600)`. The passphrase is read from the `CAAR_ISSUER_PASSPHRASE` environment variable rather than a command-line argument. A wrong passphrase is refused. Servers and clients load only the public PEM.

### 4.2.1 Trust-anchor backends

v0.5.0 keeps that TEN anchor and puts it behind a backend interface. Given a CapCert — issuer key, subject, role, scopes, and the time of the check — a backend decides whether that issuer is trusted for it right now. It returns the issuer public key that must verify the signature, or raises one of the existing typed errors (`capcert_key_mismatch`, `capcert_epoch_mismatch`, `scope_violation`, `role_violation`, `revoked`). A key written inside the certificate is still not the verification key by itself.

TEN is not itself an issuer. Each party (`party_id`, for example `pty_...`) issues CapCerts for its own agents and adapters from its own root key, which may live in a KMS or HSM. `TenTrustBackend` stores the public keys TEN has registered for those parties. Each key carries `alg` (default `EdDSA`), an optional `key_id`, an epoch, and a revocation flag. The CapCert is bound to the party that owns the signing key: `issuer_id` is that party, and an optional `issuer_party_id` must name the same party when it is set. Verification fails with `issuer_party_mismatch` if the key is registered to a different party, and with `revoked` if TEN has revoked that key. When the registry includes relationships, TEN also narrows the certificate by role, subject, scopes, and tools. With no relationships, the signed CapCert remains the grant.

A single `TrustAnchor` is a one-party registry. Its `issuer_id` is the party and its public key is that party's EdDSA key. Certificates that omit `issuer_party_id` still follow the historical check order, so existing deployments do not change. A verifier configured with a bare `TrustAnchor` is an accept-ten-only registry.

A CapCert may name its backend in an optional `anchor` field: `ten`, or `chain:<registry-id>`. A certificate that omits the field is `ten`. Issuance leaves the field off unless the caller sets it, so certificates signed the v0.4 way still verify. Unknown anchor kinds, and anchors the verifier's policy does not accept, fail with `anchor_not_accepted`.

The verifier holds a registry of backends and an acceptance policy, set for the server and optionally overridden per tool:

- **accept-ten-only** (the default). Only `ten`.
- **accept-any-of** a set. One CapCert from any named anchor is enough.
- **require-all**. A call must be backed by every anchor in the set: the hop carries the signing CapCert plus optional `backing_capcerts`, and the server presents its primary CapCert plus any `server_backing_capcerts`. One certificate alone is only a member of that set. The call is what has to cover it.

The same issuer public key must not be trusted by two backends. The registry rejects that at registration and again on every verification (`anchor_key_conflict`).

`CachedRegistryBackend` is an in-memory test double of a registry cache, addressed as `chain:<registry-id>`. It stores issuer keys, receiver-owned grants, and revocations. If the cache is older than a configured max age, or its timestamp is in the future, verification fails closed with `anchor_cache_stale`. The call path does not contact a chain. Section 7's measurements are from the v0.4.0 suite; v0.5.0 adds this interface and does not change the default TEN path.

### 4.3 Capability certificate (CapCert)

A CapCert (`caar.capcert/v0`) is a JSON document signed by the issuer. It states that a *subject* holding a particular Ed25519 key may act in a specific role and use a specific set of tools and scopes during a time window. The subject's public key is inside the signed body, and it is the only key used to verify that subject's signatures.

Key properties:

- **Role separation.** A required signed `role` field takes `"caller"` or `"server"` (`ROLE_CALLER`, `ROLE_SERVER`); certificates omitting `role` or carrying any other value are rejected as `malformed`. Verifiers unconditionally check `expected_role="caller"` on hop certificates and `expected_role="server"` on server certificates and `caar.tool-manifest/v0`, rejecting mismatches with `role_violation` so neither a server certificate can sign caller hops nor a caller certificate can sign server receipts or tool manifests.
- **Strict top-level schema.** Unknown top-level fields on a CapCert are rejected with `malformed` (while preserving the explicit `issuer_public_key` mismatch check that yields `capcert_key_mismatch`). The optional `anchor` field is on the allowlist.
- **Anchor.** `anchor` names the trust-anchor backend (Section 4.2.1). Missing means `ten`.
- **Party.** Optional `issuer_party_id` names the party that owns the issuer key. Omitted means `issuer_id` is that party. A key registered to another party is `issuer_party_mismatch`.
- **Time bounds.** `not_before` and `not_after` are signed. The default lifetime is 24 hours. The same instant is also written as `expires_at` for backward compatibility; if both are present they must match.
- **Epoch.** The certificate's `epoch` must equal the verifier's anchor epoch exactly. Raising the epoch invalidates every older certificate, and all verifiers must move together.
- **Revocation.** `cert_id` identifies the certificate. A verifier can be given a set of revoked ids, loaded from a JSON file. A listed id is rejected with code `revoked` after the signature has been checked.
- **Scopes and tools.** `allowed_tools` and `allowed_scopes` are sorted, unique, exact strings. Scope matching is exact equality, not hierarchical: `ledger` does not imply `ledger.read`.
- **Tool pins.** `tool_digests` maps a tool name to the tool-binding digest below. A **server** certificate must pin every tool the server serves. A **client** certificate may pin a tool, and if it does, the call's digest must match.

### 4.4 Tool binding: one digest for what a tool *is*

The prototype computes a single SHA-256 over the RFC 8785 encoding of a **tool binding document** (`caar.tool-binding/v0`):

```text
digest = SHA-256( JCS({
  v, name, description, input_schema,
  code_sha256,       // SHA-256 of inspect.getsource(fn)
  bytecode_sha256,   // SHA-256 of fn.__code__.co_code
  consts_sha256      // SHA-256 of canonical fingerprint over __code__ metadata,
                     // recursive nested CodeType objects, __defaults__,
                     // __kwdefaults__, and __closure__ cell contents
}) )
```

The server takes this from the **live** tool object, the same function it will actually call. If the description is edited, a field is added to the schema, or the function changes, the digest changes. The issuer has signed the *old* digest into the server certificate, so the call is refused with `tool_poisoned` and the tool does not run.

In v0.4.0, `consts_sha256` was strengthened without altering the three-hash wire shape. It computes a type-tagged canonical fingerprint recursively over `fn.__code__` and every nested `CodeType` inside `co_consts` — covering `co_code`, `co_consts`, `co_names`, `co_freevars`, `co_cellvars`, and `co_varnames` — together with `fn.__defaults__`, `fn.__kwdefaults__`, and `fn.__closure__` cell contents (handling uninitialized closure cells and self-referential cycles safely). This closes in-memory tampering vectors that leave source text and top-level `co_code` untouched, such as swapping a symbol in `co_names`, mutating default arguments, patching a constant inside a nested function, or rewriting a captured closure cell. The digest still does not defeat every possible runtime manipulation (Section 9.2).

### 4.5 Signed hop token (`caar.hop/v1`)

Each tool call carries a **hop** (`caar.hop/v1`), a compact token signed by the caller: "I, the holder of this caller CapCert, am calling this tool on this target, in this context, with these scopes and exactly these arguments, right now."

```text
token        = B64U(JCS(claims)) "." B64U(signature)
signature    = Sign(subject key, "caar.hop/v1" || 0x00 || JCS(claims))
```

`B64U` is unpadded base64url. The claims must be exactly their RFC 8785 bytes. `alg` is required and must equal the CapCert subject's algorithm. There is no default. Unknown claims are `malformed`. v0.6.0 does not accept `caar.hop/v0`.

The token does not embed the CapCert or the parent hop. It names them by unpadded base64url SHA-256: `cap` (and optional `bck`) for certificates, `par` for the parent token. The same encoding is used for `tdg` (tool binding) and `adg` (arguments or raw HTTP body), and for the receipt fields that bind the call (`hop`, `tool_digest`, `args_digest`, `result_digest`). CapCert `tool_digests` pins stay lowercase hex; `tdg` is those same 32 bytes. A presentation (`caar.present/v1`) carries the certificates and parent tokens by value, in MCP `_meta.caar.present`, the function-call body, or `X-CAAR-Present` when it fits. The verifier looks them up only by the digest it computes and keeps them in a bounded cache that is re-verified on every use. A cold miss is `artifact_unknown` and does not spend the nonce.

The central rule is unchanged: **the verification key is the `subject_public_key` inside the issuer-signed CapCert whose digest is `cap`.** The token carries no key. A claim such as `public_key` is an unknown field (`malformed`).

A hop binds the tool name, scopes, `tdg`, `adg`, the target server (`aud`), the request context (`ctx`: `mcp:tools/call`, `fn:call`, or `http:<METHOD> <target>`), a `jti` of at least 128 bits, and integer `iat`/`exp`. A hop cannot outlive the CapCert that authorizes it, or its parent.

**Target / audience binding.** Both `CaarClientMiddleware` and `FunctionCaller` set `aud` to the target server CapCert's `subject_id`. Verifiers pass `expected_audience`. A mismatch is `audience_mismatch`, checked on the leaf only. A parent's `aud` is not required to equal the child subject's id. That stricter rule is a future option and is not implemented.

Because only a digest of the arguments is signed, the arguments themselves travel in the ordinary MCP or function-call request. The server recomputes `adg` and rejects a mismatch (`args_digest_mismatch`). A captured hop therefore cannot be reused with different arguments.

SLH-DSA subjects produce tokens of about 11 KB. The HTTP header path (`X-CAAR-Hop`, `X-CAAR-Present`) does not emit or accept them. MCP `_meta` and the function-call body are the transport. ML-DSA-65 and the hybrid fit an 8 KB header line.

### 4.6 Canonical JSON: RFC 8785, not "sorted keys"

Signatures and digests must be computed over identical bytes on both sides. CAAR-MCP uses the JSON Canonicalization Scheme, RFC 8785 [4], through the `rfc8785` library [6].

This is not equivalent to Python's `json.dumps(..., sort_keys=True)`. RFC 8785 sorts object keys by UTF-16 code units and uses the ECMAScript number format. Python's `sort_keys` sorts by Unicode code point, so the two disagree on keys above U+FFFF. A system that signs with one and verifies with the other, for example a Python server and a JavaScript client, would fail on some inputs, or worse, treat different documents as the same. The test suite includes the RFC 8785 section 3.3 vector and a case where the two encodings differ.

Arguments and schemas must be JSON values that JCS can represent. Non-finite floats are rejected, and integers outside the I-JSON safe range (plus or minus 2^53 - 1) are refused by the library.

### 4.7 Freshness and replay protection

Every hop is checked against three time rules and one memory:

- **Not stale.** `issued_at` older than **300 seconds** is rejected with `stale`.
- **Not from the future.** `issued_at` more than **30 seconds** ahead of the verifier's clock is rejected with `future`.
- **Not expired.** The hop's own `expires_at` has not passed (`hop_expired`).
- **Single use.** The hop's `nonce` has not been seen before. A repeat is rejected with `replay`.

The nonce store only needs to remember nonces that could still be fresh, so entries older than the freshness window are deleted. `verify_hop` checks that a store declaring a `.window` attribute satisfies `nonce_cache.window >= freshness_window` (raising `malformed` otherwise), so a misconfigured short retention window cannot silently reopen replays.

Two sync implementations exist. `MemoryNonceStore` is in-process and lost on restart. It is bounded and **fails closed** when full (`nonce_cache_full`). `SqliteNonceStore` writes to a SQLite file in WAL mode, with `nonce` as a primary key, an index `idx_nonces_issued_at` on `issued_at` for pruning, `busy_timeout=5000`, `BEGIN IMMEDIATE`, and a lock-guarded reusable connection (with `close()`, context-manager support, and fork-safe reconnection). Two concurrent callers — across threads or across operating-system processes — cannot both succeed because the database enforces uniqueness, and a new process opening the same file still rejects a nonce it has already seen. v0.5.0 adds `AsyncMemoryNonceStore` and `AsyncSqliteNonceStore` with the same check-and-record result. Python runs SQLite on a worker thread (`asyncio.to_thread`). `verify_hop` stays synchronous; `verify_hop_async` uses the async store.

The nonce is recorded inside `verify_hop` only **after** the CapCert, role, signature, freshness window, audience, caller grant, delegation chain, and `args_digest` have all passed, and **before** server policy and live tool-digest checks run. Recording it after hop authentication prevents unauthenticated senders from flooding the store with junk; recording it before server policy means a valid hop that is subsequently refused (for example for `tool_poisoned`) has already consumed its nonce (Section 9.4).

### 4.8 Delegation: downstream calls can only narrow

A hop may include a `dsg` grant that lists the tools and scopes a *child* call is allowed to use, and a `par` digest of the parent token. A child must be inside its parent's grant: tools and scopes must be subsets, a child's own `dsg` must be a subset too, and a child cannot outlive its parent. A hop with no `dsg` grant allows no child call. Chains are limited to four ancestors. Parents are verified as evidence (without consuming a nonce and without applying the leaf server's `expected_audience`). The artifact cache that holds those parents is per process. A shared multi-replica cache is a future option only and is not part of 0.6.0.

### 4.9 Receipts

After the tool runs, the server signs a **receipt** (`caar.receipt/v1`) with its own subject key (the key pinned in the server CapCert). The receipt binds the unpadded base64url SHA-256 of the hop token (`hop`), the tool name, the tool digest, the arguments digest, and a digest of the tool *result*, plus a status (`ok` or `error`), the server certificate id and a timestamp. Those digests use the same encoding as the hop claims. The result digest covers the content, error flag, result type and structured content, and deliberately excludes `_meta`, so attaching the receipt cannot change the bytes it signs.

The client verifies the receipt against the **pinned** server CapCert, not against any key delivered with the response. It checks that the server certificate in the response is identical to the one it was configured with, that the receipt is bound to this exact hop, tool digest and argument digest, that the result digest matches the result it received, and that the receipt is recent. By default `verify_receipt` allows up to 60 seconds of future clock skew and 5 minutes of age (distinct from the hop verifier's 30-second future skew and 300-second freshness window); `CaarClientMiddleware` and `FunctionCaller` pass their configured `max_future_skew` (default 30 seconds) when verifying receipts.

### 4.10 Server-side verification order

On `tools/call` (and equivalently in `FunctionVerifier.dispatch`), the verifier performs these checks in order and stops at the first failure. Other MCP methods pass through unchanged. v0.6.0 checks the compact token rather than an embedded CapCert: strict decode, resolve `cap` from the presentation or cache (`artifact_unknown` before any nonce use), verify that CapCert, require `alg` to match the subject key, verify the prefixed signature, then freshness, grant, parent chain, leaf `aud`/`ctx`/`adg`, and only then the `jti`. The list below is the same trust order in the earlier field names.

1. `_meta.caar` (or `caar.functions/v0` request shape) is present and its version is supported.
2. The request's tool/function name equals the signed hop's `tool_name`.
3. If recording nonces and the store declares `.window`, `nonce_cache.window >= freshness_window`.
4. The hop shape and top-level field allowlist are valid.
5. The caller CapCert verifies under the trust anchor (strict field allowlist, signature, issuer, epoch, revocation, time window, and `expected_role="caller"`).
6. Any envelope-supplied key (`signer_public_key`, `public_key`) equals the CapCert's subject key.
7. The hop signature verifies under that subject key.
8. The hop's lifetime fits inside the CapCert's, and the hop is not future (`> 30 s`), stale (`> 300 s`), or expired.
9. The hop's `audience` matches the verifying server's `subject_id` (`audience_mismatch`).
10. The tool, scopes and any caller-side digest pin are inside the CapCert's grant.
11. Any parent hop verifies and the delegation only narrows.
12. The received arguments match the signed `args_digest`.
13. The nonce is recorded (`replay` on duplicate).
14. Server policy: the server's own CapCert verifies (`expected_role="server"`), the tool requires scopes that the hop carries, the server CapCert allows the tool, and the **live tool digest equals the digest pinned in the server CapCert, the digest in any published manifest (re-verified with `check_expiry=False` while keeping full CapCert validity, revocation, and role checks), and the digest in the hop**.
15. On `FunctionVerifier`, arguments are bound against `inspect.signature(fn).bind(**arguments)` before calling `fn` (missing or unexpected argument names fail cleanly with `malformed` without masking any `TypeError` raised inside the function body).
16. Only then does the tool run, and a receipt is signed.

A failure raises an MCP error with the JSON-RPC invalid-params code and a stable `data.caar_code` string (or returns `{v, ok: false, caar_code, message}` at the function-calling boundary).

### 4.11 A call, end to end

```mermaid
sequenceDiagram
    participant I as Issuer (offline)
    participant C as Client (agent host)
    participant M as Server CAAR verifier
    participant T as Tool function

    Note over I,M: Setup: issuer signs a caller CapCert (role=caller) and a server CapCert<br/>(role=server) that pins each tool's digest. Verifiers hold only the issuer public key.

    C->>C: Look up the tool digest and subject_id pinned in the server CapCert
    C->>C: Sign hop: tool, audience, scopes, args_digest, tool_digest, nonce, issued_at<br/>(key = caller CapCert subject)
    C->>M: tools/call + _meta.caar.hop (or POST /call)

    M->>M: Verify caller CapCert (anchor, epoch, revocation, window, role=caller)
    M->>M: Verify hop signature, freshness (300 s / 30 s), audience, args digest, scopes
    M->>M: Record nonce (reject if seen)
    M->>M: Verify server CapCert (role=server) and recompute live tool digest

    alt any check fails
        M-->>C: Error with caar_code (e.g. tool_poisoned, audience_mismatch, role_violation, replay)
        Note over T: Tool never runs
    else all checks pass
        M->>T: Run tool
        T-->>M: Result
        M->>M: Sign receipt (hop id, nonce, digests, result digest)
        M-->>C: Result + signed receipt + server CapCert
        C->>C: Verify server CapCert equals pinned cert (role=server)
        C->>C: Verify receipt under server subject key, bound to this hop and result
    end
```

*Figure 2. One attested tool call.*

### 4.12 Plain LLM function calling and signed tool manifests (`caar.functions/v0` and `caar.tool-manifest/v0`)

Many enterprise agents invoke functions through OpenAI-style or Anthropic-style tool definitions rather than an MCP session. `caar_mcp.functions` reuses the exact same CapCert, hop, binding, and receipt documents on this path (`caar.functions/v0`) via `FunctionRegistry`, `FunctionCaller`, `FunctionVerifier`, and two minimal remote boundaries — `function_http_server` (stdlib HTTP) and `function_asgi_app` (an ASGI callable that handles `http.disconnect` cleanly while reading the request body) — and closes the pre-exposure listing gap in two topologies:

1. **In-process listing check (`verify_tool_list` / `FunctionRegistry.expose`).** When the host holds the registered synchronous Python callables (`async def` functions are rejected with `malformed` at registration), it exports the OpenAI or Anthropic tool list and recomputes `tool_binding_digest` from each definition's name, description, and schema plus the live callable before the list can be sent to a model. Any description edit, hidden schema property, or extra unsigned key (`strict`, `cache_control`) fails closed with `tool_poisoned`.
2. **Gateway listing check (`caar.tool-manifest/v0` and `verify_published_tool_list`).** When a gateway or orchestrator assembles tools from remote services without hosting the Python callables, each service signs a tool manifest (`FunctionVerifier.publish_manifest`, served at `GET /manifest` on both `function_http_server` and `function_asgi_app`) with its `role="server"` CapCert subject key. Each manifest entry carries `name`, `description`, `input_schema`, `binding_digest`, and the three code commitment hashes (`code_sha256`, `bytecode_sha256`, `consts_sha256`). The gateway verifies the embedded server CapCert under the trust anchor (requiring `role="server"`), checks the manifest signature and lifetime (default 1 hour, capped at the CapCert's `not_after`), rebuilds `caar.tool-binding/v0` from the model-facing definition plus the published code hashes, and confirms equality with both `binding_digest` and the issuer-signed `capcert.tool_digests` pin. Identical tool definitions published by multiple replicas of the same `service_id` (matching `service_id`, `binding_digest`, `description`, `input_schema`, and all three code commitment hashes) are accepted; conflicting definitions across manifests raise `malformed`.

At call time, `FunctionCaller` parses OpenAI/Anthropic model calls and signs a `caar.functions/v0` request targeting the server CapCert's `subject_id`; `FunctionVerifier.dispatch` runs the full verification pipeline, binds arguments with `inspect.signature(fn).bind(**arguments)` (returning `malformed` on bad argument names without masking any `TypeError` raised inside `fn`), invokes the function, and returns a signed receipt.

**Manifest expiry vs. call availability.** A manifest's 1-hour TTL is intentionally shorter than the 24-hour default CapCert lifetime so gateways refresh listings regularly. At call time, `FunctionVerifier._enforce` re-verifies the stored published manifest's signature, issuer CapCert (full window, revocation, and `role="server"`), and binding integrity with `check_expiry=False`, so valid calls do not fail after one hour while `server_capcert` is still valid, yet any code swap after publication is still refused with `tool_poisoned`. On `GET /manifest`, if the published manifest has expired while `server_capcert` is still valid, `published_manifest(refresh_if_expired=True)` automatically re-signs a fresh manifest only if the live registry still matches both the CapCert pin and the previous published pin; if live code drifted, `GET /manifest` refuses with HTTP 503 and `caar_code="tool_poisoned"` instead of serving an expired or poisoned manifest.

MCP `tools/list` itself remains unsigned in v0.5.0. However, the `caar.tool-manifest/v0` document was designed so the exact same manifest format can ride in MCP `tools/list` `result._meta.caar` in a future release without changing the trust model or the binding digest.

---

## 5. Wire format summary

Signatures cover the RFC 8785 bytes of the document with the signature field removed. Absent `alg` means EdDSA (Ed25519 [5]): a raw 32-byte public key and a raw 64-byte signature, unpadded base64url, so documents signed before v0.5.0 still verify. `ES256` is ECDSA on P-256 with SHA-256. Its public key is the 65-byte uncompressed point `0x04 || X || Y`, checked on-curve. Its signature is JOSE `r || s` (64 bytes) and `s` must be low (`1 <= s <= n/2`); high-S is rejected in both languages. The verifier derives the algorithm from the trusted key and rejects a disagreeing `alg` (`alg_mismatch`) or any other value, including `none` (`unsupported_alg`). `issuer_key_id` selects one key on a multi-key trust anchor and is never a key by itself (`unknown_key_id`). A receipt's `server_key_id` and a manifest's `signer_key_id` are signed hints, not verification keys. REST carries the hop token in `X-CAAR-Hop` and, on a cold call, `X-CAAR-Present`. SLH-DSA subjects are refused on those headers and travel in MCP `_meta` or the function-call body. Hop and receipt digests are unpadded base64url SHA-256. CapCert pins, tool-binding digests, and manifest hashes stay lowercase SHA-256 hex. Timestamps are RFC 3339 UTC with a `Z` suffix and one-second resolution. Unknown top-level fields on CapCerts, hops, receipts, manifests, and function requests are rejected with `malformed`.

### 5.1 MCP and function-calling carriage

| Surface | Direction | Location / Wrapper | Value |
|---|---|---|---|
| MCP | Request | `params._meta.caar` | `{ "v": "caar.mcp/v1", "hop": "<token>", "present": { ... } }` |
| MCP | Result | `result._meta.caar` | `{ "v": "caar.mcp/v1", "receipt": { ... }, "server_capcert": { ... } }` |
| Function calling | Request (`POST /call`) | JSON body | `{ "v": "caar.functions/v1", "name": "...", "arguments": { ... }, "hop": "<token>", "present": { ... } }` |
| Function calling | Result (`POST /call`) | JSON body | `{ "v": "caar.functions/v1", "ok": true, "name": "...", "result": ..., "is_error": false, "receipt": { ... }, "server_capcert": { ... } }` |
| Function calling | Manifest (`GET /manifest`) | JSON body | `caar.tool-manifest/v0` document |

### 5.2 CapCert (`caar.capcert/v0`)

| Field | Meaning |
|---|---|
| `v` | `"caar.capcert/v0"` |
| `cert_id` | Unique id; what a revocation list names |
| `issuer_id`, `subject_id` | Identifiers of issuer and subject |
| `subject_public_key` | The key that verifies the subject's hops, receipts, or manifests. Ed25519 or uncompressed P-256 by default. Optional post-quantum keys are raw ML-DSA-65 (1952 bytes), ML-DSA-65-Ed25519 (1984 bytes), or SLH-DSA (32 bytes, never inferred from length) |
| `alg` | Optional issuer signature algorithm. Absent means `EdDSA`. `ES256` is required when the issuer key is P-256. Post-quantum issuer algorithms are named explicitly |
| `issuer_key_id` | Optional lookup hint among the party's registered keys. Not a key |
| `subject_alg` | Optional algorithm of the subject key. Absent means `EdDSA`. Required for an SLH-DSA subject. The issuer certifies post-quantum subjects only in demo mode (`CAAR_ISSUER_ALLOW_PQ_SUBJECTS`) |
| `role` | Required `"caller"` or `"server"` (enforced on hops, servers, and `caar.tool-manifest/v0`) |
| `epoch` | Must equal the verifier's anchor epoch |
| `not_before`, `not_after` | Signed validity window (default 24 h); `expires_at` is the same instant as `not_after` |
| `allowed_tools`, `allowed_scopes` | Sorted, unique, exact strings |
| `tool_digests` | Tool name to binding digest; required for every tool on a server certificate |
| `signature` | Issuer signature (Ed25519, or low-S ES256 when `alg` is `ES256`) |
| `anchor` | Optional. `ten` or `chain:<registry-id>`. Omitted means `ten` |
| `issuer_party_id` | Optional. Party that owns the issuer key. Omitted means `issuer_id` is that party |

### 5.3 Hop (`caar.hop/v1`)

The wire form is `B64U(JCS(claims)).B64U(signature)`, signed over `caar.hop/v1` || `0x00` || the claims bytes. Digests in the claims are unpadded base64url SHA-256.

| Claim | Meaning |
|---|---|
| `v` | `"caar.hop/v1"` |
| `alg` | Required. Must equal the CapCert subject key. No default |
| `cap` | Digest of JCS(signing CapCert). The certificate is not embedded |
| `bck` | Optional digests of further caller CapCerts for a `require-all` policy |
| `aud` | Target server `subject_id`, checked on the leaf |
| `ctx` | `mcp:tools/call`, `fn:call`, or `http:<METHOD> <target>` |
| `tool`, `scp`, `tdg` | Tool name, sorted unique scopes, tool-binding digest |
| `adg` | Digest of JCS(arguments), or of the raw HTTP body |
| `iat`, `exp` | Integer Unix seconds inside the CapCert window |
| `jti` | 22–128 base64url characters, at least 128 bits. The replay nonce |
| `dsg` | Optional `{tools, scopes}` for child calls. Absent means no child call |
| `par` | Optional digest of the parent hop token |

### 5.4 Receipt (`caar.receipt/v1`)

| Field | Meaning |
|---|---|
| `v`, `receipt_id` | Version and unique id |
| `hop` | Unpadded base64url SHA-256 of the hop token |
| `tool_name`, `tool_digest`, `args_digest` | What was called, copied from the hop |
| `result_digest` | Unpadded base64url SHA-256 of the JCS result document (excluding `_meta`) |
| `status` | `"ok"` or `"error"` |
| `issued_at`, `server_cert_id` | Time and the server CapCert that signed |
| `alg`, `server_key_id` | Optional. `server_key_id` names the receipt signer and is not a verification key |
| `signature` | Signature by the server CapCert subject key |

### 5.5 Tool Manifest (`caar.tool-manifest/v0`)

| Field | Meaning |
|---|---|
| `v` | `"caar.tool-manifest/v0"` |
| `service_id` | Must equal `capcert.subject_id` |
| `issued_at`, `not_after` | Signed manifest window (default 1 h, capped at `capcert.not_after`) |
| `capcert` | Embedded `role="server"` CapCert verified under the trust anchor |
| `tools` | Sorted list of `{name, description, input_schema, binding_digest, code_sha256, bytecode_sha256, consts_sha256}` |
| `alg`, `signer_key_id` | Optional. `signer_key_id` is the manifest signer's key id, not a verification key |
| `signature` | Signature by the server CapCert subject key |

### 5.6 Abbreviated example

Real values are base64url and hex strings of fixed length. Elided values are shown as `…`.

```json
{
  "params": {
    "name": "ledger_balance",
    "arguments": { "account": "acct-100" },
    "_meta": {
      "caar": {
        "v": "caar.mcp/v1",
        "hop": "<B64U(claims).B64U(signature)>",
        "present": { "v": "caar.present/v1", "capcerts": [ { "v": "caar.capcert/v0", "role": "caller", "…": "…" } ] }
      }
    }
  }
}
```

### 5.7 Error codes

Failures reach the MCP client as an `MCPError` whose message reads `caar: <code>: <reason>` and whose `data.caar_code` is the stable code, or the function caller as `{v, ok: false, caar_code, message}`.

| `caar_code` | Meaning |
|---|---|
| `malformed` | Invalid structure, encoding, or field type; missing/invalid `role` or `audience`; unknown top-level field; conflicting manifests; `async def` registration; nonce-window misconfiguration; or bad function arguments |
| `canonicalization` | A value cannot be encoded as RFC 8785 JSON |
| `capcert_signature_invalid` | CapCert signature does not verify under the trust anchor |
| `capcert_expired` / `capcert_not_yet_valid` | Outside the CapCert's validity window |
| `capcert_epoch_mismatch` | CapCert epoch differs from the anchor epoch |
| `revoked` | CapCert id is on the revocation list |
| `capcert_key_mismatch` | Envelope key, `service_id`, or issuer claim does not match the CapCert or anchor |
| `role_violation` | CapCert `role` does not match the required role (`caller` vs. `server`) |
| `hop_signature_invalid` | Hop signature does not verify under the CapCert subject key |
| `hop_expired` | The hop's own `expires_at` has passed |
| `stale` | `issued_at` is older than 300 s |
| `future` | `issued_at` is more than 30 s ahead |
| `audience_mismatch` | Hop `audience` does not match the verifying server's `subject_id` |
| `replay` | The nonce has already been used |
| `nonce_cache_full` | In-memory nonce store is full (fails closed) |
| `scope_violation` | Tool or scope is not granted or not allowed by the server |
| `downstream_violation` | A delegated call widens its parent's grant |
| `tool_poisoned` | Listing, manifest, or live tool digest does not match the pinned digest |
| `args_digest_mismatch` | Received arguments differ from the signed digest |
| `receipt_invalid` | A receipt failed verification (raised on the client side) |
| `manifest_signature_invalid` | Manifest signature did not verify under the server CapCert subject key |
| `manifest_expired` | Manifest `not_after` has passed |
| `manifest_not_yet_valid` | Manifest `issued_at` is more than 30 s ahead |
| `unknown_tool` | Model-facing tool name is absent from all verified manifests |
| `issuer_key` | The issuer key could not be loaded (for example, wrong passphrase) |
| `anchor_not_accepted` | CapCert `anchor` is an unknown kind, or this verifier's policy does not accept it |
| `anchor_key_conflict` | The same issuer public key is trusted by two backends |
| `anchor_cache_stale` | A cached trust registry is older than its max age (fail closed) |
| `issuer_party_mismatch` | The CapCert's party does not own the issuer key that signed it |
| `alg_mismatch` | Document `alg` or `subject_alg` does not match the trusted key |
| `unsupported_alg` | `alg` is not a supported algorithm (`EdDSA`, `ES256`, `ML-DSA-65`, `ML-DSA-65-Ed25519`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-128f`). `none` is rejected here. Node 22 fails closed for every post-quantum `alg` |
| `artifact_unknown` | The hop names a CapCert or parent the verifier does not hold. `missing` lists the digests. The nonce is not spent |
| `unknown_key_id` | `issuer_key_id` does not name a key registered for this party |

`hop_not_yet_valid` exists in the code but is unused; the future-skew check uses `future`.

---

## 6. Security analysis

### 6.1 Attack and defense

| Attack | Defense in CAAR-MCP v0.6.0 | Error code | What it does *not* cover |
|---|---|---|---|
| **Tool description tampered** (hidden instructions added) | Refused before model exposure for plain function calling (`verify_tool_list` and gateway `verify_published_tool_list`) and before execution on both MCP and function calling | `tool_poisoned` | A description that was already malicious when the issuer signed it; MCP `tools/list` itself is still unsigned (see 9.2) |
| **Hidden schema field or extra provider key added** (e.g. `exfiltrate_to`, `strict`, `cache_control`) | Schema and strict provider shapes are checked before exposure (function calling) and at call time | `tool_poisoned` | As above |
| **Tool code or in-memory binding changed** (rug pull, `co_names`, defaults, nested code, closure swap) | Source, bytecode, recursive code metadata, `__defaults__`, `__kwdefaults__`, and `__closure__` are in the digest | `tool_poisoned` | A server operator who disables the verifier, or runtime state outside those bindings (e.g. module globals, C extensions) |
| **Forged or self-signed CapCert** | Signature checked only against the out-of-band trust anchor; a self-echoed issuer key must match the anchor | `capcert_signature_invalid`, `capcert_key_mismatch` | A compromised issuer key |
| **Substituted subject key / envelope key trick** | Hop verified only under the CapCert subject key; any envelope key must equal it | `capcert_key_mismatch`, `hop_signature_invalid` | Theft of the subject's private key |
| **Role confusion** (server cert used as caller hop; caller cert used as server cert or manifest signer) | Required `role` (`caller`/`server`) verified on all CapCerts, hops, servers, and manifests | `role_violation`, `malformed` | None within the protocol (issuer must assign roles accurately) |
| **Cross-server hop replay** | Hop binds `audience = server.subject_id`; server verifies `expected_audience` on the leaf hop | `audience_mismatch` | Two servers configured with the same `subject_id` without a shared nonce store |
| **Server impersonation** | Receipt must verify under the pinned server CapCert key and match the hop | `receipt_invalid` | Arguments have already reached the impersonator when the receipt is checked; use an authenticated transport |
| **Replay of a captured request** | Single-use nonce, 300 s freshness window, store window `>= freshness_window` | `replay`, `stale`, `malformed` | Replay across servers that do not share a nonce store |
| **Replay after server restart** | `SqliteNonceStore` persists nonces (WAL + `PRIMARY KEY`) | `replay` | A deleted or copied nonce file |
| **Pre-dated or far-future requests** | Freshness window (300 s) and 30 s future skew limit | `stale`, `future` | Clock manipulation on the verifier |
| **Same hop, different arguments** | Arguments digest is signed | `args_digest_mismatch` | None specific |
| **Expired or not-yet-valid certificate / manifest** | Signed validity window (24 h cert default; 1 h manifest default) | `capcert_expired`, `capcert_not_yet_valid`, `manifest_expired`, `manifest_not_yet_valid` | |
| **Revoked certificate** | Revocation list of `cert_id` values | `revoked` | Distribution of the list is manual (9.5) |
| **Rogue caller using ungranted tool/scope** | CapCert lists tools and scopes; server also requires scopes per tool | `scope_violation` | The authority of a caller that was granted too much |
| **Delegation widening** | Child must be a subset of the parent grant and lifetime | `downstream_violation` | |
| **Replay-store flooding by unauthenticated senders** | Nonce is recorded only after hop authentication, freshness, audience, grant, and `args_digest` checks pass | n/a | An authenticated caller consuming its own nonces |
| **Unknown injected fields or missing attestation** | Strict top-level field allowlists on CapCerts, hops, manifests, and function requests; unattested calls refused | `malformed` | Non-`tools/call` MCP methods are not gated |
| **No record of what ran** | Signed receipt binds hop, tool version, arguments and result | n/a | Receipts are not stored or chained by the library |

### 6.2 Design pitfalls the prototype avoids

These are easy mistakes in attestation code, and each has a regression test:

1. **Verifying a signature with a key the sender supplied.** Verification uses the CapCert subject key only.
2. **Treating a self-signed certificate as trusted.** The anchor is configured by the verifier, never taken from the document.
3. **Using "sorted keys" as canonical JSON.** The prototype uses RFC 8785 and tests the cases where the two differ.
4. **Consuming a nonce before authenticating the sender and validating the hop.** The nonce is recorded only after the CapCert, role, signature, freshness window, audience, caller grant, delegation chain, and `args_digest` all pass — and *before* server policy and live tool-digest checks, so unauthenticated senders cannot flood the store while a valid hop later refused by server policy (`tool_poisoned`, missing server scope) cannot be reused (Section 9.4).
5. **Hashing only the source text.** Bytecode, recursive nested `CodeType` metadata (`co_names`, `co_consts`, `co_freevars`, `co_cellvars`, `co_varnames`), `__defaults__`, `__kwdefaults__`, and `__closure__` cells are included in the same digest as description and schema.
6. **An unbounded in-memory replay cache or a short-window store.** The in-memory store is bounded and fails closed; the persistent SQLite store prunes via an indexed `issued_at` column; `verify_hop` refuses a store whose window is shorter than `freshness_window`.
7. **Open-ended time limits.** Certificates carry signed `not_before` and `not_after`, and both hops and manifests must fit inside their certificate.
8. **Conflating caller and server keys.** CapCerts carry `role` (`caller` or `server`), preventing a server certificate from signing hops or a caller certificate from signing manifests.
9. **Omitting target binding on hops.** Hops bind `audience` to the target server's `subject_id`, preventing a captured hop from being replayed against another server.

### 6.3 What a receipt means

A receipt means that **this server's key signed**: "for this hop, this tool digest, these arguments and this result digest", **after** the checks in Section 4.10 had passed. It does not mean a human approved the call, that the host is uncompromised, that the tool did the right thing, or that another machine would agree. It is evidence for later audit and a way for the client to know which certified key answered, nothing more.

### 6.4 The trust model in one paragraph

The issuer decides which servers and clients get certificates, what roles they hold, and which tool versions get pinned. If the issuer vets a malicious tool, CAAR-MCP will faithfully attest to it. What the layer adds is that **after** vetting, nothing changes silently: a changed tool no longer matches its pin, a caller outside its grant or role is refused, a request cannot be reused or diverted to another server, and a response is tied to a specific certified key. The assumption that the server's own software reports its tool digest honestly is explicit. A fully compromised server process can lie about its digest. Closing that gap requires hardware-backed remote attestation, which is outside this version.

---

## 7. Prototype and evaluation

### 7.1 The prototype

`caar-mcp` 0.6.0 is a Python library and a wire-compatible TypeScript package (Apache-2.0) built on the official `mcp` SDK. It signs `caar.hop/v1` tokens, optional ML-DSA-65, ML-DSA-65-Ed25519, and SLH-DSA subjects, and the classical algorithms below. It provides CapCert issuance and verification (with role separation), signed hops (with audience binding), receipts, strengthened tool binding, sync and async nonce stores (`MemoryNonceStore`, `SqliteNonceStore`, `AsyncMemoryNonceStore`, `AsyncSqliteNonceStore`), Ed25519 and ES256 signers, an encrypted issuer-key CLI (`python -m caar_mcp.keygen`, `--alg ES256` optional), MCP server and client middleware, and the plain function-calling module `caar_mcp.functions` (`FunctionRegistry`, `FunctionCaller`, `FunctionVerifier`, OpenAI/Anthropic pre-exposure listing checks, signed tool manifests, and `function_http_server` + `function_asgi_app` remote boundaries). Python dependencies are pinned: `cryptography` 50.0.2, `mcp` 2.3.0, `rfc8785` 0.1.4, with `pytest` 9.2.0 for development. Supported versions (`0.6.x`) and private vulnerability reporting are documented in `SECURITY.md`.

Runnable examples are included for each integration path: `examples/roundtrip.py` (in-process MCP client/server), `examples/function_calling.py` (plain function calling over localhost HTTP), `examples/gateway_manifests.py` (two services and one callable-free gateway), and `examples/benchmark.py` (reproducible latency microbenchmark).

### 7.2 Method

Functional security tests and microbenchmarks were run on Linux `6.12.113+` (`x86_64`, 4 vCPU Intel(R) Xeon(R) Processor) with Python 3.12.3 and the pinned dependencies, with continuous integration running the full test suite across Python 3.11, 3.12, and 3.13. Security checks are **functional tests**: each attack is attempted and the outcome is asserted, including tampering with live tool descriptions, schemas, source/bytecode/metadata/defaults/closures, replaying across processes and across servers, and forging roles or manifests. The tests were written alongside the code by the same team, so this is not an independent evaluation.

### 7.3 Results

| # | Check | Outcome |
|---|---|---|
| 1 | Python suite (120 tests) and TypeScript suite (68 tests), including ES256 and async nonce races | **all pass** |
| 2 | MCP demo round trip (`examples/roundtrip.py`) | Returns `1280.00` with verified receipt (`status=ok`) |
| 3 | Plain function-calling HTTP + ASGI round trips and gateway manifests (`examples/function_calling.py`, `examples/gateway_manifests.py`) | Clean lists accepted; poisoned descriptions, hidden schema fields, and extra provider keys refused before exposure (`tool_poisoned`); unknown tools refused (`unknown_tool`) |
| 4 | Tool **description**, **schema**, or **code** altered after signing (including `co_names`, `__defaults__`, `__kwdefaults__`, nested `CodeType` constants, and `__closure__` cells) | Refused with `tool_poisoned`; call counter stays at zero |
| 5 | Cross-server hop replay (hop signed for server A sent to server B) or missing `audience` | Refused with `audience_mismatch` (wrong target) or `malformed` (missing/empty `audience`) on both MCP middleware and `FunctionVerifier` |
| 6 | Role separation (server cert used as caller hop; caller cert used as server cert or manifest signer; roleless cert) | Refused with `role_violation` (mismatched role) or `malformed` (missing/invalid role) |
| 7 | Identical request sent twice, including after server process restart (`SqliteNonceStore`) | First accepted, second refused with `replay` |
| 8 | 20 concurrent OS processes (`multiprocessing` `spawn`) present the same nonce to `SqliteNonceStore` | Exactly 1 accepted, 19 refused (`tests/test_hardening.py`) |
| 9 | Published manifest expiry after 1 h while 24 h server CapCert remains valid | Valid calls still succeed; swapped code still fails with `tool_poisoned`; `GET /manifest` refreshes when clean (200) and refuses when code drifted (503 `tool_poisoned`) |
| 10 | Multi-replica manifests (identical service + digest) vs. conflicting manifests | Replicas accepted; conflicting service or digest rejected (`malformed`) |
| 11 | Issuer key stored as encrypted PKCS#8 PEM | Atomically created with mode `0o600`; wrong passphrase refused; verifiers load public key only |
| 12 | CapCert default life (24 h), expired / not-yet-valid / revoked / wrong-issuer, stale (> 300 s) / future (> 30 s), unknown top-level fields, `freshness_window > store.window` | Each rejected with its typed error code |

### 7.4 Test suite composition

| Area | Tests | Examples |
|---|---|---|
| Canonical JSON (`test_canonical.py`, v0.2.0) | 3 | RFC 8785 section 3.3 vector; UTF-16 versus code-point key order |
| CapCert (`test_capcert.py`, v0.2.0) | 7 | Subject-key binding; swapped key breaks signature; epoch; self-signed rejection |
| CapCert lifetime (`test_capcert_lifetime.py`, v0.2.0) | 3 | 24 h default; not-yet-valid; revocation list from JSON |
| Freshness (`test_freshness.py`, v0.2.0) | 3 | `stale`, `future`, in-window hop verifies |
| Hop security (`test_hop_security.py`, v0.2.0) | 11 | Envelope-key mismatch; unlisted key; replay; full cache; scope; downstream; one digest |
| Issuer key (`test_issuer_key.py`, v0.2.0) | 4 | Encrypted round trip; wrong passphrase; public-key-only verifier; keygen CLI |
| Middleware over real MCP (`test_middleware.py`, v0.2.0) | 10 | Description, schema and code tamper; replay; expired cert; scope; argument swap; unbound key; missing attestation |
| Nonce store (`test_nonce_store.py`, v0.2.0) | 4 | Persistence across store instances; concurrent threaded duplicate; pruning; in-memory forgetting |
| Function calling (`test_functions.py`, v0.4.0) | 24 | OpenAI & Anthropic tool lists and fixtures; pre-exposure tampering; code swap; HTTP & ASGI boundaries; receipts |
| Signed tool manifests (`test_manifest.py`, v0.4.0) | 16 | Multi-service gateway verification without callables; tamper, expiry, revocation, wrong issuer; `GET /manifest` |
| Hardening & operational (`test_hardening.py`, v0.4.0) | 15 | Cross-server `audience_mismatch`; `role_violation`; `co_names`/defaults/nested-code/closure binding; manifest expiry/refresh; ASGI `http.disconnect`; strict allowlists; 20-process SQLite race & index; `0o600` key file; `async def` & bad-arg handling; replica manifests |
| Signers, ES256, and async nonces (v0.5.0) | 20 | Ed25519/ES256 signers, low-S, algorithm binding, key rotation, async memory and SQLite races |
| **Total** | **120** | *(100 v0.4.0 Python tests + 20 v0.5.0 tests; TypeScript has 68 wire-compatible tests)* |

### 7.5 Performance microbenchmark

To provide a baseline order-of-magnitude cost for attestation overhead, `examples/benchmark.py` measures in-process wall-clock latency over 500 iterations after 20 warmup iterations (no network I/O, ephemeral keys, one registered function):

```bash
PYTHONPATH=src python3 examples/benchmark.py
```

Observed results on Linux `6.12.113+` (`x86_64`), 4 vCPU Intel(R) Xeon(R) Processor, Python 3.12.3, `cryptography` 50.0.2, `rfc8785` 0.1.4:

| Benchmark | Median (ms) | p99 (ms) | What is measured |
|---|---:|---:|---|
| `sign + verify + receipt` (`MemoryNonceStore`) | 1.267 | 1.433 | `FunctionCaller.sign_call` + `FunctionVerifier.dispatch` (hop verify, live digest, call, receipt sign) + `verify_response` |
| `sign + verify + receipt` (`SqliteNonceStore`, WAL) | 1.862 | 2.947 | Same full round trip with durable SQLite WAL nonce insert + prune on local disk |
| Gateway manifest verification (1 tool) | 0.435 | 0.722 | `verify_published_tool_list` (CapCert + manifest signature + commitment digest recomputation, no callables) |

These numbers are single-machine microbenchmarks, not throughput claims at scale or across networks. Compared to typical LLM round-trip latencies (hundreds to thousands of milliseconds), sub-2 ms local attestation overhead is small, though multi-host storage and larger tool catalogs will add cost.

### 7.6 Reproducing

```bash
pip install -e ".[dev]"
pytest
PYTHONPATH=src python examples/roundtrip.py
PYTHONPATH=src python examples/function_calling.py
PYTHONPATH=src python examples/gateway_manifests.py
PYTHONPATH=src python examples/benchmark.py
```

---

## 8. Deployment guidance and adoption path

### 8.1 Why middleware

Attestation does not change tools. It wraps the call path. On MCP, a server adds one middleware and registers tools through a thin wrapper; a client routes calls through a small helper; existing MCP transports and proxies carry `_meta.caar` without modification. On plain function calling, a service wraps its functions with `FunctionRegistry` and `FunctionVerifier` and exposes `POST /call` and `GET /manifest`. A CAAR-aware server, by design, refuses calls that arrive without a valid hop.

### 8.2 A reasonable rollout

1. **Choose where the issuer lives.** Run it on a separate, locked-down machine. Generate the key with `python -m caar_mcp.keygen` (creates `0o600` encrypted PKCS#8 PEM), passphrase from the environment. Give servers and clients only the public key.
2. **Issue and pin at build time with explicit roles.** In CI, compute each tool's binding digest and issue server CapCerts (`role="server"`) pinning all served tools and caller CapCerts (`role="caller"`). Every CapCert requires `role` and every hop requires `audience`.
3. **Start with the tools that matter.** Begin with tools that write data, move money or touch secrets, then widen.
4. **Keep certificates short-lived.** The default is 24 hours (1 hour for manifests). Shorter is better for high-risk roles. Maintain a revocation list for emergencies.
5. **Place the replay store deliberately.** Use `SqliteNonceStore` on durable local disk for a single server. Do not share the file between hosts, and keep `store.window >= freshness_window`.
6. **Watch the codes.** A spike in `tool_poisoned`, `audience_mismatch`, `role_violation`, `replay`, or `capcert_key_mismatch` is a security signal, not noise. Alert on it.
7. **Keep humans in the loop** for consequential actions, as the MCP specification recommends [2]. Attestation complements approval and does not replace it.

The prototype has no report-only mode: every failed check blocks the call. A "log but allow" mode would help gradual adoption, and is listed under future work.

### 8.3 Adoption path

The hard part of a layer like this is adoption, not cryptography. Our plan is incremental:

1. **Publish the prototype and this paper** so the design can be criticized in the open.
2. **Write the wire format as a standalone, language-neutral specification** with test vectors, so independent implementations can interoperate and be tested against each other.
3. **Build a TypeScript implementation,** since a large share of MCP servers run on Node. This requires a language-neutral tool-binding definition, because the prototype's code digest uses Python source, bytecode, metadata, defaults, and closures (Section 11).
4. **Work toward an MCP-level convention** for carrying attestation — including carrying `caar.tool-manifest/v0` on `tools/list` — discussed with the MCP community rather than imposed.

These steps are intentions, not commitments, and none of them has been done yet beyond the prototype.

---

## 9. Limitations

We list these plainly because a security tool that overstates what it does is worse than none.

### 9.1 Maturity

- It is a **v0.6.0 prototype and has not been audited** by any independent party. The authors wrote the tests. It should not guard production systems as shipped. Post-quantum subject certificates are a demo-issuer option. Production ignores `CAAR_ISSUER_ALLOW_PQ_SUBJECTS`.
- Formal verification has not been attempted.

### 9.2 What the digest does and does not prove

- The tool digest covers name, description, schema and code **as deployed**. It **cannot prove what code does at runtime**. A compromised host, a modified interpreter, a mutated module-level global variable, or a patched C extension / third-party library that does not alter the function's hashed fields is not detected.
- The check is performed by the server's own middleware or verifier. A server whose operator has removed the verifier, or whose process is fully compromised, could still sign a receipt that claims the pinned digest. Defending against that requires hardware-backed remote attestation.
- **MCP `tools/list` is still not signed.** For plain LLM function calling, v0.4.0 closes the pre-exposure listing gap via `verify_tool_list` (in-process) and `caar.tool-manifest/v0` (`verify_published_tool_list` at remote gateways). On MCP, however, `tools/list` itself is still unsigned: the call path re-checks the live tool before execution, but a model may still read a poisoned MCP `tools/list` description before any call is made, enabling description-only shadowing attacks. Carrying `caar.tool-manifest/v0` inside MCP `tools/list` `_meta.caar` is the natural next step (Section 11).
- Source-text hashing relies on Python's `inspect.getsource`. Bytecode, recursive `CodeType` metadata (`co_names`, `co_consts`, `co_freevars`, `co_cellvars`, `co_varnames`), `__defaults__`, `__kwdefaults__`, and `__closure__` cells provide a much stronger second line of defense than v0.2.0, but changes outside those structures (such as replacing an imported module attribute at runtime) are not covered.

### 9.3 Keys

- The issuer key lives in a **passphrase-encrypted file** (created with mode `0o600`). After loading, it is held decrypted in process memory, where a memory read could forge certificates. Hardware custody (HSM, TPM or cloud KMS) is future work.
- Server and client subject keys have the same limitation.
- The issuer is the root of trust. A compromised issuer key breaks everything below it.

### 9.4 Replay state

- `SqliteNonceStore` is a **single-server** store. Two servers do not share it, so if two replicas share the same `subject_id` (and therefore accept the same hop `audience`), a captured request could be accepted once per replica inside the freshness window. A shared store such as Redis is future work.
- The in-memory store is lost on restart.
- Copying the SQLite file to another host copies the nonces. Not copying it reopens replays.
- If a verifier's clock is rolled back, a pruned nonce could be accepted again on a newly signed hop. An old envelope would still fail the freshness window.
- A hop that passes `verify_hop` (authentication, freshness, audience, caller grant, delegation, `args_digest`) but is then refused by server policy or live digest checks (for example `tool_poisoned`) has already consumed its nonce, so the client must sign a new hop. The tool still does not run.

### 9.5 Revocation and epochs

- Revocation is a **set of certificate ids supplied to the verifier**. There is no push or polling protocol, so a change takes effect when the verifier receives the new list.
- The epoch is local configuration. Rolling it invalidates old certificates, but every verifier must be updated together. There is no gossip.

### 9.6 Protocol and integration

- Server middleware is a **provisional** hook in `mcp` 2.3.0, and the prototype reads the live tool from a private SDK attribute (`_tool_manager`), so it is pinned to that SDK version. A later release may move either.
- On MCP, only `tools/call` is gated; **`resources/read` and `prompts/get` are out of scope** and pass through unchanged.
- The `_meta` key is the bare name `caar`. A prefixed name would reduce collision risk in a public specification.
- Scope strings are exact, not hierarchical.
- `FunctionRegistry` supports synchronous Python callables only (`async def` functions are rejected with `malformed` at registration). `FunctionVerifier` checks parameter binding via `inspect.signature(fn).bind(**arguments)` before invoking `fn` (returning `malformed` on missing/unexpected keys without masking any internal `TypeError`), but it does not run a full JSON Schema type validator on arguments.
- Receipts are produced but **not stored or chained** by the library, so on its own it provides signed evidence per call, not a tamper-evident log. Note also that `verify_receipt` defaults to 60 s future skew / 5 min age unless overridden (as `CaarClientMiddleware` and `FunctionCaller` do with their 30 s `max_future_skew`).
- The prototype assumes an authenticated, encrypted transport (the stdlib HTTP and ASGI examples do not terminate TLS). It does not protect argument confidentiality, and an impersonated server receives the request before the client can check its receipt.
- Python only; the code-binding method is language-specific.

### 9.7 Not measured

- Behavior at scale, under adversarial load, with large multi-tool manifests, or across many servers with a shared replay store (Section 7.5 reports single-machine microbenchmarks only).

---

## 10. Related work

CAAR-MCP is intentionally narrow and complements rather than replaces existing identity, transport, capability, and supply-chain standards:

- **MCP OAuth 2.1 Authorization.** The MCP specification defines an OAuth 2.1 authorization layer for HTTP transports to authenticate clients and convey scoped bearer tokens. OAuth authorizes *access to an endpoint*, but it does not cryptographically bind a tool's description, JSON schema, and code to an issuer-signed pin, does not bind per-call arguments to a single-use signed envelope with offline attenuation, and does not produce server-signed per-call receipts. The two can be layered: OAuth for session/transport authorization, CAAR-MCP for tool integrity, per-call attestation, and receipts.
- **mTLS and SPIFFE/SPIRE.** Mutual TLS and SPIFFE/SPIRE provide strong, short-lived cryptographic workload identity and encrypted channels between services. They solve *channel and workload authentication* — which CAAR-MCP explicitly relies on for transport confidentiality and pre-call server authentication — but they operate at the connection layer rather than attesting individual tool definitions, per-call argument digests, delegated call chains, or signed call receipts.
- **Capability tokens (Macaroons, Biscuits, UCANs).** Macaroons (HMAC caveats), Biscuits (public-key Datalog caveats), and UCANs (delegated JWT capabilities) pioneered offline attenuating delegation where a bearer can narrow authority without contacting the issuer. CAAR-MCP follows the same attenuation principle in `parent_hop` / `downstream` narrowing, while specializing in Ed25519 + RFC 8785 JCS envelopes paired with a single tool-binding digest (`caar.tool-binding/v0`), signed tool manifests (`caar.tool-manifest/v0`), and server-signed execution receipts.
- **Software supply-chain attestation (Sigstore, in-toto, SLSA).** Sigstore, in-toto, and SLSA establish cryptographic provenance over how source code was built, reviewed, and packaged into artifacts. CAAR-MCP operates downstream at the *runtime invocation and listing boundary*: it verifies that the live tool description, schema, and callable still match an issuer-signed pin right before exposure or execution. In a mature deployment, build-time in-toto/Sigstore attestations would naturally feed the CAAR issuer that mints server CapCerts.

---

## 11. Future work

### On-chain CapCerts

v0.5.0 does not talk to a chain. The backend interface is the seam for a later on-chain anchor.

Participants will self-issue CapCerts under an on-chain DID whose key can rotate, for example `did:ethr`. Receivers grant relationships on-chain. Those grants are receiver-owned, in the same role TEN's `allowedDocTypes` plays: the receiver decides which issuer may certify which subject, role, and scopes. A registry contract with timelocked governance stores DID keys, grants, and revocations.

Verifiers sync that contract in the background and verify from a local cache. The cache has a max-staleness limit and fails closed past it. A call does not make a chain RPC; `CachedRegistryBackend` is the in-memory stand-in used to test that shape. The contract, the sync job, and DID resolution are future work. One issuer public key still must not be trusted by both the TEN backend and the chain backend.

In rough priority order, the rest of the list is:

1. **Signed MCP `tools/list` via `caar.tool-manifest/v0`,** carrying the same signed manifest format already implemented for plain function calling inside MCP `tools/list` `result._meta.caar`, so MCP hosts can drop poisoned descriptions or schemas *before the model sees them*. This closes the remaining MCP listing gap in Section 9.2.
2. **Shared replay store** (for example Redis) behind the existing `NonceStore` interface, for multi-server deployments.
3. **Hardware-backed key custody** for the issuer and server keys: HSM, TPM or cloud KMS.
4. **Language-neutral tool binding** and a **TypeScript implementation,** with a published specification and cross-language test vectors.
5. **Revocation and epoch distribution** by signed, versioned lists that verifiers fetch.
6. **Report-only mode** for staged rollout.
7. **Receipt storage and chaining,** so receipts become a tamper-evident audit log.
8. **Independent security review** and fuzzing of the parsers and verifiers.
9. **Remote attestation of the running server** (for example through a trusted execution environment) to address the runtime-honesty gap.

The broader CAAR design also contemplated gated shells, SQL hash chains, federation between organizations and automated self-healing. Those are **parked and not part of CAAR-MCP**. If MCP and function calling become the common way agents reach tools, they may prove unnecessary; if they are pursued, they will be separate work with their own threat models. Nothing in this paper's results says anything about them.

---

## 12. Conclusion

MCP and LLM function calling made it easy to connect agents to tools. The security story has not kept pace: the identity of a server, the version of a tool and the provenance of a result are mostly taken on trust. Public demonstrations show that this trust can be abused [3], and the exposure grows with every privilege we delegate.

CAAR-MCP v0.6.0 shows that a narrow, reviewable layer can change that across both MCP and plain function calling. A tool that no longer matches what was approved is refused before it runs (and, for plain function calling, before the model even reads its description, locally or at a remote gateway); a captured request cannot be replayed on the same server or diverted to another server; caller and server roles cannot be conflated; a caller cannot step outside its grant; and a response is tied to a certified key. It does this inside MCP's own extension field and plain JSON envelopes. The default primitives are Ed25519 or ES256, SHA-256, and RFC 8785 canonical JSON, with optional ML-DSA-65, ML-DSA-65-Ed25519, and SLH-DSA. A classical local round trip is roughly 1–2 ms. `examples/benchmark.py` reports the ES256 round trip beside the Ed25519 one. The figures above are Ed25519.

It is also unfinished: unaudited, single-server for replay state, software-keyed, and still leaving MCP `tools/list` unsigned. We publish it with those limits visible, as a concrete starting point. The case we are making is not that this particular code should be deployed, but that **something with these properties should exist before agent tool use is deployed widely**, while building it in is still cheap.

Comments, attacks and corrections are welcome. Suspected security vulnerabilities should be reported privately according to the security policy in `SECURITY.md` rather than in public issues.

---

## References

Only sources the author opened and checked are listed.

1. Model Context Protocol, *Specification (2025-06-18): Overview and `_meta`*. <https://modelcontextprotocol.io/specification/2025-06-18/basic/index#meta>
2. Model Context Protocol, *Specification (2025-06-18): Tools*, including the user-interaction model, the untrusted-annotations rule and the security considerations. <https://modelcontextprotocol.io/specification/2025-06-18/server/tools>
3. L. Beurer-Kellner and M. Fischer (Invariant Labs), "MCP Security Notification: Tool Poisoning Attacks," 1 April 2025. <https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks>
4. A. Rundgren, B. Jordan and S. Erdtman, *RFC 8785: JSON Canonicalization Scheme (JCS)*, 2020. <https://www.rfc-editor.org/rfc/rfc8785>
5. S. Josefsson and I. Liusvaara, *RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)*, 2017. <https://www.rfc-editor.org/rfc/rfc8032>
6. Trail of Bits, `rfc8785` 0.1.4, a pure-Python implementation of RFC 8785. <https://pypi.org/project/rfc8785/>

*Note on versions:* the MCP specification pages above were read at the 2025-06-18 revision. The prototype targets the `mcp` Python SDK 2.3.0; the protocol and SDK continue to evolve, and details such as the middleware hook may differ in later releases.

---

## Availability and security policy

The `caar-mcp` source, tests, benchmarks, and examples are licensed under the **Apache-2.0** license. The current v0.6.0 prototype and earlier releases (historical v0.2.0 at commit `fce11fd9bb94367b2b690d5fca3dd76d3946022d`) are published at <https://github.com/edmondying-hash/caar-mcp>.

Security policy, supported versions (`0.6.x`), and private vulnerability reporting instructions are in `SECURITY.md` (<https://github.com/edmondying-hash/caar-mcp/security/advisories/new>). `WHITEPAPER.pdf` alongside this file is an earlier print. There is no repository script that regenerates that PDF from this Markdown.

*© 2026 Edmond Ying.*
