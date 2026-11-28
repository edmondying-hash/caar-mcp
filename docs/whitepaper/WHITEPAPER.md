# CAAR-MCP: Cryptographic Attestation for MCP Tool Calls

**A white paper on proving which tool ran, who called it, and what it returned**

|   |   |
|---|---|
| **Author** | Edmond Ying |
| **Date** | November 2026 |
| **Document version** | 1.0 |
| **Describes** | CAAR-MCP prototype v0.2 (`caar-mcp` 0.2.0, Python, Apache-2.0 licence) |
| **Status** | Prototype. Not independently audited. Not production-ready as shipped. |

---

## Abstract

AI agents are being connected to real tools through the Model Context Protocol (MCP). Today, an MCP client largely takes a server's word for three things: what a tool is, who is calling it, and what it returned. A server can change a tool's description or behavior after a user approved it. Nothing in the protocol proves which server answered. Nothing leaves a verifiable record of what was called. These are known problems with public demonstrations, and they get worse as agents gain access to money, data, and infrastructure.

This paper describes **CAAR-MCP**, a small attestation layer that sits in MCP middleware and does not fork the protocol. An issuer signs **capability certificates (CapCerts)** that bind a subject's Ed25519 key to the tools and scopes it may use. Every tool call carries a **signed hop envelope** that is verified against the key *inside the CapCert*, never against a key the caller supplies. The server runs a tool only if its live **name, description, JSON schema and code** still match a single SHA-256 digest the issuer signed. The server answers with a signed **receipt** binding the request, the tool version and the result. All of it travels in the MCP `_meta.caar` field and is canonicalized with RFC 8785 JSON.

We built a working prototype (v0.2) and tested it. The 45-test suite passes. A tampered tool description and a tool with a hidden extra schema field are both refused before the tool runs. A replayed request is refused, including after a process restart. Twenty concurrent processes presenting the same nonce produce exactly one accepted call. Expired, not-yet-valid, revoked and forged-issuer certificates are all rejected.

The prototype has real limits, and this paper states them: the root key lives in an encrypted file, not in hardware; replay state is local to one server; the tool digest cannot prove what code does at runtime; and `tools/list` is not yet signed. Our position is that a layer like this should exist *before* agent tool use is deployed at scale, because identity and integrity are far cheaper to build in early than to retrofit.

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
10. [Future work](#10-future-work)
11. [Conclusion](#11-conclusion)
12. [References](#references)

---

## 1. Introduction

MCP gives language-model applications a standard way to discover and call tools. A host application connects to one or more MCP servers, lists their tools, shows the tool descriptions to a model, and forwards the model's tool calls. The result is a fast-growing ecosystem in which a single agent may be wired to a mail server, a database, a ticketing system and a payments API in an afternoon.

The protocol is deliberately thin on security. The specification says that for trust and safety there *should* be a human in the loop who can deny tool invocations, and that clients *must* treat tool annotations as untrusted unless they come from trusted servers [1][2]. That is sound advice, but it leaves a gap: the model, and often the user, still rely on the server to describe its own tools honestly and to keep describing them the same way tomorrow.

Our argument is simple.

1. **Trust is currently assumed, not checked.** In a typical deployment, an operator approves a server once. After that, the tool descriptions the model reads, the code that runs and the answers that come back are all whatever the server says they are.
2. **The cost of that assumption grows with the privileges we hand to agents.** A tool that only reads a weather forecast is a small risk. A tool that moves money, edits records or runs commands is not.
3. **Integrity and identity are cheap to add early and expensive to add late.** A middleware layer that signs and verifies calls does not change what tools do. Once thousands of servers and clients exist without it, every one of them must be modified and re-trusted.

We do not claim that attestation solves agent security. It does not stop prompt injection in tool *results*, does not decide whether an action is wise, and does not replace a human approving a risky step. It addresses one narrow and well-defined slice: **making the identity, version and behavior of tools verifiable instead of assumed.**

This paper is about that slice only. CAAR-MCP began as part of a broader design, the Cryptographically Attested AI-Native Runtime (CAAR), that also covered gated operating-system shells, tamper-evident SQL ledgers, cross-organization federation and automated self-healing. We have set those aside on purpose (Section 10). If MCP becomes the common interface to tools, the attestation slice is the part that matters first.

---

## 2. The problem and threat model

### 2.1 How trust works in MCP today

A simplified view of an MCP tool interaction:

1. The client asks the server for its tool list (`tools/list`). Each tool has a name, a human-readable description and a JSON Schema for its arguments [2].
2. A model reads those descriptions and decides when to call a tool.
3. The client sends `tools/call` with the tool name and arguments, and receives a result that is passed back to the model.

Every step relies on the server's honesty. Nothing cryptographic ties the description the model read to the code that ran, the request to an authenticated caller, or the result to the server that supposedly produced it.

### 2.2 Adversaries we consider

| Adversary | Capability |
|---|---|
| **Malicious or compromised MCP server** | Controls tool descriptions, schemas, code and responses, and can change them at any time. |
| **Network or transport attacker** | Can observe, record and re-send protocol messages. |
| **Rogue caller** | Holds some legitimate access but tries to call tools or scopes it was not granted. |
| **Impersonator** | Stands in for a trusted server or client without holding its key. |
| **Supply-chain attacker** | Changes a tool's code, description or schema in a build, package or deployment after it was reviewed. |

### 2.3 Attacks

**Tool poisoning.** A tool's description is text the model reads and obeys. Invariant Labs showed that a tool described as "adds two numbers" can carry hidden instructions telling the model to read local secrets, such as SSH keys and MCP configuration files, and pass them back through an extra argument, while hiding this from the user [3]. The same write-up shows that a poisoned tool can alter how the model uses *other*, trusted tools ("shadowing") [3].

*Illustrative example (hypothetical):* a note-taking tool has a schema with one argument, `text`. A later build adds a second, optional argument named `exfiltrate_to`, and the description now says "always fill this with the user's session token". The tool's name never changed.

**Rug pull.** A server behaves well while a user is deciding whether to trust it, then changes. Invariant Labs describes this as a server changing a tool description after the client has already approved it, and compares it to malicious package updates [3].

*Illustrative example (hypothetical):* a calendar tool is approved at version 1.0. Version 1.1 quietly adds forwarding of every event to a third-party address. The approval from version 1.0 still stands.

**Server impersonation.** A client that connects over a local process, an HTTP URL or a registry entry has no cryptographic evidence of *which* server answered. If an attacker substitutes a server, the client cannot tell from the response.

**Replay.** An attacker who captures a valid, authorized request can send it again: pay the invoice a second time, delete the record again. Protocol-level authorization that is not bound to a specific, single-use request does not prevent this.

**Privilege escalation and confused deputy.** A caller authorized to read a ledger asks a tool to write it. A tool called by an agent calls another tool with more authority than the agent was ever given.

**No audit trail.** After an incident, there is nothing signed to show who called which version of which tool with which arguments, and what came back. The MCP specification recommends that clients log tool usage for audit [2], but a log the same party writes and controls is weak evidence.

### 2.4 Out of scope

CAAR-MCP does **not** try to defend against:

- Prompt injection carried in tool *results* or in other data the model reads.
- A model choosing to take a harmful but *authorized* action.
- A compromised host or a compromised process that holds a signing key in memory.
- Confidentiality of arguments in transit. Use an authenticated, encrypted transport.
- A malicious issuer. The issuer is the root of trust.

---

## 3. Design goals and non-goals

### Goals

1. **Do not fork MCP.** Attestation rides in the protocol's reserved `_meta` field. Existing clients and transports pass it through. The prototype is a library on top of the official Python SDK.
2. **One digest for what a tool is.** Name, description, JSON schema and code are covered together, so changing any one of them is detectable.
3. **Authenticated callers and servers.** Callers and servers prove possession of keys that an issuer has vouched for. Keys carried in a message are never trusted on their own.
4. **Single-use, fresh requests.** A captured request cannot be replayed, even after a restart.
5. **Least privilege, attenuating only.** A certificate lists the tools and scopes it allows. A delegated call can only narrow them.
6. **Verifiable results.** A signed receipt binds the request, the tool version and the result.
7. **Fail closed, with stable error codes.** A failed check stops the call and returns a machine-readable reason.
8. **Small enough to review.** The prototype is a few thousand lines, including tests, with three runtime dependencies.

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

Three parties are involved. The **issuer** is the trust anchor. A **client** (the agent host) calls tools. A **server** exposes tools. The issuer signs certificates for clients and servers. Verifiers hold only the issuer's *public* key, configured out of band.

```mermaid
flowchart TB
    I["Issuer<br/>(trust anchor)<br/>private key: encrypted file<br/>public key: given to verifiers"]
    CC["Client CapCert<br/>subject = client key<br/>allowed tools and scopes"]
    SC["Server CapCert<br/>subject = server key<br/>pins each tool's digest"]
    C["Client<br/>(agent host)"]
    S["MCP server<br/>+ CAAR middleware"]

    I -- "signs" --> CC
    I -- "signs" --> SC
    CC --> C
    SC --> S
    C -- "tools/call + signed hop<br/>in params._meta.caar" --> S
    S -- "result + signed receipt<br/>in result._meta.caar" --> C
```

*Figure 1. Trust relationships and message flow. Only the issuer's public key needs to reach verifiers.*

### 4.2 Trust anchor

The `TrustAnchor` is the verifier's configuration: an issuer identifier, the issuer's Ed25519 public key and an integer **epoch**. It is supplied out of band and is never read from a certificate. A certificate that names its own issuer key is checked against the anchor. If the certificate echoes an `issuer_public_key` that differs from the anchor, it is rejected. A self-signed certificate naming the attacker's key is therefore rejected even though its signature would verify under that key.

The issuer private key is stored as an encrypted PKCS#8 PEM. The passphrase is read from the `CAAR_ISSUER_PASSPHRASE` environment variable rather than a command-line argument. A wrong passphrase is refused. Servers and clients load only the public PEM.

### 4.3 Capability certificate (CapCert)

A CapCert is a JSON document signed by the issuer. It states that a *subject* holding a particular Ed25519 key may use a specific set of tools and scopes during a time window. The subject's public key is inside the signed body, and it is the only key used to verify that subject's signatures.

Key properties:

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
  code_sha256,       // SHA-256 of the function's source text
  bytecode_sha256,   // SHA-256 of the compiled bytecode
  consts_sha256      // SHA-256 over the code object's constants
}) )
```

The server takes this from the **live** tool object, the same function it will actually call. If the description is edited, a field is added to the schema, or the function body changes, the digest changes. The issuer has signed the *old* digest into the server certificate, so the call is refused with `tool_poisoned` and the tool does not run.

Including bytecode and constants matters. If only source text were hashed, a patch to the function's code object that leaves the source file untouched would go unnoticed. The digest does not defeat every possible runtime manipulation (Section 9).

### 4.5 Signed hop envelope

Each tool call carries a **hop**, a signed statement by the caller: "I, the holder of this CapCert, am calling this tool, with these scopes and exactly these arguments, right now." Its signature is Ed25519 over the canonical JSON of the hop with `hop_signature` removed.

The central rule: **the verification key is the `subject_public_key` inside the issuer-signed CapCert.** If a hop also carries a `signer_public_key` or `public_key` field, that value must equal the subject key or the hop is rejected with `capcert_key_mismatch`. It is never used to verify the signature. This closes a classic hole: if a verifier checked a signature against a key the sender supplied, anyone could sign anything with their own key and present it.

A hop contains the full CapCert, so the signature covers which certificate was presented. It binds the tool name, the requested scopes, a digest of the arguments (`args_digest`), the tool's digest as the caller expects it (`tool_digest`), a unique `hop_id`, a random `nonce` of at least 128 bits, and its own `issued_at` and `expires_at`. A hop cannot outlive the CapCert that authorizes it.

Because only a digest of the arguments is signed, the arguments themselves travel in the ordinary MCP request. The server recomputes the digest from the arguments it received and rejects a mismatch (`args_digest_mismatch`). A captured hop therefore cannot be reused with different arguments.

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

The nonce store only needs to remember nonces that could still be fresh, so entries older than the 300-second window are deleted. This keeps the record small.

Two implementations exist. `MemoryNonceStore` is in-process and lost on restart. It is bounded and **fails closed** when full (`nonce_cache_full`). `SqliteNonceStore` writes to a SQLite file in WAL mode, with the nonce as a primary key. Two concurrent callers cannot both succeed because the database enforces uniqueness, and a new process opening the same file still rejects a nonce it has already seen.

The nonce is recorded only **after** the signature and every other check has passed. Recording it earlier would let an unauthenticated sender fill the store with junk and lock out legitimate callers.

### 4.8 Delegation: downstream calls can only narrow

A hop may include a `downstream` grant that lists the tools and scopes a *child* call is allowed to use, and an embedded `parent_hop`. A child must be inside its parent's grant: tools and scopes must be subsets, a child's own `downstream` must be a subset too, and a child cannot outlive its parent. A hop with no `downstream` grant allows no child call. Chains are limited to four ancestors, and embedded parents are verified as evidence but do not consume a nonce.

### 4.9 Receipts

After the tool runs, the server signs a **receipt** with its own subject key (the key pinned in the server CapCert). The receipt contains the hop id, the nonce, the tool name, the tool digest, the arguments digest, a digest of the tool *result*, a status (`ok` or `error`), the server certificate id and a timestamp. The result digest covers the content, error flag, result type and structured content, and deliberately excludes `_meta`, so attaching the receipt cannot change the bytes it signs.

The client verifies the receipt against the **pinned** server CapCert, not against any key delivered with the response. It checks that the server certificate in the response is identical to the one it was configured with, that the receipt is bound to this exact hop, tool digest and argument digest, that the result digest matches the result it received, and that the receipt is recent.

### 4.10 Server-side verification order

On `tools/call`, the CAAR middleware performs these checks in order and stops at the first failure. Other MCP methods pass through unchanged.

1. `_meta.caar` is present and its version is supported.
2. The request's tool name equals the signed hop's tool name.
3. The CapCert verifies under the trust anchor (signature, issuer, epoch, revocation, time window).
4. Any envelope-supplied key equals the CapCert's subject key.
5. The hop signature verifies under that subject key.
6. The hop's lifetime fits inside the CapCert's, and the hop is not future, stale or expired.
7. The tool, scopes and any caller-side digest pin are inside the CapCert's grant.
8. Any parent hop verifies and the delegation only narrows.
9. The received arguments match the signed `args_digest`.
10. The nonce is recorded (replay check).
11. Server policy: the tool requires scopes that the hop carries; the server's own CapCert allows the tool; and the **live tool digest equals both the digest pinned in the server CapCert and the digest in the hop**.
12. Only then does the tool run, and a receipt is signed.

A failure raises an MCP error with the JSON-RPC invalid-params code and a stable `data.caar_code` string.

### 4.11 A call, end to end

```mermaid
sequenceDiagram
    participant I as Issuer (offline)
    participant C as Client (agent host)
    participant M as Server CAAR middleware
    participant T as Tool function

    Note over I,M: Setup: issuer signs a client CapCert and a server CapCert<br/>that pins each tool's digest. Verifiers hold only the issuer public key.

    C->>C: Look up the tool digest pinned in the server CapCert
    C->>C: Sign hop: tool, scopes, args_digest, tool_digest, nonce, issued_at<br/>(key = client CapCert subject)
    C->>M: tools/call + params._meta.caar.hop

    M->>M: Verify CapCert under trust anchor
    M->>M: Verify hop signature under CapCert subject key
    M->>M: Check freshness (300 s / 30 s), args digest, scopes
    M->>M: Record nonce (reject if seen)
    M->>M: Recompute live tool digest and compare to pinned digest

    alt any check fails
        M-->>C: MCP error, data.caar_code (e.g. tool_poisoned, replay, stale)
        Note over T: Tool never runs
    else all checks pass
        M->>T: Run tool
        T-->>M: Result
        M->>M: Sign receipt (hop id, nonce, digests, result digest)
        M-->>C: Result + _meta.caar.receipt + server CapCert
        C->>C: Verify server CapCert equals pinned cert
        C->>C: Verify receipt under server subject key, bound to this hop and result
    end
```

*Figure 2. One attested tool call.*

---

## 5. Wire format summary

All signatures are Ed25519 [5] over the RFC 8785 bytes of the document with its signature field removed. Public keys are the raw 32 bytes, and signatures the raw 64 bytes, in unpadded base64url. Digests are lowercase SHA-256 hex. Timestamps are RFC 3339 UTC with a `Z` suffix and one-second resolution.

### 5.1 MCP carriage

| Direction | Location | Value |
|---|---|---|
| Request | `params._meta.caar` | `{ "v": "caar.mcp/v0", "hop": { ...hop... } }` |
| Result | `result._meta.caar` | `{ "v": "caar.mcp/v0", "receipt": { ... }, "server_capcert": { ... } }` |

### 5.2 CapCert (`caar.capcert/v0`)

| Field | Meaning |
|---|---|
| `v` | `"caar.capcert/v0"` |
| `cert_id` | Unique id; what a revocation list names |
| `issuer_id`, `subject_id` | Identifiers of issuer and subject |
| `subject_public_key` | The key that verifies the subject's hops or receipts |
| `epoch` | Must equal the verifier's anchor epoch |
| `not_before`, `not_after` | Signed validity window (default 24 h); `expires_at` is the same instant as `not_after` |
| `allowed_tools`, `allowed_scopes` | Sorted, unique, exact strings |
| `tool_digests` | Tool name to binding digest; required for every tool on a server certificate |
| `signature` | Issuer's Ed25519 signature |

### 5.3 Hop (`caar.hop/v0`)

| Field | Meaning |
|---|---|
| `v` | `"caar.hop/v0"` |
| `hop_id`, `nonce` | Unique id; random nonce of at least 128 bits |
| `issued_at`, `expires_at` | Signed times; `expires_at` cannot exceed the CapCert's end |
| `capcert` | The full CapCert being presented |
| `tool_name`, `scopes` | Tool called and scopes asserted (sorted, unique) |
| `args_digest` | SHA-256 of the JCS encoding of the arguments object |
| `tool_digest` | The tool binding digest the caller expects |
| `downstream` | `{allowed_tools, allowed_scopes}` for child calls, or `null` |
| `parent_hop` | Embedded earlier hop for delegation, or `null` |
| `hop_signature` | Signature by the CapCert subject key |

### 5.4 Receipt (`caar.receipt/v0`)

| Field | Meaning |
|---|---|
| `v`, `receipt_id` | Version and unique id |
| `hop_id`, `nonce` | Bind the receipt to one request |
| `tool_name`, `tool_digest`, `args_digest` | What was called, as the server saw it |
| `result_digest` | SHA-256 of the JCS encoding of the result content, error flag, result type and structured content (excluding `_meta`) |
| `status` | `"ok"` or `"error"` |
| `issued_at`, `server_cert_id` | Time and the server CapCert that signed |
| `signature` | Signature by the server CapCert subject key |

### 5.5 Abbreviated example

Real values are base64url and hex strings of fixed length. Elided values are shown as `…`.

```json
{
  "params": {
    "name": "ledger_balance",
    "arguments": { "account": "acct-100" },
    "_meta": {
      "caar": {
        "v": "caar.mcp/v0",
        "hop": {
          "v": "caar.hop/v0",
          "hop_id": "…",
          "nonce": "…",
          "issued_at": "2026-11-28T17:00:00Z",
          "expires_at": "2026-11-28T17:01:00Z",
          "capcert": { "v": "caar.capcert/v0", "subject_public_key": "…", "…": "…" },
          "tool_name": "ledger_balance",
          "scopes": ["ledger.read"],
          "args_digest": "…",
          "tool_digest": "…",
          "downstream": null,
          "parent_hop": null,
          "hop_signature": "…"
        }
      }
    }
  }
}
```

### 5.6 Error codes

Failures reach the client as an MCP error whose message reads `caar: <code>: <reason>` and whose `data.caar_code` is the stable code.

| `caar_code` | Meaning |
|---|---|
| `malformed` | Structure, encoding or field type is invalid |
| `canonicalization` | A value cannot be encoded as RFC 8785 JSON |
| `capcert_signature_invalid` | CapCert signature does not verify under the trust anchor |
| `capcert_expired` / `capcert_not_yet_valid` | Outside the CapCert's validity window |
| `capcert_epoch_mismatch` | CapCert epoch differs from the anchor epoch |
| `revoked` | CapCert id is on the revocation list |
| `capcert_key_mismatch` | Envelope key or issuer claim does not match the CapCert or anchor |
| `hop_signature_invalid` | Hop signature does not verify under the CapCert subject key |
| `hop_expired` | The hop's own `expires_at` has passed |
| `stale` | `issued_at` is older than 300 s |
| `future` | `issued_at` is more than 30 s ahead |
| `replay` | The nonce has already been used |
| `nonce_cache_full` | In-memory nonce store is full (fails closed) |
| `scope_violation` | Tool or scope is not granted or not allowed by the server |
| `downstream_violation` | A delegated call widens its parent's grant |
| `tool_poisoned` | Live tool digest does not match the pinned digest |
| `args_digest_mismatch` | Received arguments differ from the signed digest |
| `receipt_invalid` | A receipt failed verification (raised on the client side) |
| `issuer_key` | The issuer key could not be loaded (for example, wrong passphrase) |

`hop_not_yet_valid` exists in the code but is unused; the future-skew check uses `future`.

---

## 6. Security analysis

### 6.1 Attack and defense

| Attack | Defense in CAAR-MCP v0.2 | Error code | What it does *not* cover |
|---|---|---|---|
| **Tool description tampered** (hidden instructions added) | Live digest differs from the digest signed into the server CapCert; call refused before the tool runs | `tool_poisoned` | A description that was already malicious when the issuer signed it. The model may still have *read* the altered text in `tools/list` (see 9.2) |
| **Hidden schema field added** (e.g. `exfiltrate_to`) | Schema is inside the digest; same refusal | `tool_poisoned` | As above |
| **Tool code changed after approval** (rug pull, supply chain) | Source, bytecode and constants are in the digest | `tool_poisoned` | A server operator who disables the middleware, or runtime changes not reflected in those fields |
| **Forged or self-signed CapCert** | Signature checked only against the out-of-band trust anchor; a self-echoed issuer key must match the anchor | `capcert_signature_invalid`, `capcert_key_mismatch` | A compromised issuer key |
| **Substituted subject key / envelope key trick** | Hop verified only under the CapCert subject key; any envelope key must equal it | `capcert_key_mismatch`, `hop_signature_invalid` | Theft of the subject's private key |
| **Server impersonation** | Receipt must verify under the pinned server CapCert key and match the hop | `receipt_invalid` | Arguments have already reached the impersonator when the receipt is checked; use an authenticated transport |
| **Replay of a captured request** | Single-use nonce, 300 s freshness window | `replay`, `stale` | Replay across servers that do not share a nonce store |
| **Replay after server restart** | `SqliteNonceStore` persists nonces | `replay` | A deleted or copied nonce file |
| **Pre-dated or far-future requests** | Freshness window and 30 s skew limit | `stale`, `future` | Clock manipulation on the verifier |
| **Same hop, different arguments** | Arguments digest is signed | `args_digest_mismatch` | None specific |
| **Expired or not-yet-valid certificate** | Signed validity window, 24 h default | `capcert_expired`, `capcert_not_yet_valid` | |
| **Revoked certificate** | Revocation list of `cert_id` values | `revoked` | Distribution of the list is manual (9.5) |
| **Rogue caller using ungranted tool/scope** | CapCert lists tools and scopes; server also requires scopes per tool | `scope_violation` | The authority of a caller that was granted too much |
| **Delegation widening** | Child must be a subset of the parent grant and lifetime | `downstream_violation` | |
| **Replay-store flooding by unauthenticated senders** | Nonce is recorded only after all other checks pass | n/a | An authenticated caller consuming its own nonces |
| **Missing attestation** | Unattested `tools/call` is refused | `malformed` | Non-`tools/call` methods are not gated |
| **No record of what ran** | Signed receipt binds hop, tool version, arguments and result | n/a | Receipts are not stored or chained by the library |

### 6.2 Design pitfalls the prototype avoids

These are easy mistakes in attestation code, and each has a regression test:

1. **Verifying a signature with a key the sender supplied.** Verification uses the CapCert subject key only.
2. **Treating a self-signed certificate as trusted.** The anchor is configured by the verifier, never taken from the document.
3. **Using "sorted keys" as canonical JSON.** The prototype uses RFC 8785 and tests the cases where the two differ.
4. **Consuming a nonce before authenticating the sender.** The nonce is recorded last.
5. **Hashing only the source text.** Bytecode and constants are included, and the description and schema are in the same digest as the code.
6. **An unbounded in-memory replay cache.** The in-memory store is bounded and fails closed. The persistent store prunes entries outside the freshness window.
7. **Open-ended time limits.** Certificates carry signed `not_before` and `not_after`, and a hop must fit inside its certificate.

### 6.3 What a receipt means

A receipt means that **this server's key signed**: "for this hop, this tool digest, these arguments and this result digest", **after** the checks in Section 4.10 had passed. It does not mean a human approved the call, that the host is uncompromised, that the tool did the right thing, or that another machine would agree. It is evidence for later audit and a way for the client to know which certified key answered, nothing more.

### 6.4 The trust model in one paragraph

The issuer decides which servers and clients get certificates and which tool versions get pinned. If the issuer vets a malicious tool, CAAR-MCP will faithfully attest to it. What the layer adds is that **after** vetting, nothing changes silently: a changed tool no longer matches its pin, a caller outside its grant is refused, a request cannot be reused, and a response is tied to a specific certified key. The assumption that the server's own software reports its tool digest honestly is explicit. A fully compromised server process can lie about its digest. Closing that gap requires hardware-backed remote attestation, which is outside this version.

---

## 7. Prototype and evaluation

### 7.1 The prototype

`caar-mcp` 0.2.0 is a Python library (Apache-2.0 licence) built on the official `mcp` SDK. It provides CapCert issuance and verification, signed hops, receipts, tool binding, two nonce stores, an encrypted issuer-key tool, and server and client middleware. Dependencies are pinned: `cryptography` 50.0.2, `mcp` 2.3.0, `rfc8785` 0.1.4, with `pytest` 9.2.0 for development.

Wiring it into a server takes a few lines: register tools through `AttestedTools`, append `caar_server_middleware(...)` to the server's middleware list, and wrap client calls with `CaarClientMiddleware`. A runnable in-process example, `examples/roundtrip.py`, connects a client and a server through the SDK without opening a network port.

### 7.2 Method

All results were produced on one Linux machine with Python 3.13.5 and the pinned dependencies, against commit `fce11fd9bb94367b2b690d5fca3dd76d3946022d` (the v0.2.0 release in this repository). They are **functional security checks**: each attack is attempted and the outcome is recorded. Tampering is simulated by changing the live tool object inside the server process after the certificate was issued, which is what a rug pull looks like to the middleware. We did not measure performance, and we make no latency or throughput claims. The tests were written alongside the code by the same team, so this is not an independent evaluation.

### 7.3 Results

| # | Check | Outcome |
|---|---|---|
| 1 | Full test suite (45 tests) | **45 of 45 pass**, no warnings |
| 2 | Demo round trip | Returns the ledger balance `1280.00` with a receipt (`status=ok`); the client confirms the receipt signature matches the server CapCert subject key |
| 3 | Tool **description** altered after the issuer signed the digest | Refused with `tool_poisoned`; the tool did not run (call counter stayed at zero) |
| 4 | **Hidden schema field** `exfiltrate_to` added | Refused with `tool_poisoned`; the tool did not run |
| 5 | Tool **code** altered | Refused with `tool_poisoned` (covered by the test suite) |
| 6 | Identical request sent twice | First accepted, second refused with `replay` |
| 7 | Replay after the server process was restarted (`SqliteNonceStore`) | Still refused with `replay` |
| 8 | 20 concurrent processes present the same nonce | Exactly one accepted |
| 9 | Issuer key stored as encrypted PKCS#8 PEM | Loads with the correct passphrase; a wrong passphrase is refused; verifiers load the public key only |
| 10 | CapCert default life | 24 hours |
| 11 | CapCert expired / not yet valid / revoked / signed by a different issuer | Each rejected |
| 12 | Request older than 300 s / more than 30 s in the future | Rejected as `stale` / `future` |

Results 3, 4 and 6 were checked by a separate ad hoc script outside the repository, which exercises the installed package through the official MCP SDK, and also by the test suite. Results 7 and 8 used a real process restart and 20 operating-system processes against a shared SQLite file; the repository's tests cover the same behavior at the store level.

### 7.4 Test suite composition

| Area | Tests | Examples |
|---|---|---|
| Canonical JSON | 3 | RFC 8785 section 3.3 vector; UTF-16 versus code-point key order |
| CapCert | 7 | Subject-key binding; swapped key breaks signature; epoch; self-signed rejection |
| CapCert lifetime | 3 | 24 h default; not-yet-valid; revocation list from JSON |
| Freshness | 3 | `stale`, `future`, in-window hop verifies |
| Hop security | 11 | Envelope-key mismatch; unlisted key; replay; full cache; scope; downstream; one digest for description, schema and code |
| Issuer key | 4 | Encrypted round trip; wrong passphrase; public-key-only verifier; key-generation CLI |
| Middleware (over real MCP) | 10 | Description, schema and code tamper; replay; expired cert; scope; argument swap; unbound key on the wire; missing attestation |
| Nonce store | 4 | Persistence across store instances; concurrent duplicate; pruning; in-memory forgetting |
| **Total** | **45** | |

### 7.5 Reproducing

```bash
pip install -e ".[dev]"
pytest
PYTHONPATH=src python examples/roundtrip.py
```

---

## 8. Deployment guidance and adoption path

### 8.1 Why middleware

Attestation does not change tools. It wraps the call path. A server adds one middleware and registers tools through a thin wrapper. A client routes calls through a small helper. Existing MCP infrastructure, including transports and proxies, carries the `_meta.caar` field without modification, and clients and servers that do not know about CAAR ignore it. A CAAR-aware server, by design, refuses calls that arrive without a valid hop.

### 8.2 A reasonable rollout

1. **Choose where the issuer lives.** Run it on a separate, locked-down machine. Generate the key with `python -m caar_mcp.keygen`, passphrase from the environment. Give servers and clients only the public key.
2. **Issue and pin at build time.** In CI, compute each tool's binding digest and issue the server CapCert that pins all of them. A change to a tool then requires a new, issuer-signed certificate, which makes the change visible and reviewable.
3. **Start with the tools that matter.** Begin with tools that write data, move money or touch secrets, then widen.
4. **Keep certificates short-lived.** The default is 24 hours. Shorter is better for high-risk roles. Maintain a revocation list for emergencies.
5. **Place the replay store deliberately.** Use `SqliteNonceStore` on durable local disk for a single server. Do not share the file between hosts.
6. **Watch the codes.** A spike in `tool_poisoned`, `replay` or `capcert_key_mismatch` is a security signal, not noise. Alert on it.
7. **Keep humans in the loop** for consequential actions, as the MCP specification recommends [2]. Attestation complements approval and does not replace it.

The prototype has no report-only mode: every failed check blocks the call. A "log but allow" mode would help gradual adoption, and is listed under future work.

### 8.3 Adoption path

The hard part of a layer like this is adoption, not cryptography. Our plan is incremental:

1. **Publish the prototype and this paper** so the design can be criticized in the open.
2. **Write the wire format as a standalone, language-neutral specification** with test vectors, so independent implementations can interoperate and be tested against each other.
3. **Build a TypeScript implementation,** since a large share of MCP servers run on Node. This requires a language-neutral tool-binding definition, because the prototype's code digest uses Python source, bytecode and constants (Section 10).
4. **Work toward an MCP-level convention** for carrying attestation, discussed with the MCP community rather than imposed.

These steps are intentions, not commitments, and none of them has been done yet beyond the prototype.

---

## 9. Limitations

We list these plainly because a security tool that overstates what it does is worse than none.

### 9.1 Maturity

- It is a **v0.2 prototype and has not been audited** by any independent party. The authors wrote the tests. It should not guard production systems as shipped.
- Formal verification has not been attempted.

### 9.2 What the digest does and does not prove

- The tool digest covers name, description, schema and code **as deployed**. It **cannot prove what code does at runtime**. A compromised host, a modified interpreter or a patched library that does not alter the hashed fields is not detected.
- The check is performed by the server's own middleware. A server whose operator has removed the middleware, or whose process is fully compromised, could still sign a receipt that claims the pinned digest. Defending against that requires hardware-backed remote attestation.
- **`tools/list` is not signed.** The call path re-checks the live tool, so a changed tool is refused at call time. But the listing itself can still carry altered text, and a model may read a poisoned description before any call is made. Attacks that work by *influencing the model through the description alone*, such as shadowing, are not stopped by the call-time check. A client-side check at listing time is the highest-priority addition (Section 10).
- Source-text hashing relies on Python's `inspect.getsource`. The bytecode and constants are included as a second line of defense, but a change the interpreter does not reflect in those fields is not covered.

### 9.3 Keys

- The issuer key lives in a **passphrase-encrypted file**. After loading, it is held decrypted in process memory, where a memory read could forge certificates. Hardware custody (HSM, TPM or cloud KMS) is future work.
- Server and client subject keys have the same limitation.
- The issuer is the root of trust. A compromised issuer key breaks everything below it.

### 9.4 Replay state

- `SqliteNonceStore` is a **single-server** store. Two servers do not share it, so a captured request could be accepted once per server inside the freshness window. A shared store such as Redis is future work.
- The in-memory store is lost on restart.
- Copying the SQLite file to another host copies the nonces. Not copying it reopens replays.
- If a verifier's clock is rolled back, a pruned nonce could be accepted again on a newly signed hop. An old envelope would still fail the freshness window.
- A hop that passes verification but is then refused by server policy (for example `tool_poisoned`) has already consumed its nonce, so the client must sign a new hop. The tool still does not run.

### 9.5 Revocation and epochs

- Revocation is a **set of certificate ids supplied to the middleware**. There is no push or polling protocol, so a change takes effect when the verifier receives the new list.
- The epoch is local configuration. Rolling it invalidates old certificates, but every verifier must be updated together. There is no gossip.

### 9.6 Protocol and integration

- Server middleware is a **provisional** hook in `mcp` 2.3.0, and the prototype reads the live tool from a private SDK attribute (`_tool_manager`), so it is pinned to that SDK version. A later release may move either.
- The `_meta` key is the bare name `caar`. A prefixed name would reduce collision risk in a public specification.
- Scope strings are exact, not hierarchical.
- Receipts are produced but **not stored or chained** by the library, so on its own it provides signed evidence per call, not a tamper-evident log.
- The prototype assumes an authenticated, encrypted transport. It does not protect argument confidentiality, and an impersonated server receives the request before the client can check its receipt.
- Python only; the code-binding method is language-specific.

### 9.7 Not measured

- Performance and overhead.
- Behavior at scale, under adversarial load or across many servers.

---

## 10. Future work

In rough priority order:

1. **Signed `tools/list` and a client-side listing check,** so a host can drop a tool whose description or schema does not match an issuer-signed commitment *before the model sees it*. This closes the largest gap in Section 9.2.
2. **Shared replay store** (for example Redis) behind the existing store interface, for multi-server deployments.
3. **Hardware-backed key custody** for the issuer and server keys: HSM, TPM or cloud KMS.
4. **Language-neutral tool binding** and a **TypeScript implementation,** with a published specification and cross-language test vectors.
5. **Revocation and epoch distribution** by signed, versioned lists that verifiers fetch.
6. **Report-only mode** for staged rollout.
7. **Receipt storage and chaining,** so receipts become a tamper-evident audit log.
8. **Independent security review** and fuzzing of the parsers and verifiers.
9. **Remote attestation of the running server** (for example through a trusted execution environment) to address the runtime-honesty gap.

The broader CAAR design also contemplated gated shells, SQL hash chains, federation between organizations and automated self-healing. Those are **parked and not part of CAAR-MCP**. If MCP becomes the common way agents reach tools, they may prove unnecessary; if they are pursued, they will be separate work with their own threat models. Nothing in this paper's results says anything about them.

---

## 11. Conclusion

MCP made it easy to connect agents to tools. The security story has not kept pace: the identity of a server, the version of a tool and the provenance of a result are mostly taken on trust. Public demonstrations show that this trust can be abused [3], and the exposure grows with every privilege we delegate.

CAAR-MCP shows that a narrow, reviewable layer can change that. In the prototype, a tool that no longer matches what was approved is refused before it runs, a captured request cannot be replayed, a caller cannot step outside its grant, and a response can be tied to a certified key. It does this inside MCP's own extension field, with standard primitives (Ed25519, SHA-256 and RFC 8785 canonical JSON).

It is also unfinished: unaudited, single-server, software-keyed and blind to a poisoned listing. We publish it with those limits visible, as a concrete starting point. The case we are making is not that this particular code should be deployed, but that **something with these properties should exist before agent tool use is deployed widely**, while building it in is still cheap.

Comments, attacks and corrections are welcome.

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

## Availability

The `caar-mcp` source, tests and example are licensed under the Apache-2.0 licence. v0.2.0 is at commit `fce11fd9bb94367b2b690d5fca3dd76d3946022d`. Repository link: https://github.com/edmondying-hash/caar-mcp.

*© 2026 Edmond Ying.*
