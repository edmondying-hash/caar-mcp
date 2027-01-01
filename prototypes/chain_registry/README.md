# Registry prototype: no central issuer

A prototype, not production code. The ledger is simulated in memory, nothing here talks to a real chain, and nobody outside the project has reviewed it. It is not part of the `caar_mcp` package.

## Use it

From the repo root:

```bash
pip install -e ".[dev]"
PYTHONPATH=src python prototypes/chain_registry/demo.py          # one call, a stolen key, the fallback
pytest tests/test_chain_registry_prototype.py                    # the attacks
```

## Who does what

| Who | Does | How often |
| --- | --- | --- |
| Each company | Creates its root, names its guardians and the waiting time (`inception`) | Once |
| A receiver | Says which issuer may vouch for which subject, scopes, and tools (`grant.add`) | When a partner is added |
| An issuer | Signs CapCerts with its issuing key, as today | Automatic |
| A verifier | Syncs the ledger in the background and checks calls from its cache | Automatic |
| Guardians | Revoke a stolen key, or replace a stolen root. Each holds one key; a threshold must sign | Only in an emergency |

There is no monthly renewal.

## Rules

* A party id is a hash of its inception record and log writers, so nobody assigns ids.
* Additions wait for the party's delay. Revocations take effect at the next sync.
* Guardians can revoke and replace the root. They cannot add keys or grants. Starting a root replacement drops additions that are still waiting and freezes new ones.
* A new key must sign its own addition, so nobody can claim another party's key.
* Roots and guardians must be ML-DSA-65 or ML-DSA-65-Ed25519. Issuing and subject keys may be any algorithm CAAR supports.

## Why the chain's own signatures matter less

The ledger only orders 32-byte digests. Records carry ML-DSA signatures and every verifier checks them itself. The records are about 10-25 kB, so they travel through ordinary mirrors. Someone who breaks the ledger's classical keys can delay, hide, or reorder records, but cannot forge one. Verifiers refuse chain certificates when a record is missing, when the newest agreed block is too old, or when history changes.

## Keeping the current issuer as a fallback

* `AcceptAnyOf({"ten", "chain:<id>"})` accepts either. It is the easy migration, and it is only as strong as the weaker of the two: an identity revoked on the ledger must be revoked at the current issuer too.
* `RequireAll({"ten", "chain:<id>"})` needs both. Use it for sensitive tools. It stops working if either one is down.

## Known limits

* A stolen root that nobody notices for longer than the delay can add keys. Someone has to watch the log.
* A threshold of guardians acting together can take over that party after the delay.
* Whoever holds a party's log-writer key can post a digest and never publish the record. That party is then refused until the record appears. There is no recovery for this yet.
* A verifier that restarts forgets the history it has seen, so it cannot detect a rollback from before the restart.
* A new verifier must learn its own party id over a channel it already trusts.
* Every sync replays the whole history, and grants and keys are public.
* It does not judge whether a correctly signed call is a good idea.
