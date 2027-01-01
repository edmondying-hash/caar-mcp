# Registry prototype: no central issuer

A prototype, not production code. The ledger is simulated in memory, nothing here talks to a real chain, and nobody outside the project has reviewed it. It is not part of the `caar_mcp` package.

## Use it

From the repo root:

```bash
pip install -e ".[dev]"
PYTHONPATH=src python prototypes/chain_registry/demo.py          # one call, a stolen key, the fallback
pytest tests/test_chain_registry_prototype.py tests/test_chain_registry_witness.py   # the attacks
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

## Witnesses: a small private log instead of a public chain

The log can be one plain file on any web server, as long as independent witnesses watch it (`witness.py`).

1. Each witness downloads the log on a schedule, checks that it only grew, saves the new position, and then signs the height, head, and time with its own ML-DSA-65 key.
2. Verifiers download the log and the signed pages. They use only the part that a quorum vouches for, for example three of four (`agreed`), and pass the agreed time to `sync(..., as_of=...)`.
3. If the log is cut or edited, witnesses refuse to sign and raise an alarm. If too few witnesses sign, verifiers refuse chain certificates once `max_age` passes.

A witness takes no requests. It has no address to attack, and a DNS name is needed only for its published page. Verifiers pin each witness's public key, so a hijacked name or web host can withhold pages but cannot forge one.

**Independence is the point.** Four witnesses in one AWS account are one witness. Each needs its own operator and account, and preferably not all on the same cloud.

### Run a witness on AWS Lambda

`aws/` holds the wrapper and a CloudFormation template. One demo witness has been deployed with it and refused cut, edited, and rewritten logs. It creates the function, a 5-minute schedule, the KMS key, a table for the last position, and a private bucket behind CloudFront. It has small ongoing costs.

```bash
mkdir build && pip install --target build rfc8785
cp prototypes/chain_registry/witness.py prototypes/chain_registry/aws/handler.py build/
(cd build && zip -r ../witness.zip . -x '*__pycache__*')
aws s3 cp witness.zip s3://YOUR-CODE-BUCKET/witness.zip
aws cloudformation deploy --region us-east-1 --stack-name caar-witness --capabilities CAPABILITY_IAM \
  --template-file prototypes/chain_registry/aws/template.yaml \
  --parameter-overrides WitnessName=witness1 LogUrl=https://YOUR-LOG-HOST/log.jsonl LogId=HASH-OF-FIRST-ENTRY \
    CodeBucket=YOUR-CODE-BUCKET CodeKey=witness.zip AlertEmail=YOU@EXAMPLE.COM
```

The log is one JSON entry per line, as `entry_to_wire` writes it. `LogId` is `witness.entry_hash` of the first entry. For your own DNS name, add `DomainName` and `CertificateArn` (an ACM certificate in us-east-1), then point a CNAME at the `DnsTarget` output. To upgrade the code, upload it under a new `CodeKey`.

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
* A witness does not check who wrote an entry. Whoever runs the log can leave out a new record, or add a junk entry that blocks a party. They cannot forge a record or undo one that was witnessed.
* A quorum of witnesses working together can sign a false history. If a witness loses its saved position, it accepts the next log it sees.
* The log writer service, adding or replacing witnesses, and sharing pages between verifiers are not built.
* It does not judge whether a correctly signed call is a good idea.
