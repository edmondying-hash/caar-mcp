"""Generate a passphrase-encrypted Ed25519 issuer key.

    CAAR_ISSUER_PASSPHRASE=... python -m caar_mcp.keygen --out issuer.pem

The private PEM is PKCS#8, encrypted. The public PEM is what verifiers load.
This does not generate a key into process memory and then forget the file:
the file is the key. Ephemeral ``generate_private_key()`` remains for tests
and the demo only.
"""

from __future__ import annotations

import argparse
import os
import sys

from caar_mcp.keys import PASSPHRASE_ENV, write_issuer_keypair


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write an encrypted PKCS#8 issuer key and its public PEM.")
    parser.add_argument("--out", required=True, help="Path for the encrypted private key")
    parser.add_argument(
        "--public",
        default=None,
        help="Path for the public key (default: the private path with .pub.pem)",
    )
    parser.add_argument(
        "--alg",
        default="EdDSA",
        choices=("EdDSA", "ES256"),
        help="Signature algorithm (default: EdDSA)",
    )
    args = parser.parse_args(argv)
    if not os.environ.get(PASSPHRASE_ENV):
        print(f"{PASSPHRASE_ENV} is not set", file=sys.stderr)
        return 2
    private_path = args.out
    public_path = args.public
    write_issuer_keypair(private_path, public_path, algorithm=args.alg)
    if public_path is None:
        from pathlib import Path

        public_path = str(Path(private_path).with_suffix(".pub.pem"))
    print(f"wrote encrypted issuer key to {private_path}")
    print(f"wrote issuer public key to {public_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
