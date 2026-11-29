"""Encrypted issuer key on disk. Verifiers load only the public PEM."""

import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from caar_mcp import (
    ROLE_CALLER,
    TrustAnchor,
    generate_private_key,
    issue_capcert,
    load_issuer_private_key,
    load_issuer_public_key,
    public_key_b64u,
    verify_capcert,
    write_issuer_keypair,
)
from caar_mcp.errors import IssuerKeyError
from caar_mcp.keys import PASSPHRASE_ENV
from tests.conftest import NOW


def test_encrypted_pem_round_trip(tmp_path: Path) -> None:
    private_path = tmp_path / "issuer.pem"
    public_path = tmp_path / "issuer.pub.pem"
    written = write_issuer_keypair(private_path, public_path, "correct horse battery")
    loaded = load_issuer_private_key(private_path, "correct horse battery")
    public = load_issuer_public_key(public_path)
    assert public_key_b64u(loaded) == public_key_b64u(written)
    assert public_key_b64u(public) == public_key_b64u(written)
    assert b"ENCRYPTED" in private_path.read_bytes()


def test_wrong_passphrase_fails(tmp_path: Path) -> None:
    private_path = tmp_path / "issuer.pem"
    write_issuer_keypair(private_path, tmp_path / "issuer.pub.pem", "right")
    with pytest.raises(IssuerKeyError) as raised:
        load_issuer_private_key(private_path, "wrong")
    assert raised.value.code == "issuer_key"
    assert "wrong" not in str(raised.value)


def test_verifier_uses_the_public_key_only(tmp_path: Path) -> None:
    private_path = tmp_path / "issuer.pem"
    public_path = tmp_path / "issuer.pub.pem"
    write_issuer_keypair(private_path, public_path, "phrase")
    issuer = load_issuer_private_key(private_path, "phrase")
    subject = generate_private_key()
    cert = issue_capcert(
        issuer_private_key=issuer,
        issuer_id="caar-root",
        subject_id="caller",
        subject_public_key=public_key_b64u(subject),
        epoch=1,
        not_before=NOW - timedelta(minutes=1),
        not_after=NOW + timedelta(hours=1),
        allowed_tools=["ledger_balance"],
        allowed_scopes=["ledger.read"],
        role=ROLE_CALLER,
    )
    del issuer
    anchor = TrustAnchor("caar-root", load_issuer_public_key(public_path), epoch=1)
    verified = verify_capcert(cert, anchor, NOW)
    assert verified["subject_id"] == "caller"


def test_keygen_cli_writes_pem_files(tmp_path: Path) -> None:
    private_path = tmp_path / "cli.pem"
    public_path = tmp_path / "cli.pub.pem"
    env = os.environ.copy()
    env[PASSPHRASE_ENV] = "cli-phrase"
    env["PYTHONPATH"] = "src"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "caar_mcp.keygen",
            "--out",
            str(private_path),
            "--public",
            str(public_path),
        ],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    loaded = load_issuer_private_key(private_path, "cli-phrase")
    assert public_key_b64u(loaded) == public_key_b64u(load_issuer_public_key(public_path))
