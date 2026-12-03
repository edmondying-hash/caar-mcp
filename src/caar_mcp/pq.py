"""Post-quantum signature algorithms (optional upgrade path).

EdDSA (Ed25519) stays the default and the zero-dependency baseline. The
algorithms here are opt-in. Nothing in the default code path generates or
requires a post-quantum key.

Algorithm identifiers are the JOSE ``alg`` values:

* ``ML-DSA-65``: FIPS 204 ML-DSA-65, pure mode, empty context (RFC 9964).
  Backed by ``cryptography`` >= 48 (already a dependency). No extra install.
* ``ML-DSA-65-Ed25519``: composite ML-DSA-65 + Ed25519 with SHA-512 pre-hash,
  as in draft-ietf-jose-pq-composite-sigs-06 and
  draft-ietf-lamps-pq-composite-sigs. Both components must verify.
  Backed by ``cryptography``. No extra install.
* ``SLH-DSA-SHA2-128s`` and ``SLH-DSA-SHA2-128f``: FIPS 205 SLH-DSA, pure mode,
  empty context. Needs the optional ``slh-dsa`` extra (``pqcrypto``). 128s is
  the parameter set draft-ietf-cose-sphincs-plus-11 registers; 128f was in
  earlier drafts and is kept here as an experimental identifier.

Byte encodings (all unpadded base64url on the wire, no ASN.1, no DER):

=====================  ==========  ==========  ===========  ===========
alg                    public key  signature   private key  ctx
=====================  ==========  ==========  ===========  ===========
ML-DSA-65              1952        3309        32 (seed)    empty
ML-DSA-65-Ed25519      1984        3373        64 (seeds)   empty
SLH-DSA-SHA2-128s      32          7856        64           empty
SLH-DSA-SHA2-128f      32          17088       64           empty
=====================  ==========  ==========  ===========  ===========

Composite encodings (draft-ietf-lamps-pq-composite-sigs, SerializePublicKey
and SerializeSignatureValue):

* public key  = ML-DSA-65 pk (1952) || Ed25519 pk (32)
* signature   = ML-DSA-65 sig (3309) || Ed25519 sig (64)
* private key = ML-DSA-65 seed (32) || Ed25519 seed (32)
* M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA65-Ed25519-SHA512"
  || 0x00 || SHA-512(M)
* ML-DSA component = ML-DSA.Sign(sk, M', ctx="COMPSIG-MLDSA65-Ed25519-SHA512")
* Ed25519 component = Ed25519.Sign(sk, M')

A 32-byte SLH-DSA public key has the same length as an Ed25519 key, so a
verifier never infers SLH-DSA from length. Its algorithm must come from a
trusted context: a configured trust anchor, a ``PartyIssuerKey.alg``, or the
issuer-signed ``subject_alg`` of a CapCert.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from caar_mcp.errors import Malformed, UnsupportedAlg

ALG_MLDSA65 = "ML-DSA-65"
ALG_MLDSA65_ED25519 = "ML-DSA-65-Ed25519"
ALG_SLHDSA_SHA2_128S = "SLH-DSA-SHA2-128s"
ALG_SLHDSA_SHA2_128F = "SLH-DSA-SHA2-128f"

SLHDSA_ALGS = frozenset({ALG_SLHDSA_SHA2_128S, ALG_SLHDSA_SHA2_128F})
PQ_ALGS = frozenset({ALG_MLDSA65, ALG_MLDSA65_ED25519}) | SLHDSA_ALGS

MLDSA65_PUBLIC_KEY_SIZE = 1952
MLDSA65_SIGNATURE_SIZE = 3309
MLDSA65_SEED_SIZE = 32
ED25519_PUBLIC_KEY_SIZE = 32
ED25519_SIGNATURE_SIZE = 64

COMPOSITE_PUBLIC_KEY_SIZE = MLDSA65_PUBLIC_KEY_SIZE + ED25519_PUBLIC_KEY_SIZE  # 1984
COMPOSITE_SIGNATURE_SIZE = MLDSA65_SIGNATURE_SIZE + ED25519_SIGNATURE_SIZE  # 3373
COMPOSITE_PRIVATE_KEY_SIZE = MLDSA65_SEED_SIZE + 32  # 64
COMPOSITE_PREFIX = b"CompositeAlgorithmSignatures2025"
COMPOSITE_LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"

SLHDSA_SIZES: dict[str, tuple[int, int, int]] = {
    # alg: (public key, signature, private key)
    ALG_SLHDSA_SHA2_128S: (32, 7856, 64),
    ALG_SLHDSA_SHA2_128F: (32, 17088, 64),
}

PUBLIC_KEY_SIZES: dict[str, int] = {
    ALG_MLDSA65: MLDSA65_PUBLIC_KEY_SIZE,
    ALG_MLDSA65_ED25519: COMPOSITE_PUBLIC_KEY_SIZE,
    ALG_SLHDSA_SHA2_128S: 32,
    ALG_SLHDSA_SHA2_128F: 32,
}
SIGNATURE_SIZES: dict[str, int] = {
    ALG_MLDSA65: MLDSA65_SIGNATURE_SIZE,
    ALG_MLDSA65_ED25519: COMPOSITE_SIGNATURE_SIZE,
    ALG_SLHDSA_SHA2_128S: 7856,
    ALG_SLHDSA_SHA2_128F: 17088,
}

_SLH_MODULES = {
    ALG_SLHDSA_SHA2_128S: "pqcrypto.sign.slh_dsa_sha2_128s",
    ALG_SLHDSA_SHA2_128F: "pqcrypto.sign.slh_dsa_sha2_128f",
}


def _slh_backend(alg: str) -> Any:
    name = _SLH_MODULES.get(alg)
    if name is None:
        raise UnsupportedAlg(f"unsupported alg {alg!r}")
    try:
        module = importlib.import_module(name)
    except ImportError as exc:
        raise UnsupportedAlg(
            f"{alg} needs the optional SLH-DSA backend: pip install 'caar-mcp[slh-dsa]'"
        ) from exc
    pk_size, sig_size, _ = SLHDSA_SIZES[alg]
    if module.PUBLIC_KEY_SIZE != pk_size or module.SIGNATURE_SIZE != sig_size:
        raise UnsupportedAlg(f"{alg} backend reports unexpected sizes")
    return module


def slhdsa_available(alg: str = ALG_SLHDSA_SHA2_128S) -> bool:
    try:
        _slh_backend(alg)
    except UnsupportedAlg:
        return False
    return True


def _bytes(value: object, *, what: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise Malformed(f"{what} must be bytes")
    return bytes(value)


# ---------------------------------------------------------------- ML-DSA-65


def mldsa65_public_key_from_bytes(raw: bytes) -> mldsa.MLDSA65PublicKey:
    if len(raw) != MLDSA65_PUBLIC_KEY_SIZE:
        raise Malformed("ML-DSA-65 public key must be 1952 bytes")
    try:
        return mldsa.MLDSA65PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise Malformed("ML-DSA-65 public key is not valid") from exc


def mldsa65_verify(public_key: mldsa.MLDSA65PublicKey, signature: bytes, payload: bytes) -> bool:
    """Pure ML-DSA-65, empty context. Length is checked before the primitive runs."""
    if len(signature) != MLDSA65_SIGNATURE_SIZE:
        return False
    try:
        public_key.verify(signature, payload)
    except InvalidSignature:
        return False
    return True


# ------------------------------------------------- ML-DSA-65-Ed25519 composite


def composite_message_representative(payload: bytes) -> bytes:
    """M' = Prefix || Label || len(ctx)=0x00 || SHA-512(M). ctx is always empty."""
    return COMPOSITE_PREFIX + COMPOSITE_LABEL + b"\x00" + hashlib.sha512(payload).digest()


class MLDSA65Ed25519PublicKey:
    """Composite public key ``mldsa_pk || ed25519_pk``. Immutable."""

    __slots__ = ("_mldsa", "_ed25519", "_raw")

    def __init__(self, mldsa_key: mldsa.MLDSA65PublicKey, ed25519_key: Ed25519PublicKey) -> None:
        if not isinstance(mldsa_key, mldsa.MLDSA65PublicKey) or not isinstance(ed25519_key, Ed25519PublicKey):
            raise Malformed("composite key needs an ML-DSA-65 and an Ed25519 public key")
        self._mldsa = mldsa_key
        self._ed25519 = ed25519_key
        self._raw = mldsa_key.public_bytes_raw() + ed25519_key.public_bytes_raw()

    @classmethod
    def from_public_bytes(cls, raw: bytes) -> "MLDSA65Ed25519PublicKey":
        raw = _bytes(raw, what="composite public key")
        if len(raw) != COMPOSITE_PUBLIC_KEY_SIZE:
            raise Malformed("ML-DSA-65-Ed25519 public key must be 1984 bytes")
        return cls(
            mldsa65_public_key_from_bytes(raw[:MLDSA65_PUBLIC_KEY_SIZE]),
            Ed25519PublicKey.from_public_bytes(raw[MLDSA65_PUBLIC_KEY_SIZE:]),
        )

    @property
    def alg(self) -> str:
        return ALG_MLDSA65_ED25519

    def public_bytes_raw(self) -> bytes:
        return self._raw

    def verify(self, signature: bytes, payload: bytes) -> bool:
        """Both components must verify. A stripped or truncated signature fails on length."""
        signature = _bytes(signature, what="signature")
        if len(signature) != COMPOSITE_SIGNATURE_SIZE:
            return False
        m_prime = composite_message_representative(_bytes(payload, what="payload"))
        mldsa_sig = signature[:MLDSA65_SIGNATURE_SIZE]
        ed_sig = signature[MLDSA65_SIGNATURE_SIZE:]
        ok = True
        try:
            self._mldsa.verify(mldsa_sig, m_prime, COMPOSITE_LABEL)
        except InvalidSignature:
            ok = False
        try:
            self._ed25519.verify(ed_sig, m_prime)
        except InvalidSignature:
            ok = False
        return ok

    def __eq__(self, other: object) -> bool:
        return isinstance(other, MLDSA65Ed25519PublicKey) and hmac.compare_digest(self._raw, other._raw)

    def __hash__(self) -> int:
        return hash((ALG_MLDSA65_ED25519, self._raw))


class MLDSA65Ed25519PrivateKey:
    """Composite private key. Both component keys are generated together.

    The draft forbids reusing a component key on its own or in another
    composite, so there is no constructor from existing key objects; only
    fresh generation or the 64-byte composite seed encoding.
    """

    __slots__ = ("_mldsa", "_ed25519")

    def __init__(self, *, _mldsa: mldsa.MLDSA65PrivateKey, _ed25519: Ed25519PrivateKey) -> None:
        self._mldsa = _mldsa
        self._ed25519 = _ed25519

    @classmethod
    def generate(cls) -> "MLDSA65Ed25519PrivateKey":
        return cls(_mldsa=mldsa.MLDSA65PrivateKey.generate(), _ed25519=Ed25519PrivateKey.generate())

    @classmethod
    def from_private_bytes(cls, raw: bytes) -> "MLDSA65Ed25519PrivateKey":
        raw = _bytes(raw, what="composite private key")
        if len(raw) != COMPOSITE_PRIVATE_KEY_SIZE:
            raise Malformed("ML-DSA-65-Ed25519 private key must be 64 bytes (two 32-byte seeds)")
        return cls(
            _mldsa=mldsa.MLDSA65PrivateKey.from_seed_bytes(raw[:MLDSA65_SEED_SIZE]),
            _ed25519=Ed25519PrivateKey.from_private_bytes(raw[MLDSA65_SEED_SIZE:]),
        )

    def private_bytes_raw(self) -> bytes:
        return self._mldsa.private_bytes_raw() + self._ed25519.private_bytes_raw()

    def public_key(self) -> MLDSA65Ed25519PublicKey:
        return MLDSA65Ed25519PublicKey(self._mldsa.public_key(), self._ed25519.public_key())

    def sign(self, payload: bytes) -> bytes:
        m_prime = composite_message_representative(_bytes(payload, what="payload"))
        return self._mldsa.sign(m_prime, COMPOSITE_LABEL) + self._ed25519.sign(m_prime)


# ------------------------------------------------------------------ SLH-DSA


class SLHDSAPublicKey:
    """Raw FIPS 205 public key with its parameter set. The alg is part of the key."""

    __slots__ = ("_alg", "_raw")

    def __init__(self, alg: str, raw: bytes) -> None:
        if alg not in SLHDSA_ALGS:
            raise UnsupportedAlg(f"unsupported alg {alg!r}")
        raw = _bytes(raw, what="SLH-DSA public key")
        if len(raw) != SLHDSA_SIZES[alg][0]:
            raise Malformed(f"{alg} public key must be {SLHDSA_SIZES[alg][0]} bytes")
        self._alg = alg
        self._raw = raw

    @property
    def alg(self) -> str:
        return self._alg

    def public_bytes_raw(self) -> bytes:
        return self._raw

    def verify(self, signature: bytes, payload: bytes) -> bool:
        signature = _bytes(signature, what="signature")
        if len(signature) != SLHDSA_SIZES[self._alg][1]:
            return False
        backend = _slh_backend(self._alg)
        try:
            backend.verify(self._raw, _bytes(payload, what="payload"), signature)
        except ValueError:  # pqcrypto.InvalidSignatureError subclasses ValueError
            return False
        return True

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, SLHDSAPublicKey)
            and other._alg == self._alg
            and hmac.compare_digest(self._raw, other._raw)
        )

    def __hash__(self) -> int:
        return hash((self._alg, self._raw))


class SLHDSAPrivateKey:
    """FIPS 205 private key (SK.seed || SK.prf || PK.seed || PK.root)."""

    __slots__ = ("_alg", "_sk", "_pk")

    def __init__(self, alg: str, secret: bytes, public: bytes) -> None:
        if alg not in SLHDSA_ALGS:
            raise UnsupportedAlg(f"unsupported alg {alg!r}")
        pk_size, _, sk_size = SLHDSA_SIZES[alg]
        if len(secret) != sk_size or len(public) != pk_size:
            raise Malformed(f"{alg} key has the wrong size")
        # FIPS 205: the last 2n bytes of SK are PK.seed || PK.root, i.e. the public key.
        if not hmac.compare_digest(secret[-pk_size:], public):
            raise Malformed(f"{alg} private and public key do not match")
        self._alg = alg
        self._sk = bytes(secret)
        self._pk = bytes(public)

    @classmethod
    def generate(cls, alg: str = ALG_SLHDSA_SHA2_128S) -> "SLHDSAPrivateKey":
        backend = _slh_backend(alg)
        public, secret = backend.keygen()
        return cls(alg, secret, public)

    @classmethod
    def from_private_bytes(cls, alg: str, raw: bytes) -> "SLHDSAPrivateKey":
        if alg not in SLHDSA_ALGS:
            raise UnsupportedAlg(f"unsupported alg {alg!r}")
        pk_size = SLHDSA_SIZES[alg][0]
        raw = _bytes(raw, what="SLH-DSA private key")
        return cls(alg, raw, raw[-pk_size:])

    @property
    def alg(self) -> str:
        return self._alg

    def private_bytes_raw(self) -> bytes:
        return self._sk

    def public_key(self) -> SLHDSAPublicKey:
        return SLHDSAPublicKey(self._alg, self._pk)

    def sign(self, payload: bytes) -> bytes:
        backend = _slh_backend(self._alg)
        return bytes(backend.sign(self._sk, _bytes(payload, what="payload")))


PQPublicKey = mldsa.MLDSA65PublicKey | MLDSA65Ed25519PublicKey | SLHDSAPublicKey
PQPrivateKey = mldsa.MLDSA65PrivateKey | MLDSA65Ed25519PrivateKey | SLHDSAPrivateKey


def pq_algorithm_of_public_key(key: object) -> str | None:
    if isinstance(key, mldsa.MLDSA65PublicKey):
        return ALG_MLDSA65
    if isinstance(key, MLDSA65Ed25519PublicKey):
        return ALG_MLDSA65_ED25519
    if isinstance(key, SLHDSAPublicKey):
        return key.alg
    return None


def pq_load_public_key(alg: str, raw: bytes) -> PQPublicKey:
    if alg == ALG_MLDSA65:
        return mldsa65_public_key_from_bytes(raw)
    if alg == ALG_MLDSA65_ED25519:
        return MLDSA65Ed25519PublicKey.from_public_bytes(raw)
    if alg in SLHDSA_ALGS:
        return SLHDSAPublicKey(alg, raw)
    raise UnsupportedAlg(f"unsupported alg {alg!r}")


def pq_verify(key: PQPublicKey, signature: bytes, payload: bytes) -> bool:
    if isinstance(key, mldsa.MLDSA65PublicKey):
        return mldsa65_verify(key, signature, payload)
    if isinstance(key, (MLDSA65Ed25519PublicKey, SLHDSAPublicKey)):
        return key.verify(signature, payload)
    raise UnsupportedAlg("verification key algorithm is not supported")
