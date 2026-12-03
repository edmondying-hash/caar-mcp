"""Verify Go-signed vectors in Python, and cross-check with the OpenSSL 3.5 CLI."""
import json, os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "src"))
os.chdir(HERE)
from caar_mcp.keys import b64u_decode, b64u_encode, load_public_key, verify_bytes
from caar_mcp.pq import SLHDSAPrivateKey
from cryptography.hazmat.primitives.asymmetric import mldsa

for v in json.load(open("go_vectors.json")):
    key = load_public_key(v["pub"], alg=v["alg"])
    verify_bytes(key, v["sig"], b64u_decode(v["msg"], what="m"), kind="capcert")
    print(f"{v['alg']:<20} Go-signed CapCert body verifies in caar_mcp (Python)")

# SPKI prefixes (NIST OIDs, no parameters, raw key in the BIT STRING).
SPKI = {
    "ML-DSA-65": bytes.fromhex("308207b2300b0609608648016503040312038207a100"),
    "SLH-DSA-SHA2-128s": bytes.fromhex("3030300b0609608648016503040314032100"),
    "SLH-DSA-SHA2-128f": bytes.fromhex("3030300b0609608648016503040315032100"),
}
OSSL_NAME = {"ML-DSA-65": "ML-DSA-65", "SLH-DSA-SHA2-128s": "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f": "SLH-DSA-SHA2-128f"}

def run(*args, **kw):
    return subprocess.run(args, check=True, capture_output=True, **kw)

with tempfile.TemporaryDirectory() as d:
    for v in json.load(open("python_vectors.json")):
        alg = v["alg"]
        if alg not in SPKI:
            continue
        pub, msg, sig = (b64u_decode(v[k], what=k) for k in ("pub", "msg", "sig"))
        open(f"{d}/pub.der", "wb").write(SPKI[alg] + pub)
        open(f"{d}/msg", "wb").write(msg)
        open(f"{d}/sig", "wb").write(sig)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", f"{d}/pub.der", "-keyform", "DER",
                            "-rawin", "-in", f"{d}/msg", "-sigfile", f"{d}/sig"], capture_output=True, text=True)
        ok = r.returncode == 0
        open(f"{d}/msg", "wb").write(msg + b"x")
        r2 = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", f"{d}/pub.der", "-keyform", "DER",
                             "-rawin", "-in", f"{d}/msg", "-sigfile", f"{d}/sig"], capture_output=True, text=True)
        print(f"{alg:<20} Python-signed -> OpenSSL {subprocess.run(['openssl','version'],capture_output=True,text=True).stdout.split()[1]} verify: {'OK' if ok else 'FAIL ' + r.stdout + r.stderr}; tamper rejected: {r2.returncode != 0}")
        # OpenSSL-signed -> Python
        run("openssl", "genpkey", "-algorithm", OSSL_NAME[alg], "-out", f"{d}/k.pem")
        der = run("openssl", "pkey", "-in", f"{d}/k.pem", "-pubout", "-outform", "DER").stdout
        assert der.startswith(SPKI[alg]), (alg, der[:24].hex())
        raw_pub = der[len(SPKI[alg]):]
        open(f"{d}/msg", "wb").write(msg)
        run("openssl", "pkeyutl", "-sign", "-inkey", f"{d}/k.pem", "-rawin", "-in", f"{d}/msg", "-out", f"{d}/osig")
        osig = open(f"{d}/osig", "rb").read()
        verify_bytes(load_public_key(b64u_encode(raw_pub), alg=alg), b64u_encode(osig), msg, kind="capcert")
        print(f"{alg:<20} OpenSSL-signed -> caar_mcp verify: OK (sig {len(osig)} bytes, pk {len(raw_pub)} bytes, SPKI prefix matches)")
