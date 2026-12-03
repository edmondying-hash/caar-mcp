# Independent interop checks for the post-quantum algorithms

These scripts check CAAR-MCP's ML-DSA-65, ML-DSA-65-Ed25519 and SLH-DSA encodings
against implementations that share no code with `caar_mcp`.

1. `python make_vectors.py` signs a CapCert with each PQ issuer alg and writes
   `python_vectors.json` (public key, JCS body, signature).
2. `cd go && go run . ../python_vectors.json ../go_vectors.json` verifies them with
   Go's standard library (`crypto/mldsa`, `crypto/ed25519`; tested with Go 1.27.3), and writes
   Go-signed vectors from the same seeds.
3. `python check_independent.py` verifies the Go-signed vectors with `caar_mcp`, and
   cross-checks ML-DSA-65 and both SLH-DSA sets with the OpenSSL 3.5+ CLI in both
   directions (Python signs, OpenSSL verifies; OpenSSL signs, Python verifies).

SLH-DSA rows need `pip install 'caar-mcp[slh-dsa]'`. Go's standard library has no
SLH-DSA, so those rows are checked against OpenSSL only.

The unit tests also pin two published vectors in `tests/fixtures/pq_vectors.json`:
RFC 9964 Appendix A (ML-DSA-65) and draft-ietf-jose-pq-composite-sigs-06 Figure 5
(ML-DSA-65-Ed25519).
