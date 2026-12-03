// Independent verifier for CAAR-MCP PQ artefacts using Go's standard library
// (crypto/mldsa, crypto/ed25519, crypto/sha512). No CAAR code is reused.
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

type vec struct {
	Alg     string `json:"alg"`
	Pub     string `json:"pub"`
	Msg     string `json:"msg"`
	Sig     string `json:"sig"`
	SeedHex string `json:"seed_hex"`
}

var b64 = base64.RawURLEncoding

const prefix = "CompositeAlgorithmSignatures2025"
const label = "COMPSIG-MLDSA65-Ed25519-SHA512"

func mprime(m []byte) []byte {
	h := sha512.Sum512(m)
	out := append([]byte(prefix+label), 0x00)
	return append(out, h[:]...)
}

func must[T any](b T, err error) T {
	if err != nil {
		panic(err)
	}
	return b
}

func main() {
	raw := must(os.ReadFile(os.Args[1]))
	var vs []vec
	if err := json.Unmarshal(raw, &vs); err != nil {
		panic(err)
	}
	p := mldsa.MLDSA65()
	fail := 0
	var signed []vec
	for _, v := range vs {
		pub := must(b64.DecodeString(v.Pub))
		msg := must(b64.DecodeString(v.Msg))
		sig := must(b64.DecodeString(v.Sig))
		var err error
		switch v.Alg {
		case "ML-DSA-65":
			if len(pub) != 1952 || len(sig) != 3309 {
				err = fmt.Errorf("bad length")
				break
			}
			pk, e := mldsa.NewPublicKey(p, pub)
			if e != nil {
				err = e
				break
			}
			err = mldsa.Verify(pk, msg, sig, nil)
			if v.SeedHex != "" {
				sk := must(mldsa.NewPrivateKey(p, must(hex.DecodeString(v.SeedHex))))
				if b64.EncodeToString(sk.PublicKey().Bytes()) != v.Pub {
					err = fmt.Errorf("seed->pk mismatch")
				}
				gs := must(sk.Sign(nil, msg, &mldsa.Options{}))
				signed = append(signed, vec{Alg: v.Alg, Pub: v.Pub, Msg: v.Msg, Sig: b64.EncodeToString(gs)})
			}
		case "ML-DSA-65-Ed25519":
			if len(pub) != 1984 || len(sig) != 3373 {
				err = fmt.Errorf("bad length")
				break
			}
			pk, e := mldsa.NewPublicKey(p, pub[:1952])
			if e != nil {
				err = e
				break
			}
			mp := mprime(msg)
			if e := mldsa.Verify(pk, mp, sig[:3309], &mldsa.Options{Context: label}); e != nil {
				err = e
				break
			}
			if !ed25519.Verify(ed25519.PublicKey(pub[1952:]), mp, sig[3309:]) {
				err = fmt.Errorf("ed25519 component failed")
			}
			if v.SeedHex != "" {
				seed := must(hex.DecodeString(v.SeedHex))
				sk := must(mldsa.NewPrivateKey(p, seed[:32]))
				ek := ed25519.NewKeyFromSeed(seed[32:])
				cpub := append(sk.PublicKey().Bytes(), ek.Public().(ed25519.PublicKey)...)
				if b64.EncodeToString(cpub) != v.Pub {
					err = fmt.Errorf("seed->composite pk mismatch")
				}
				ms := must(sk.Sign(nil, mp, &mldsa.Options{Context: label}))
				cs := append(ms, ed25519.Sign(ek, mp)...)
				signed = append(signed, vec{Alg: v.Alg, Pub: v.Pub, Msg: v.Msg, Sig: b64.EncodeToString(cs)})
			}
		default:
			fmt.Printf("%-20s skipped (no SLH-DSA in Go stdlib)\n", v.Alg)
			continue
		}
		// Negative: flip one message bit.
		msg[0] ^= 1
		neg := "rejects-tamper"
		if v.Alg == "ML-DSA-65" {
			pk, _ := mldsa.NewPublicKey(p, pub)
			if mldsa.Verify(pk, msg, sig, nil) == nil {
				neg = "ACCEPTED-TAMPER"
				fail++
			}
		}
		if err != nil {
			fail++
			fmt.Printf("%-20s FAIL %v\n", v.Alg, err)
		} else {
			fmt.Printf("%-20s OK (Go crypto/mldsa%s) %s\n", v.Alg, map[bool]string{true: " + crypto/ed25519", false: ""}[v.Alg != "ML-DSA-65"], neg)
		}
	}
	out, _ := json.MarshalIndent(signed, "", " ")
	os.WriteFile(os.Args[2], out, 0o644)
	if fail > 0 {
		os.Exit(1)
	}
}
