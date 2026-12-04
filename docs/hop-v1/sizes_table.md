
Remeasured after hop digests moved from lowercase hex to unpadded base64url SHA-256.
`v1 X-CAAR-Hop line` is `hot_line_bytes` from `sizes_v1.json` (header name included).
The v0 column is `x_caar_hop_bytes` from `sizes_v0.json`, the staged v0 baseline.
`HOP-V1-SUMMARY.pdf` is the staged summary from before that digest change; this table is the current measurement.

| Issuer | Subject | Depth | v0 `X-CAAR-Hop` | v1 `X-CAAR-Hop` line (warm) | ≤ 8 KB line | v1 warm total ≤ 16 KB | v1 presentation, cold | Cold carrier | Cold total ≤ 16 KB |
|---|---|---:|---:|---:|:-:|:-:|---:|---|:-:|
| Ed25519 | Ed25519 | 1 | 1531 | 552 | yes | yes | 835 | header | yes |
| Ed25519 | Ed25519 | 2 | 3144 | 621 | yes | yes | 2463 | header | yes |
| Ed25519 | Ed25519 | 4 | 6371 | 621 | yes | yes | 5882 | header | yes |
| Ed25519 | ML-DSA-65 | 1 | 10771 | 4883 | yes | yes | 4283 | header | yes |
| Ed25519 | ML-DSA-65 | 2 | 21624 | 4953 | yes | yes | 15135 | preflight | n/a (body) |
| Ed25519 | ML-DSA-65 | 4 | 43331 | 4953 | yes | yes | 36999 | preflight | n/a (body) |
| Ed25519 | Hybrid | 1 | 10964 | 4980 | yes | yes | 4351 | header | yes |
| Ed25519 | Hybrid | 2 | 22011 | 5049 | yes | yes | 15399 | preflight | n/a (body) |
| Ed25519 | Hybrid | 4 | 44104 | 5049 | yes | yes | 37658 | preflight | n/a (body) |
| Ed25519 | SLH-128s | 1 | 15463 | 10957 | **no** | yes | 880 | header | yes |
| Ed25519 | SLH-128s | 2 | 31008 | 11026 | **no** | yes | 16427 | preflight | n/a (body) |
| Ed25519 | SLH-128s | 4 | 62099 | 11026 | **no** | yes | 47683 | preflight | n/a (body) |
| Hybrid | Ed25519 | 1 | 7448 | 552 | yes | yes | 6752 | header | yes |
| Hybrid | Ed25519 | 2 | 14979 | 621 | yes | yes | 14298 | preflight | n/a (body) |
| Hybrid | Ed25519 | 4 | 30040 | 621 | yes | yes | 29551 | preflight | n/a (body) |
| Hybrid | ML-DSA-65 | 1 | 16688 | 4883 | yes | yes | 10200 | preflight | n/a (body) |
| Hybrid | ML-DSA-65 | 2 | 33459 | 4953 | yes | yes | 26970 | preflight | n/a (body) |
| Hybrid | ML-DSA-65 | 4 | 67000 | 4953 | yes | yes | 60668 | preflight | n/a (body) |
| Hybrid | Hybrid | 1 | 16882 | 4980 | yes | yes | 10268 | preflight | n/a (body) |
| Hybrid | Hybrid | 2 | 33846 | 5049 | yes | yes | 27234 | preflight | n/a (body) |
| Hybrid | Hybrid | 4 | 67774 | 5049 | yes | yes | 61327 | preflight | n/a (body) |
| Hybrid | SLH-128s | 1 | 21380 | 10957 | **no** | yes | 6798 | preflight | n/a (body) |
| Hybrid | SLH-128s | 2 | 42843 | 11026 | **no** | yes | 28262 | preflight | n/a (body) |
| Hybrid | SLH-128s | 4 | 85768 | 11026 | **no** | yes | 71352 | preflight | n/a (body) |
