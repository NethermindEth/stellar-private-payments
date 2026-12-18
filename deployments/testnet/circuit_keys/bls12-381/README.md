# Testnet circuit keys (BLS12-381)

Groth16 keys for testnet deployments on BLS12-381. The files match `../bn254/`,
whose README describes each circuit and the witness graphs (`*.graph.bin`).

**These are development keys.** They come from a single-party setup
(`make circuits CURVE=bls12-381`), so whoever ran it could forge proofs.
`../../circuits.json` marks them `"setup": "local"`. A BLS12-381 trusted
ceremony will replace them.

Regenerate graphs with `make circuits CURVE=bls12-381 GRAPHS=1` and copy the
`*.graph.bin` files from `target/circuits-artifacts/bls12-381/`. Update the
hashes with `make circuits-lock CURVE=bls12-381`.

- Changing any `policy_tx_2_2_*` keys requires redeploying the matching on-chain verifier.
- Changing any `selectiveDisclosure_N` keys requires a web app rebuild and an
  updated pinned `vk_hash`; it does **not** require a pool contract redeploy.

**Canonical `vk_hash` values:**

| Circuit | `vk_hash` |
|---|---|
| `selectiveDisclosure_1` | `0x806ea6b271dcff7ec14c1ecb25fd8147dd0a27195d806803049ff66d5f112376` |
| `selectiveDisclosure_2` | `0x8478a33026deedab2c6e6e877cdee84cef9f8c51bf902624b13fe8c8d53f7ee2` |
| `selectiveDisclosure_3` | `0xe16a52da542d9c5844e1e5a78eba365e9cddecb3fb0ba6baf968f12e969e4d01` |
| `selectiveDisclosure_4` | `0x8155d3f0845102ad3fb97f563c99a03b35ecdc7cc3a7c42627968d86f8fb2a83` |

Each hash is `disclosure::vk_hash_hex` of the compressed arkworks verifying key.
`app/js/disclosure.js` and `docs/src/disclosure.md` pin the same values.
