# Testnet circuit keys (BLS12-381)

This directory contains the Groth16 key material for testnet deployments on
BLS12-381. It holds the same stems and files as `../bn254/`; see its README for
what each circuit is for, and for the witness graphs (`*.graph.bin`).

**These are development keys.** Every key pair comes from a local, single-party
setup run by `make circuits CURVE=bls12-381`, so whoever ran it could forge
proofs. `../../circuits.json` marks each stem with `"setup": "local"`. They are
replaced by the keys of a BLS12-381 trusted ceremony before anything relies on
them.

Regenerate graphs with `make circuits CURVE=bls12-381 GRAPHS=1` and copy the
`*.graph.bin` files from `target/circuits-artifacts/bls12-381/`; update the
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

Each hash is `disclosure::vk_hash_hex` over the compressed arkworks verifying-key
bytes, as for BN254. The same values are pinned in `app/js/disclosure.js` and
`docs/src/disclosure.md`.
