# shellcheck shell=bash disable=SC2034
# Tree levels the circuits' component main parameters set. A change here needs the same change
# there, new keys, and redeployed verifiers.
# Commitment tree: circuits/src/policy_tx_2_2*.circom and selectiveDisclosure_*.circom.
CIRCUIT_POOL_LEVELS=20
# Allowlist: circuits/src/policy_tx_2_2_A*.circom.
CIRCUIT_ASP_LEVELS=10
