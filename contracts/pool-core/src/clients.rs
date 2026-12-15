//! Client traits for the contracts a pool calls, and a check of their code.
//!
//! `#[contractclient]` generates a caller-side struct and exports nothing, so
//! these are safe to share (see the crate docs for what is not).

use contract_types::{Curve, Groth16Error, Groth16Proof};
use soroban_sdk::{Address, BytesN, Env, Executable, U256, Vec, contractclient};

/// Reports whether `contract` runs the Wasm whose hash is `wasm_hash`.
///
/// This holds only at the time of the call. An executable reference resolves
/// to the Wasm it points at now, so a contract deployed as one passes until
/// its owner points it at other code, and passes again once the owner points
/// it back. A tree must therefore never be an executable reference, which a
/// contract cannot tell from the Wasm itself.
pub fn runs_wasm(contract: &Address, wasm_hash: &BytesN<32>) -> bool {
    matches!(contract.executable(), Some(Executable::Wasm(hash)) if &hash == wasm_hash)
}

#[contractclient(name = "ASPMembershipClient")]
pub trait ASPMembershipInterface {
    fn get_curve(env: Env) -> Result<Curve, soroban_sdk::Error>;
    fn get_root(env: Env) -> Result<U256, soroban_sdk::Error>;
    fn is_known_root(env: Env, root: U256) -> Result<bool, soroban_sdk::Error>;
}

#[contractclient(name = "ASPNonMembershipClient")]
pub trait ASPNonMembershipInterface {
    fn get_curve(env: Env) -> Result<Curve, soroban_sdk::Error>;
    fn get_root(env: Env) -> Result<U256, soroban_sdk::Error>;
}

#[contractclient(name = "CircomGroth16VerifierClient")]
pub trait CircomGroth16VerifierInterface {
    fn get_curve(env: Env) -> Curve;
    fn verify(
        env: Env,
        proof: Groth16Proof,
        public_inputs: Vec<U256>,
    ) -> Result<bool, Groth16Error>;
}

/// Reports whether `verifier` verifies proofs over `curve`. A contract without
/// a `get_curve` view does not.
pub fn verifier_on(env: &Env, verifier: &Address, curve: Curve) -> bool {
    matches!(
        CircomGroth16VerifierClient::new(env, verifier).try_get_curve(),
        Ok(Ok(c)) if c == curve
    )
}

/// Reports whether the ASP Membership tree `tree` hashes over `curve`.
pub fn asp_membership_on(env: &Env, tree: &Address, curve: Curve) -> bool {
    matches!(ASPMembershipClient::new(env, tree).try_get_curve(), Ok(Ok(c)) if c == curve)
}

/// Reports whether the ASP Non-Membership tree `tree` hashes over `curve`.
pub fn asp_non_membership_on(env: &Env, tree: &Address, curve: Curve) -> bool {
    matches!(ASPNonMembershipClient::new(env, tree).try_get_curve(), Ok(Ok(c)) if c == curve)
}
