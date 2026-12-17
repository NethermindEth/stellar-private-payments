//! The committed `keyOwnership` proving key and witness graph prove against
//! the built R1CS.

use anyhow::Result;
use stellar_private_payments::{
    prover::ProverEngine,
    types::{Field, KEY_OWNERSHIP_CIRCUIT, NotePrivateKey, NotePublicKey},
    zk::{
        crypto::derive_public_key,
        encryption::{registration_digest, registration_hash},
        flows::KeyOwnershipParams,
    },
};
use zk_primitives::ProvingCurve;

fn engine<C: ProvingCurve>() -> Result<ProverEngine> {
    let (keys, circuits) = crate::pool::artifact_dirs(C::ID);
    ProverEngine::new(
        C::ID,
        &std::fs::read(keys.join(format!("{KEY_OWNERSHIP_CIRCUIT}_proving_key.bin")))?,
        &std::fs::read(keys.join(format!("{KEY_OWNERSHIP_CIRCUIT}.graph.bin")))?,
        &std::fs::read(circuits.join(format!("{KEY_OWNERSHIP_CIRCUIT}.r1cs")))?,
    )
}

fn params<C: ProvingCurve>(
    private_key: u8,
    registration_hash: Field,
) -> Result<KeyOwnershipParams> {
    let mut note_private_key = [0u8; 32];
    note_private_key[0] = private_key;
    let note_public_key: [u8; 32] = derive_public_key(C::ID, &note_private_key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("public key is not 32 bytes"))?;
    Ok(KeyOwnershipParams {
        note_private_key: NotePrivateKey(note_private_key),
        note_public_key: NotePublicKey(note_public_key),
        registration_hash,
        curve: C::ID,
    })
}

fn committed_artifacts_prove_key_ownership<C: ProvingCurve>() -> Result<()> {
    let engine = engine::<C>()?;
    let digest = registration_digest("Privacy Pool Key Registration [v1]");
    // [0xff; 32] is above r, so the hash is reduced as on-chain.
    for (private_key, hash) in [
        (1, registration_hash(C::ID, &digest)),
        (7, registration_hash(C::ID, &[0xff; 32])),
    ] {
        let proof = engine.prove_key_ownership(params::<C>(private_key, hash)?)?;
        assert_eq!(proof.len(), engine.curve().proof_bytes());
    }
    Ok(())
}

fn a_public_key_of_another_private_key_is_refused<C: ProvingCurve>() -> Result<()> {
    let mut params = params::<C>(7, Field::ONE)?;
    params.note_public_key = self::params::<C>(8, Field::ONE)?.note_public_key;

    assert!(engine::<C>()?.prove_key_ownership(params).is_err());
    Ok(())
}

zk_primitives::for_each_selected_curve!(
    committed_artifacts_prove_key_ownership,
    a_public_key_of_another_private_key_is_refused,
);
