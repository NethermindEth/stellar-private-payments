//! Registration with the public key registry: the inputs built where the keys
//! are stored, and the proofs the registry takes.

use crate::{
    Error,
    state::SqliteStorage,
    storage::map_private_keys,
    types::{Curve, EncryptionPublicKey},
    zk::{
        encryption::{registration_digest, registration_hash, registration_message},
        flows::KeyOwnershipParams,
    },
};
use serde::{Deserialize, Serialize};

/// Which keys to register, and with which registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationRequest {
    pub user_address: String,
    pub kdf_domain: String,
    pub curve: Curve,
    pub public_key_registry: String,
}

/// Everything a registration needs except the owner's signature and the
/// proof itself, built where the keys are stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationInputs {
    /// Message the owner signs (SEP-53).
    pub message: String,
    /// The encryption public key to register.
    pub encryption_key: EncryptionPublicKey,
    pub key_ownership: KeyOwnershipParams,
}

/// The registry's `KeyOwnershipProof`.
#[derive(Debug, Clone)]
pub struct RegistrationProof {
    /// Uncompressed `keyOwnership` proof.
    pub note_key_proof: Vec<u8>,
    pub owner_signature: [u8; 64],
}

/// Builds the registration inputs from the keys stored for
/// `req.user_address` under `req.kdf_domain` and `req.curve`.
pub fn build_registration_inputs(
    storage: &SqliteStorage,
    req: &RegistrationRequest,
) -> Result<RegistrationInputs, Error> {
    let keys = map_private_keys(storage, &req.user_address, &req.kdf_domain, req.curve)?;
    let note_key = keys.note_keypair.public;
    let encryption_key = keys.encryption_keypair.public.clone();
    let message = registration_message(
        &req.public_key_registry,
        &req.user_address,
        &note_key,
        &encryption_key,
    );
    let digest = registration_digest(&message);

    Ok(RegistrationInputs {
        key_ownership: KeyOwnershipParams {
            note_private_key: keys.note_keypair.private,
            note_public_key: note_key,
            registration_hash: registration_hash(req.curve, &digest),
            curve: req.curve,
        },
        message,
        encryption_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        types::KeyDerivationSignature,
        zk::encryption::{derive_encryption_and_note_keypairs, derive_membership_blinding},
    };
    use zk_primitives::ProvingCurve;

    const OWNER: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
    const REGISTRY: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";
    const KDF_DOMAIN: &str = "tests";

    fn request(curve: Curve) -> RegistrationRequest {
        RegistrationRequest {
            user_address: OWNER.to_string(),
            kdf_domain: KDF_DOMAIN.to_string(),
            curve,
            public_key_registry: REGISTRY.to_string(),
        }
    }

    fn inputs_are_built_from_the_stored_keys<C: ProvingCurve>() {
        let mut storage = SqliteStorage::connect_in_memory().expect("storage");
        let signature = KeyDerivationSignature(vec![9; 64]);
        let (note, encryption) =
            derive_encryption_and_note_keypairs(C::ID, signature.clone()).expect("derive keys");
        let blinding = derive_membership_blinding(C::ID, &signature, "test").expect("blinding");
        storage
            .save_encryption_and_note_keypairs(
                OWNER,
                KDF_DOMAIN,
                C::ID,
                &note,
                &encryption,
                &blinding,
            )
            .expect("save keys");

        let inputs = build_registration_inputs(&storage, &request(C::ID)).expect("inputs");

        assert_eq!(inputs.key_ownership.note_public_key.0, note.public.0);
        assert_eq!(inputs.key_ownership.note_private_key.0, note.private.0);
        assert_eq!(
            inputs.message,
            registration_message(REGISTRY, OWNER, &note.public, &inputs.encryption_key)
        );
        assert_eq!(inputs.encryption_key.0, encryption.public.0);
        let digest = registration_digest(&inputs.message);
        assert_eq!(
            inputs.key_ownership.registration_hash,
            registration_hash(C::ID, &digest)
        );
    }

    #[test]
    fn inputs_need_stored_keys() {
        let storage = SqliteStorage::connect_in_memory().expect("storage");

        let result = build_registration_inputs(&storage, &request(Curve::default()));

        assert!(matches!(result, Err(Error::PrivacyKeysNotFound { .. })));
    }

    zk_primitives::for_each_curve!(inputs_are_built_from_the_stored_keys);
}
