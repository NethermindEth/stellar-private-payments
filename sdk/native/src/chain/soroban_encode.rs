//! Off-chain Soroban `ScVal` encoding for pool contract calls.

use crate::{
    registration::RegistrationProof,
    types::{Curve, EdwardsPoint, ExtData, Field, GlobalViewKeyCiphertext},
};
use anyhow::{Result, anyhow};
use stellar_xdr::{self as xdr, ScAddress, ScMap, ScMapEntry, ScSymbol, ScVal};

use crate::chain::conversions::{bytes_to_scval, field_to_scval_u256, i128_to_i256_scval};

/// Stellar base fee (stroops) used as the classic component before resource
/// fees.
pub const BASE_FEE: u32 = 100;

fn map_entry(key: &str, val: ScVal) -> Result<ScMapEntry> {
    let sym: xdr::StringM<32> = key.try_into().map_err(|_| anyhow!("invalid map key"))?;
    Ok(ScMapEntry {
        key: ScVal::Symbol(ScSymbol(sym)),
        val,
    })
}

fn sorted_map(entries: Vec<ScMapEntry>) -> Result<ScVal> {
    let mut entries = entries;
    entries.sort_by(|a, b| {
        let ScVal::Symbol(ka) = &a.key else {
            return std::cmp::Ordering::Equal;
        };
        let ScVal::Symbol(kb) = &b.key else {
            return std::cmp::Ordering::Equal;
        };
        ka.to_string().cmp(&kb.to_string())
    });
    Ok(ScVal::Map(Some(ScMap(entries.try_into()?))))
}

/// Encodes an uncompressed Groth16 proof over `curve` (`A || B || C`) as a
/// contract `Groth16Proof` map.
pub fn groth16_proof_to_scval(curve: Curve, proof_uncompressed: &[u8]) -> Result<ScVal> {
    if proof_uncompressed.len() != curve.proof_bytes() {
        return Err(anyhow!(
            "proof_uncompressed must be {} bytes on {curve}, got {}",
            curve.proof_bytes(),
            proof_uncompressed.len()
        ));
    }
    let (a, rest) = proof_uncompressed.split_at(curve.g1_bytes());
    let (b, c) = rest.split_at(curve.g2_bytes());
    sorted_map(vec![
        map_entry("a", bytes_to_scval(a)?)?,
        map_entry("b", bytes_to_scval(b)?)?,
        map_entry("c", bytes_to_scval(c)?)?,
    ])
}

/// Encodes pool `Proof` public inputs + embedded proof for `transact`.
#[allow(clippy::too_many_arguments)]
pub fn pool_proof_to_scval(
    curve: Curve,
    proof_uncompressed: &[u8],
    root: Field,
    input_nullifiers: &[Field],
    output_commitment0: Field,
    output_commitment1: Field,
    public_amount: Field,
    ext_data_hash_be: [u8; 32],
    asp_membership_root: Field,
    asp_non_membership_root: Field,
) -> Result<ScVal> {
    let nullifiers = xdr::ScVec::try_from(
        input_nullifiers
            .iter()
            .copied()
            .map(field_to_scval_u256)
            .collect::<Vec<_>>(),
    )?;

    sorted_map(vec![
        map_entry(
            "asp_membership_root",
            field_to_scval_u256(asp_membership_root),
        )?,
        map_entry(
            "asp_non_membership_root",
            field_to_scval_u256(asp_non_membership_root),
        )?,
        map_entry("ext_data_hash", bytes_to_scval(ext_data_hash_be)?)?,
        map_entry("input_nullifiers", ScVal::Vec(Some(nullifiers)))?,
        map_entry(
            "output_commitment0",
            field_to_scval_u256(output_commitment0),
        )?,
        map_entry(
            "output_commitment1",
            field_to_scval_u256(output_commitment1),
        )?,
        map_entry("proof", groth16_proof_to_scval(curve, proof_uncompressed)?)?,
        map_entry("public_amount", field_to_scval_u256(public_amount))?,
        map_entry("root", field_to_scval_u256(root))?,
    ])
}

fn edwards_point_to_scval(point: &EdwardsPoint) -> Result<ScVal> {
    sorted_map(vec![
        map_entry("x", field_to_scval_u256(point.x))?,
        map_entry("y", field_to_scval_u256(point.y))?,
    ])
}

fn global_view_key_ciphertext_to_scval(ct: &GlobalViewKeyCiphertext) -> Result<ScVal> {
    sorted_map(vec![
        map_entry("c1", field_to_scval_u256(ct.c1))?,
        map_entry("c2", field_to_scval_u256(ct.c2))?,
        map_entry("c3", field_to_scval_u256(ct.c3))?,
        map_entry("r", edwards_point_to_scval(&ct.r)?)?,
    ])
}

fn gvk_ciphertext_vec_to_scval(ciphertexts: &[GlobalViewKeyCiphertext]) -> Result<ScVal> {
    let entries = ciphertexts
        .iter()
        .map(global_view_key_ciphertext_to_scval)
        .collect::<Result<Vec<_>>>()?;
    Ok(ScVal::Vec(Some(xdr::ScVec::try_from(entries)?)))
}

/// Encodes `pool-gvk::Proof` public inputs + embedded proof for `transact`.
#[allow(clippy::too_many_arguments)]
pub fn pool_gvk_proof_to_scval(
    curve: Curve,
    proof_uncompressed: &[u8],
    root: Field,
    input_nullifiers: &[Field],
    output_commitment0: Field,
    output_commitment1: Field,
    public_amount: Field,
    ext_data_hash_be: [u8; 32],
    asp_membership_root: Field,
    asp_non_membership_root: Field,
    output_gvk_ciphertexts: &[GlobalViewKeyCiphertext; 2],
    input_gvk_ciphertexts: &[GlobalViewKeyCiphertext],
) -> Result<ScVal> {
    let nullifiers = xdr::ScVec::try_from(
        input_nullifiers
            .iter()
            .copied()
            .map(field_to_scval_u256)
            .collect::<Vec<_>>(),
    )?;

    sorted_map(vec![
        map_entry(
            "asp_membership_root",
            field_to_scval_u256(asp_membership_root),
        )?,
        map_entry(
            "asp_non_membership_root",
            field_to_scval_u256(asp_non_membership_root),
        )?,
        map_entry("ext_data_hash", bytes_to_scval(ext_data_hash_be)?)?,
        map_entry(
            "input_gvk_ciphertexts",
            gvk_ciphertext_vec_to_scval(input_gvk_ciphertexts)?,
        )?,
        map_entry("input_nullifiers", ScVal::Vec(Some(nullifiers)))?,
        map_entry(
            "output_commitment0",
            field_to_scval_u256(output_commitment0),
        )?,
        map_entry(
            "output_commitment1",
            field_to_scval_u256(output_commitment1),
        )?,
        map_entry(
            "output_gvk_ciphertexts",
            gvk_ciphertext_vec_to_scval(output_gvk_ciphertexts)?,
        )?,
        map_entry("proof", groth16_proof_to_scval(curve, proof_uncompressed)?)?,
        map_entry("public_amount", field_to_scval_u256(public_amount))?,
        map_entry("root", field_to_scval_u256(root))?,
    ])
}

/// Encodes pool `ExtData` for `transact`.
pub fn pool_ext_data_to_scval(ext: &ExtData) -> Result<ScVal> {
    sorted_map(vec![
        map_entry("encrypted_output0", bytes_to_scval(&ext.encrypted_output0)?)?,
        map_entry("encrypted_output1", bytes_to_scval(&ext.encrypted_output1)?)?,
        map_entry("ext_amount", i128_to_i256_scval(ext.ext_amount.into()))?,
        map_entry(
            "recipient",
            ScVal::Address(ext.recipient.parse::<ScAddress>()?),
        )?,
    ])
}

/// Encodes the registry's `KeyOwnershipProof`, proved over `curve`, for
/// `register`.
pub fn registration_proof_to_scval(curve: Curve, proof: &RegistrationProof) -> Result<ScVal> {
    sorted_map(vec![
        map_entry(
            "note_key_proof",
            groth16_proof_to_scval(curve, &proof.note_key_proof)?,
        )?,
        map_entry("owner_signature", bytes_to_scval(proof.owner_signature)?)?,
    ])
}

/// Encodes a public-key registration `Account` for `register`.
pub fn register_account_to_scval(
    owner: &str,
    encryption_key: &[u8],
    note_key: [u8; 32],
) -> Result<ScVal> {
    sorted_map(vec![
        map_entry("encryption_key", bytes_to_scval(encryption_key)?)?,
        map_entry("note_key", bytes_to_scval(note_key)?)?,
        map_entry("owner", ScVal::Address(owner.parse::<ScAddress>()?))?,
    ])
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::chain::{
        conversions::scval_to_address_string, ext_data_hash::hash_ext_data_offchain,
    };
    use contract_types::Groth16Proof;
    use pool::{ExtData as PoolExtData, Proof, hash_ext_data};
    use pool_gvk::{Proof as PoolGvkProof, gvk::GvkCiphertext};
    use public_key_registry::{Account, KeyOwnershipProof};
    use soroban_sdk::{Address, Bytes, BytesN, Env, I256, U256 as SorobanU256, Vec, xdr::ToXdr};

    const TEST_ACCOUNT: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
    use crate::types::{EdwardsPoint, ExtAmount, GlobalViewKeyCiphertext, U256};
    use stellar_xdr::{Limits, ReadXdr, WriteXdr};
    use zk_primitives::ProvingCurve;

    fn contract_curve<C: ProvingCurve>() -> contract_types::Curve {
        match C::ID {
            Curve::Bn254 => contract_types::Curve::Bn254,
            Curve::Bls12_381 => contract_types::Curve::Bls12_381,
        }
    }

    fn scval_xdr(sc: &ScVal) -> std::vec::Vec<u8> {
        WriteXdr::to_xdr(sc, Limits::none()).expect("scval xdr")
    }

    fn soroban_xdr_to_vec(bytes: soroban_sdk::Bytes) -> std::vec::Vec<u8> {
        bytes.to_alloc_vec()
    }

    fn soroban_bytes32(bytes: &soroban_sdk::Bytes) -> [u8; 32] {
        bytes.to_alloc_vec().try_into().expect("32 bytes")
    }

    /// Registers a Stellar asset contract just to obtain a registered contract
    /// `Address` to stand in for a pool or token.
    fn register_dummy_contract(env: &Env) -> Address {
        let admin = <Address as soroban_sdk::testutils::Address>::generate(env);
        env.register_stellar_asset_contract_v2(admin).address()
    }

    /// Converts a Soroban `Address` to the strkey string form
    /// `hash_ext_data_offchain` expects, via the same conversion the
    /// RPC-fetched-state path uses.
    fn address_to_string(env: &Env, addr: &Address) -> String {
        let bytes = addr.to_xdr(env).to_alloc_vec();
        let scval = ScVal::from_xdr(bytes, Limits::none()).expect("valid address xdr");
        scval_to_address_string(&scval).expect("address string")
    }

    /// A proof whose points are distinct, sized for `curve`.
    fn mk_mock_groth16_proof(env: &Env, curve: Curve) -> Groth16Proof {
        let point = |len: usize, tag: u8| {
            let bytes = (0..len)
                .map(|i| u8::try_from(i % 251).expect("below 251") ^ tag)
                .collect::<std::vec::Vec<u8>>();
            Bytes::from_slice(env, &bytes)
        };
        Groth16Proof {
            a: point(curve.g1_bytes(), 1),
            b: point(curve.g2_bytes(), 2),
            c: point(curve.g1_bytes(), 3),
        }
    }

    fn proof_uncompressed_from_contract(proof: &Groth16Proof) -> std::vec::Vec<u8> {
        let mut out = std::vec::Vec::new();
        out.extend(proof.a.iter());
        out.extend(proof.b.iter());
        out.extend(proof.c.iter());
        out
    }

    fn field_from_u32(v: u32) -> Field {
        Field(U256::from(v))
    }

    fn map_symbol_keys(sc: &ScVal) -> std::vec::Vec<String> {
        let ScVal::Map(Some(map)) = sc else {
            panic!("expected map");
        };
        map.iter()
            .map(|entry| {
                let ScVal::Symbol(sym) = &entry.key else {
                    panic!("expected symbol key");
                };
                sym.to_string()
            })
            .collect::<std::vec::Vec<_>>()
    }

    fn groth16_proof_encoding_matches_contracttype_xdr<C: ProvingCurve>() {
        let env = Env::default();
        let on_chain = mk_mock_groth16_proof(&env, C::ID);
        let uncompressed = proof_uncompressed_from_contract(&on_chain);
        assert_eq!(uncompressed.len(), C::ID.proof_bytes());
        let expected = on_chain.to_xdr(&env);
        let ours = scval_xdr(&groth16_proof_to_scval(C::ID, &uncompressed).expect("encode"));
        assert_eq!(ours, soroban_xdr_to_vec(expected));
    }

    fn proof_of_the_wrong_length_is_refused<C: ProvingCurve>() {
        let size = C::ID.proof_bytes();
        let other = Curve::ALL
            .into_iter()
            .find(|curve| *curve != C::ID)
            .expect("two curves")
            .proof_bytes();
        for len in [0, size.saturating_sub(1), size.saturating_add(1), other] {
            let err = groth16_proof_to_scval(C::ID, &vec![0u8; len]).expect_err("wrong length");
            assert_eq!(
                err.to_string(),
                format!(
                    "proof_uncompressed must be {size} bytes on {}, got {len}",
                    C::ID
                )
            );
        }
    }

    #[test]
    fn pool_ext_data_encoding_matches_contracttype_xdr() {
        let env = Env::default();
        let recipient = Address::from_str(&env, TEST_ACCOUNT);
        let on_chain = PoolExtData {
            recipient: recipient.clone(),
            ext_amount: I256::from_i32(&env, -42),
            encrypted_output0: Bytes::from_slice(&env, &[1, 2, 3]),
            encrypted_output1: Bytes::from_slice(&env, &[4, 5]),
        };
        let expected = on_chain.to_xdr(&env);

        let app = ExtData {
            recipient: TEST_ACCOUNT.to_string(),
            ext_amount: ExtAmount::from(-42),
            encrypted_output0: vec![1, 2, 3],
            encrypted_output1: vec![4, 5],
        };
        let ours = scval_xdr(&pool_ext_data_to_scval(&app).expect("encode"));
        assert_eq!(ours, soroban_xdr_to_vec(expected));
    }

    /// `hash_ext_data_offchain` must compute the same 32-byte value the
    /// on-chain `hash_ext_data` does. Its payload no longer matches
    /// `pool_ext_data_to_scval`'s wire encoding, since the hash also covers
    /// `pool`/`token`, which `ExtData` does not carry.
    fn hash_ext_data_offchain_matches_on_chain_hash_ext_data<C: ProvingCurve>() {
        let env = Env::default();
        let pool_address = register_dummy_contract(&env);
        let token_address = register_dummy_contract(&env);
        let pool_str = address_to_string(&env, &pool_address);
        let token_str = address_to_string(&env, &token_address);
        let recipient = Address::from_str(&env, TEST_ACCOUNT);

        let on_chain_ext = PoolExtData {
            recipient,
            ext_amount: I256::from_i32(&env, -42),
            encrypted_output0: Bytes::from_slice(&env, &[1, 2, 3]),
            encrypted_output1: Bytes::from_slice(&env, &[4, 5]),
        };
        // Run inside the pool's contract frame, as `internal_transact` does,
        // so `env.current_contract_address()` resolves to `pool_address`.
        let on_chain_hash = env.as_contract(&pool_address, || {
            hash_ext_data(&env, contract_curve::<C>(), &on_chain_ext, &token_address)
        });

        let app = ExtData {
            recipient: TEST_ACCOUNT.to_string(),
            ext_amount: ExtAmount::from(-42),
            encrypted_output0: vec![1, 2, 3],
            encrypted_output1: vec![4, 5],
        };
        let off_chain_hash =
            hash_ext_data_offchain(C::ID, &app, &pool_str, &token_str).expect("offchain hash");

        assert_eq!(
            on_chain_hash.to_array(),
            off_chain_hash,
            "on-chain hash_ext_data and offchain hash_ext_data_offchain must agree byte-for-byte"
        );
    }

    /// Same equivalence for a second `pool`/`token` pair, pinning that
    /// neither side ignores the domain binding.
    fn hash_ext_data_offchain_matches_on_chain_hash_ext_data_for_second_domain<C: ProvingCurve>() {
        let env = Env::default();
        let pool_address = register_dummy_contract(&env);
        let token_address = register_dummy_contract(&env);
        let pool_str = address_to_string(&env, &pool_address);
        let token_str = address_to_string(&env, &token_address);
        let recipient = Address::from_str(&env, TEST_ACCOUNT);

        let on_chain_ext = PoolExtData {
            recipient,
            ext_amount: I256::from_i32(&env, 0),
            encrypted_output0: Bytes::from_slice(&env, &[9, 8, 7]),
            encrypted_output1: Bytes::new(&env),
        };
        let on_chain_hash = env.as_contract(&pool_address, || {
            hash_ext_data(&env, contract_curve::<C>(), &on_chain_ext, &token_address)
        });

        let app = ExtData {
            recipient: TEST_ACCOUNT.to_string(),
            ext_amount: ExtAmount::from(0),
            encrypted_output0: vec![9, 8, 7],
            encrypted_output1: vec![],
        };
        let off_chain_hash =
            hash_ext_data_offchain(C::ID, &app, &pool_str, &token_str).expect("offchain hash");

        assert_eq!(on_chain_hash.to_array(), off_chain_hash);
    }

    #[test]
    fn account_encoding_matches_contracttype_xdr() {
        let env = Env::default();
        let owner = Address::from_str(&env, TEST_ACCOUNT);
        let encryption_key = Bytes::from_array(&env, &[0xEE; 64]);
        let note_key = Bytes::from_array(&env, &[0xAB; 32]);
        let on_chain = Account {
            owner: owner.clone(),
            encryption_key: encryption_key.clone(),
            note_key: note_key.clone(),
        };
        let expected = on_chain.to_xdr(&env);

        let ours = scval_xdr(
            &register_account_to_scval(
                TEST_ACCOUNT,
                &encryption_key.to_alloc_vec(),
                soroban_bytes32(&note_key),
            )
            .expect("encode"),
        );
        assert_eq!(ours, soroban_xdr_to_vec(expected));
    }

    fn registration_proof_encoding_matches_contracttype_xdr<C: ProvingCurve>() {
        let env = Env::default();
        let note_key_proof = mk_mock_groth16_proof(&env, C::ID);
        let on_chain = KeyOwnershipProof {
            note_key_proof: note_key_proof.clone(),
            owner_signature: BytesN::from_array(&env, &[0x03; 64]),
        };
        let expected = on_chain.to_xdr(&env);

        let ours = scval_xdr(
            &registration_proof_to_scval(
                C::ID,
                &RegistrationProof {
                    note_key_proof: proof_uncompressed_from_contract(&note_key_proof),
                    owner_signature: [0x03; 64],
                },
            )
            .expect("encode"),
        );
        assert_eq!(ours, soroban_xdr_to_vec(expected));
    }

    fn pool_proof_encoding_matches_contracttype_xdr<C: ProvingCurve>() {
        let env = Env::default();
        let mut nullifiers = Vec::new(&env);
        nullifiers.push_back(SorobanU256::from_u32(&env, 0xAA));
        nullifiers.push_back(SorobanU256::from_u32(&env, 0xBB));

        let proof = mk_mock_groth16_proof(&env, C::ID);
        let proof_uncompressed = proof_uncompressed_from_contract(&proof);
        let on_chain = Proof {
            proof,
            root: SorobanU256::from_u32(&env, 0x01),
            input_nullifiers: nullifiers,
            output_commitment0: SorobanU256::from_u32(&env, 0x02),
            output_commitment1: SorobanU256::from_u32(&env, 0x03),
            public_amount: SorobanU256::from_u32(&env, 0x04),
            ext_data_hash: BytesN::from_array(&env, &[0xCD; 32]),
            asp_membership_root: SorobanU256::from_u32(&env, 0x05),
            asp_non_membership_root: SorobanU256::from_u32(&env, 0x06),
        };
        let expected = on_chain.to_xdr(&env);
        let ours = scval_xdr(
            &pool_proof_to_scval(
                C::ID,
                &proof_uncompressed,
                field_from_u32(1),
                &[field_from_u32(0xAA), field_from_u32(0xBB)],
                field_from_u32(2),
                field_from_u32(3),
                field_from_u32(4),
                [0xCD; 32],
                field_from_u32(5),
                field_from_u32(6),
            )
            .expect("encode"),
        );
        assert_eq!(ours, soroban_xdr_to_vec(expected));
    }

    fn pool_proof_map_keys_are_sorted<C: ProvingCurve>() {
        let proof_uncompressed = vec![0u8; C::ID.proof_bytes()];
        let sc = pool_proof_to_scval(
            C::ID,
            &proof_uncompressed,
            Field::ZERO,
            &[Field::ZERO, Field::ZERO],
            Field::ZERO,
            Field::ZERO,
            Field::ZERO,
            [0u8; 32],
            Field::ZERO,
            Field::ZERO,
        )
        .expect("encode");
        let keys = map_symbol_keys(&sc);
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }

    fn mk_gvk_ciphertext_sdk(x: u32, y: u32, c1: u32, c2: u32, c3: u32) -> GlobalViewKeyCiphertext {
        GlobalViewKeyCiphertext {
            r: EdwardsPoint {
                x: field_from_u32(x),
                y: field_from_u32(y),
            },
            c1: field_from_u32(c1),
            c2: field_from_u32(c2),
            c3: field_from_u32(c3),
        }
    }

    fn mk_gvk_ciphertext_contract(
        env: &Env,
        x: u32,
        y: u32,
        c1: u32,
        c2: u32,
        c3: u32,
    ) -> GvkCiphertext {
        GvkCiphertext {
            r: pool_gvk::gvk::EdwardsPoint {
                x: SorobanU256::from_u32(env, x),
                y: SorobanU256::from_u32(env, y),
            },
            c1: SorobanU256::from_u32(env, c1),
            c2: SorobanU256::from_u32(env, c2),
            c3: SorobanU256::from_u32(env, c3),
        }
    }

    fn pool_gvk_proof_encoding_matches_contracttype_xdr<C: ProvingCurve>() {
        let env = Env::default();
        let mut nullifiers = Vec::new(&env);
        nullifiers.push_back(SorobanU256::from_u32(&env, 0xAA));
        nullifiers.push_back(SorobanU256::from_u32(&env, 0xBB));

        let proof = mk_mock_groth16_proof(&env, C::ID);
        let proof_uncompressed = proof_uncompressed_from_contract(&proof);

        let mut output_gvk_ciphertexts = Vec::new(&env);
        output_gvk_ciphertexts.push_back(mk_gvk_ciphertext_contract(&env, 20, 21, 22, 23, 24));
        output_gvk_ciphertexts.push_back(mk_gvk_ciphertext_contract(&env, 30, 31, 32, 33, 34));

        let mut input_gvk_ciphertexts = Vec::new(&env);
        input_gvk_ciphertexts.push_back(mk_gvk_ciphertext_contract(&env, 10, 11, 12, 13, 14));

        let on_chain = PoolGvkProof {
            proof,
            root: SorobanU256::from_u32(&env, 0x01),
            input_nullifiers: nullifiers,
            output_commitment0: SorobanU256::from_u32(&env, 0x02),
            output_commitment1: SorobanU256::from_u32(&env, 0x03),
            public_amount: SorobanU256::from_u32(&env, 0x04),
            ext_data_hash: BytesN::from_array(&env, &[0xCD; 32]),
            asp_membership_root: SorobanU256::from_u32(&env, 0x05),
            asp_non_membership_root: SorobanU256::from_u32(&env, 0x06),
            output_gvk_ciphertexts,
            input_gvk_ciphertexts,
        };
        let expected = on_chain.to_xdr(&env);

        let output_sdk = [
            mk_gvk_ciphertext_sdk(20, 21, 22, 23, 24),
            mk_gvk_ciphertext_sdk(30, 31, 32, 33, 34),
        ];
        let input_sdk = vec![mk_gvk_ciphertext_sdk(10, 11, 12, 13, 14)];

        let ours = scval_xdr(
            &pool_gvk_proof_to_scval(
                C::ID,
                &proof_uncompressed,
                field_from_u32(1),
                &[field_from_u32(0xAA), field_from_u32(0xBB)],
                field_from_u32(2),
                field_from_u32(3),
                field_from_u32(4),
                [0xCD; 32],
                field_from_u32(5),
                field_from_u32(6),
                &output_sdk,
                &input_sdk,
            )
            .expect("encode"),
        );
        assert_eq!(ours, soroban_xdr_to_vec(expected));
    }

    zk_primitives::for_each_curve!(
        groth16_proof_encoding_matches_contracttype_xdr,
        proof_of_the_wrong_length_is_refused,
        hash_ext_data_offchain_matches_on_chain_hash_ext_data,
        hash_ext_data_offchain_matches_on_chain_hash_ext_data_for_second_domain,
        registration_proof_encoding_matches_contracttype_xdr,
        pool_proof_encoding_matches_contracttype_xdr,
        pool_proof_map_keys_are_sorted,
        pool_gvk_proof_encoding_matches_contracttype_xdr,
    );
}
