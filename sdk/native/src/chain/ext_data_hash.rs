use crate::types::{Curve, ExtData, Field};
use anyhow::Result;
use sha3::{Digest, Keccak256};
use std::convert::TryInto;
use stellar_xdr::{Limits, ScAddress, ScMap, ScMapEntry, ScSymbol, ScVal, WriteXdr};

use crate::chain::conversions::i128_to_i256_scval;

// please refer to hash_ext_data in contracts/pool-core/src/ext_data.rs
//
// `pool` and `token` mirror the on-chain domain binding and must name the
// pool being called and its configured token, or the pool recomputes a
// different hash and `transact` fails with `WrongExtHash`. The hash is
// reduced into `curve`'s scalar field.
pub(crate) fn hash_ext_data_offchain(
    curve: Curve,
    ext: &ExtData,
    pool: &str,
    token: &str,
) -> Result<[u8; 32]> {
    // 1. Prepare ScVal entries
    // Soroban structs serialize to XDR Maps sorted alphabetically by key
    let mut entries: Vec<(&str, ScVal)> = vec![
        (
            "encrypted_output0",
            ScVal::Bytes(ext.encrypted_output0.clone().try_into()?),
        ),
        (
            "encrypted_output1",
            ScVal::Bytes(ext.encrypted_output1.clone().try_into()?),
        ),
        ("ext_amount", i128_to_i256_scval(ext.ext_amount.into())),
        ("pool", ScVal::Address(pool.parse::<ScAddress>()?)),
        (
            "recipient",
            ScVal::Address(ext.recipient.parse::<ScAddress>()?),
        ),
        ("token", ScVal::Address(token.parse::<ScAddress>()?)),
    ];

    // 2. Sort by key alphabetically
    entries.sort_by(|a, b| a.0.cmp(b.0));

    let mut map_entries: Vec<ScMapEntry> = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        let sym: stellar_xdr::StringM<32> = k.try_into()?;
        map_entries.push(ScMapEntry {
            key: ScVal::Symbol(ScSymbol(sym)),
            val: v,
        });
    }
    let sc_map = ScMap(map_entries.try_into()?);

    let sc_val = ScVal::Map(Some(sc_map));

    // 3. Serialize to XDR
    let payload = sc_val.to_xdr(Limits::none())?;

    // 4. Keccak256 Hash
    let mut hasher = Keccak256::new();
    hasher.update(&payload);
    let digest = hasher.finalize();

    // 5. Reduce modulo the scalar field order, as the contract does.
    let mut digest_le: [u8; 32] = digest.into();
    digest_le.reverse();
    Ok(Field::from_le_bytes_mod_order(digest_le, curve).to_be_bytes())
}
