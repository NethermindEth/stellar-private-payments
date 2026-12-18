//! Circuits GVK reference must stay bit-identical to the SDK off-chain copy.

use circuits::test::utils::{
    circom_tester::CircomCurve,
    global_view_key::{Note, admin_public_key, encrypt_note},
};
use stellar_private_payments::{
    types::{EdwardsPoint, Field, U256},
    zk::{
        gvk::GvkNote,
        serialization::{field_to_scalar, scalar_to_field},
    },
};

fn field(value: u64) -> Field {
    Field(U256::from(value))
}

fn gvk_encrypt_matches_circuit_reference<C: CircomCurve>() {
    let d_priv = C::Fr::from(987_654_321u64);
    let d = admin_public_key::<C>(d_priv);
    // codeql[rust/hard-coded-cryptographic-value]
    let nonce = C::Fr::from(42u64);
    let idx = C::Fr::from(0u64);

    let ref_note = Note {
        pk: C::Fr::from(0xABCDu64),
        amount: C::Fr::from(1_000_000u64),
        blinding: C::Fr::from(0xDEAD_BEEFu64),
        salt: C::Fr::from(0xCAFE_F00Du64),
    };
    let ref_ct = encrypt_note::<C>(&ref_note, d, nonce, idx);

    let sdk_note = GvkNote {
        pk: field(0xABCD),
        amount: field(1_000_000),
        blinding: field(0xDEAD_BEEF),
        salt: field(0xCAFE_F00D),
    };
    let admin =
        EdwardsPoint::from_priv_scalar(C::ID, &scalar_to_field(&d_priv)).expect("valid admin key");
    let sdk_ct = sdk_note
        .encrypt(C::ID, &admin, &field(42), 0)
        .expect("sdk encrypt");

    let scalar = |f| field_to_scalar::<C::Fr>(f).expect("in range");
    assert_eq!(scalar(&sdk_ct.r.x), ref_ct.r.0, "R.x diverged");
    assert_eq!(scalar(&sdk_ct.r.y), ref_ct.r.1, "R.y diverged");
    assert_eq!(scalar(&sdk_ct.c1), ref_ct.c1, "c1 diverged");
    assert_eq!(scalar(&sdk_ct.c2), ref_ct.c2, "c2 diverged");
    assert_eq!(scalar(&sdk_ct.c3), ref_ct.c3, "c3 diverged");
}

zk_primitives::for_each_curve!(gvk_encrypt_matches_circuit_reference);
