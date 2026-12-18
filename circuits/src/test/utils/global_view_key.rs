//! Rust reference implementation of the Global View Key (GVK) encryption
//! scheme, mirroring `circuits/src/globalViewKey.circom`.
//!
//! Used by the circuit tests to compute known-answer values and to check the
//! admin-side decryption round-trip.
//!
//! Domain-separation tags
//!   0x05 - ephemeral scalar `r` derivation
//!   0x06 - keystream KDF

// Finite-field arithmetic cannot overflow. Adding here because of clippy warnings
#![allow(clippy::arithmetic_side_effects)]

use zk_primitives::{EmbeddedPoint, ProvingCurve};

use super::general::poseidon2_hash3;

fn mul<C: ProvingCurve>(p: EmbeddedPoint<C>, k: C::Fr) -> EmbeddedPoint<C> {
    p.checked_mul(k)
        .expect("scalar multiplication of a curve point")
}

fn mul_by_cofactor<C: ProvingCurve>(p: EmbeddedPoint<C>) -> EmbeddedPoint<C> {
    p.mul_by_cofactor()
        .expect("cofactor clearing of a curve point")
}

/// Domain separation for the `r` derivation chain.
const DOM_R: u64 = 0x05;
/// Domain separation for the keystream KDF.
const DOM_KDF: u64 = 0x06;

/// A note's plaintext secrets, plus the fresh per-note `salt` that seeds the
/// ephemeral scalar derivation (see `derive_r`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note<F> {
    pub pk: F,
    pub amount: F,
    pub blinding: F,
    pub salt: F,
}

impl<F: Copy> Note<F> {
    /// The subset of secrets an admin recovers by decryption. `salt` is never
    /// transmitted or encrypted, so it is intentionally excluded.
    pub fn recovered(&self) -> RecoveredNote<F> {
        RecoveredNote {
            pk: self.pk,
            amount: self.amount,
            blinding: self.blinding,
        }
    }
}

/// The plaintext an admin recovers from a ciphertext. Mirrors `Note` minus the
/// `salt`, which decryption cannot (and need not) recover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveredNote<F> {
    pub pk: F,
    pub amount: F,
    pub blinding: F,
}

/// The ciphertext produced for a single note: ephemeral key `R` and the three
/// masked field elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ciphertext<F> {
    pub r: (F, F), // the EC point `R`. Lowercase per Rust field naming
    pub c1: F,
    pub c2: F,
    pub c3: F,
}

/// Derive the ephemeral scalar `r` via the chained Poseidon2 absorb (dom 0x05).
///
/// `r = H(H(H(H(pk, amount, blinding), salt, D.x), D.y, nonce), idx, 0)`.
///
/// The `salt` lane makes `r` independent of the note fields' entropy. The
/// remaining context keeps `r` bound to `(note, D, nonce, idx)`.
pub fn derive_r<C: ProvingCurve>(
    note: &Note<C::Fr>,
    d: (C::Fr, C::Fr),
    nonce: C::Fr,
    idx: C::Fr,
) -> C::Fr {
    let dom = Some(C::Fr::from(DOM_R));
    let h1 = poseidon2_hash3::<C>(note.pk, note.amount, note.blinding, dom);
    let h2 = poseidon2_hash3::<C>(h1, note.salt, d.0, dom);
    let h3 = poseidon2_hash3::<C>(h2, d.1, nonce, dom);
    poseidon2_hash3::<C>(h3, idx, C::Fr::from(0u64), dom)
}

/// The ephemeral public key `R = r * G`, with `G` the embedded curve's
/// generator.
pub fn ephemeral_r<C: ProvingCurve>(r: C::Fr) -> EmbeddedPoint<C> {
    mul::<C>(EmbeddedPoint::<C>::generator(), r)
}

/// The shared secret `S = r * (8 * D)`, matching the circuit's cofactor-cleared
/// ECDH. `D` is provided as untrusted coordinates.
pub fn shared_secret<C: ProvingCurve>(r: C::Fr, d: (C::Fr, C::Fr)) -> EmbeddedPoint<C> {
    mul::<C>(mul_by_cofactor::<C>(EmbeddedPoint::<C>::new(d.0, d.1)), r)
}

/// The three keystream pads from a single width-4 Poseidon2 permutation over
/// `(S.x, S.y, 0, 0x06)`. Only the first three lanes are used; the fourth is
/// the capacity and never exposed.
pub fn keystream<C: ProvingCurve>(s: EmbeddedPoint<C>) -> [C::Fr; 3] {
    let perm = C::poseidon2_t4(&[s.x, s.y, C::Fr::from(0u64), C::Fr::from(DOM_KDF)]);
    [perm[0], perm[1], perm[2]]
}

/// Encrypt a note under authority key `D`, nonce and per-note index, exactly as
/// the circuit does.
pub fn encrypt_note<C: ProvingCurve>(
    note: &Note<C::Fr>,
    d: (C::Fr, C::Fr),
    nonce: C::Fr,
    idx: C::Fr,
) -> Ciphertext<C::Fr> {
    let r = derive_r::<C>(note, d, nonce, idx);
    let big_r = ephemeral_r::<C>(r);
    let k = keystream::<C>(shared_secret::<C>(r, d));
    Ciphertext {
        r: (big_r.x, big_r.y),
        c1: note.pk + k[0],
        c2: note.amount + k[1],
        c3: note.blinding + k[2],
    }
}

/// Admin-side decryption using the authority private scalar `d`.
///
/// The circuit computes `S = r * (8*D)`, so with `D = d * G` the admin must
/// recover `S = 8d * R`. We compute it as `8 * (d * R)` to keep `d` in range.
pub fn decrypt_note<C: ProvingCurve>(
    ct: &Ciphertext<C::Fr>,
    d_priv: C::Fr,
) -> RecoveredNote<C::Fr> {
    let s = mul_by_cofactor::<C>(mul::<C>(EmbeddedPoint::<C>::new(ct.r.0, ct.r.1), d_priv));
    let k = keystream::<C>(s);
    RecoveredNote {
        pk: ct.c1 - k[0],
        amount: ct.c2 - k[1],
        blinding: ct.c3 - k[2],
    }
}

/// The authority public key `D = d * G` for a private scalar `d`.
pub fn admin_public_key<C: ProvingCurve>(d_priv: C::Fr) -> (C::Fr, C::Fr) {
    let d = mul::<C>(EmbeddedPoint::<C>::generator(), d_priv);
    (d.x, d.y)
}
