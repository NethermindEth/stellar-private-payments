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

use ark_bn254::Fr as Scalar;
use zk_primitives::{Bn254, ProvingCurve, edwards};

use super::general::poseidon2_hash3;

pub type Point = edwards::Point<<Bn254 as ProvingCurve>::Embedded>;

fn mul(p: Point, k: Scalar) -> Point {
    p.checked_mul(k)
        .expect("scalar multiplication of a curve point")
}

fn mul_by_cofactor(p: Point) -> Point {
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
pub struct Note {
    pub pk: Scalar,
    pub amount: Scalar,
    pub blinding: Scalar,
    pub salt: Scalar,
}

impl Note {
    /// The subset of secrets an admin recovers by decryption. `salt` is never
    /// transmitted or encrypted, so it is intentionally excluded.
    pub fn recovered(&self) -> RecoveredNote {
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
pub struct RecoveredNote {
    pub pk: Scalar,
    pub amount: Scalar,
    pub blinding: Scalar,
}

/// The ciphertext produced for a single note: ephemeral key `R` and the three
/// masked field elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    pub r: (Scalar, Scalar), // the EC point `R`. Lowercase per Rust field naming
    pub c1: Scalar,
    pub c2: Scalar,
    pub c3: Scalar,
}

/// Derive the ephemeral scalar `r` via the chained Poseidon2 absorb (dom 0x05).
///
/// `r = H(H(H(H(pk, amount, blinding), salt, D.x), D.y, nonce), idx, 0)`.
///
/// The `salt` lane makes `r` independent of the note fields' entropy. The
/// remaining context keeps `r` bound to `(note, D, nonce, idx)`.
pub fn derive_r(note: &Note, d: (Scalar, Scalar), nonce: Scalar, idx: Scalar) -> Scalar {
    let dom = Some(Scalar::from(DOM_R));
    let h1 = poseidon2_hash3(note.pk, note.amount, note.blinding, dom);
    let h2 = poseidon2_hash3(h1, note.salt, d.0, dom);
    let h3 = poseidon2_hash3(h2, d.1, nonce, dom);
    poseidon2_hash3(h3, idx, Scalar::from(0u64), dom)
}

/// The ephemeral public key `R = r * BASE8`.
pub fn ephemeral_r(r: Scalar) -> Point {
    mul(Point::generator(), r)
}

/// The shared secret `S = r * (8 * D)`, matching the circuit's cofactor-cleared
/// ECDH. `D` is provided as untrusted coordinates.
pub fn shared_secret(r: Scalar, d: (Scalar, Scalar)) -> Point {
    mul(mul_by_cofactor(Point::new(d.0, d.1)), r)
}

/// The three keystream pads from a single width-4 Poseidon2 permutation over
/// `(S.x, S.y, 0, 0x06)`. Only the first three lanes are used; the fourth is
/// the capacity and never exposed.
pub fn keystream(s: Point) -> [Scalar; 3] {
    let perm = Bn254::poseidon2_t4(&[s.x, s.y, Scalar::from(0u64), Scalar::from(DOM_KDF)]);
    [perm[0], perm[1], perm[2]]
}

/// Encrypt a note under authority key `D`, nonce and per-note index, exactly as
/// the circuit does.
pub fn encrypt_note(note: &Note, d: (Scalar, Scalar), nonce: Scalar, idx: Scalar) -> Ciphertext {
    let r = derive_r(note, d, nonce, idx);
    let big_r = ephemeral_r(r);
    let k = keystream(shared_secret(r, d));
    Ciphertext {
        r: (big_r.x, big_r.y),
        c1: note.pk + k[0],
        c2: note.amount + k[1],
        c3: note.blinding + k[2],
    }
}

/// Admin-side decryption using the authority private scalar `d`.
///
/// The circuit computes `S = r * (8*D)`, so with `D = d * BASE8` the admin must
/// recover `S = 8d * R`. We compute it as `8 * (d * R)` to keep `d` in range.
pub fn decrypt_note(ct: &Ciphertext, d_priv: Scalar) -> RecoveredNote {
    let s = mul_by_cofactor(mul(Point::new(ct.r.0, ct.r.1), d_priv));
    let k = keystream(s);
    RecoveredNote {
        pk: ct.c1 - k[0],
        amount: ct.c2 - k[1],
        blinding: ct.c3 - k[2],
    }
}

/// The authority public key `D = d * BASE8` for a private scalar `d`.
pub fn admin_public_key(d_priv: Scalar) -> (Scalar, Scalar) {
    let d = mul(Point::generator(), d_priv);
    (d.x, d.y)
}
