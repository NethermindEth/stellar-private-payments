//! Poseidon2 hash functions for Soroban contracts

use crate::constants::{bn254_round_constants_t2, bn254_round_constants_t3, scalar_modulus};
use contract_types::Curve;
use soroban_sdk::{Bytes, Env, Symbol, U256, Vec, symbol_short, vec};

/// Field name the host's Poseidon2 permutation takes for `curve`.
fn host_field(curve: Curve) -> Symbol {
    match curve {
        Curve::Bn254 => symbol_short!("BN254"),
    }
}

fn round_constants_t2(env: &Env, curve: Curve) -> Vec<Vec<U256>> {
    match curve {
        Curve::Bn254 => bn254_round_constants_t2(env),
    }
}

fn round_constants_t3(env: &Env, curve: Curve) -> Vec<Vec<U256>> {
    match curve {
        Curve::Bn254 => bn254_round_constants_t3(env),
    }
}

/// Poseidon2 compression of two field elements of `curve`.
///
/// # Panics
/// Panics if an input is not below `curve`'s scalar modulus.
// SAFETY: The Soroban SDK's poseidon2_permutation function is guaranteed to return exactly 't'
// elements. Therefore, out.get(0) is statically guaranteed to succeed.
#[allow(clippy::unwrap_used)]
pub fn poseidon2_compress(env: &Env, curve: Curve, left: U256, right: U256) -> U256 {
    let modulus = scalar_modulus(env, curve);
    if left >= modulus || right >= modulus {
        panic!("Hash inputs must be below the scalar modulus");
    }

    let out = env.crypto_hazmat().poseidon2_permutation(
        &vec![env, left.clone(), right.clone()],
        host_field(curve),
        2,
        5,
        8,
        56,
        &vec![env, U256::from_u32(env, 1u32), U256::from_u32(env, 2u32)],
        &round_constants_t2(env, curve),
    );

    // Feed-forward of the first lane only: the output is truncated to it.
    let compressed = out.get(0).unwrap().add(&left);
    if compressed >= modulus {
        compressed.rem_euclid(&modulus)
    } else {
        compressed
    }
}

/// Poseidon2 hash of two field elements of `curve` and a domain separation
/// tag (0 when `None`).
///
/// # Panics
/// Panics if an input is not below `curve`'s scalar modulus.
// SAFETY: The Soroban SDK's poseidon2_permutation function is guaranteed to return exactly 't'
// elements. Therefore, out.get(0) is statically guaranteed to succeed.
#[allow(clippy::unwrap_used)]
pub fn poseidon2_hash2(env: &Env, curve: Curve, a: U256, b: U256, sep: Option<U256>) -> U256 {
    let modulus = scalar_modulus(env, curve);
    let sep = sep.unwrap_or_else(|| U256::from_u32(env, 0u32));
    if a >= modulus || b >= modulus || sep >= modulus {
        panic!("Hash inputs must be below the scalar modulus");
    }

    let out = env.crypto_hazmat().poseidon2_permutation(
        &vec![env, a, b, sep],
        host_field(curve),
        3,
        5,
        8,
        56,
        &vec![
            env,
            U256::from_u32(env, 1u32),
            U256::from_u32(env, 1u32),
            U256::from_u32(env, 2u32),
        ],
        &round_constants_t3(env, curve),
    );

    out.get(0).unwrap()
}

/// BN254 zero hash of every Merkle tree level, lowest level first.
///
/// The leaf-level value is the Poseidon2 hash of "XLM" encoded as ASCII. More
/// specifically, t=4, r=3, domain_sep=0, poseidon2(88, 76, 77) =
/// poseidon2("XLM"). Each level above it is the Poseidon2 compression of the
/// level below with itself, so the last element is the root of an empty tree of
/// 32 levels.
const BN254_ZERO_HASHES: [[u8; 32]; ZERO_HASH_LEVELS as usize] = [
    [
        37, 48, 34, 136, 219, 153, 53, 3, 68, 151, 65, 131, 206, 49, 13, 99, 181, 58, 187, 158,
        240, 248, 87, 87, 83, 238, 211, 110, 1, 24, 249, 206,
    ], // 0
    [
        33, 244, 234, 36, 146, 173, 224, 6, 168, 238, 127, 183, 100, 6, 10, 149, 164, 238, 245,
        202, 147, 30, 3, 123, 205, 240, 95, 194, 128, 103, 208, 8,
    ], // 1
    [
        14, 191, 180, 210, 240, 91, 182, 164, 115, 201, 191, 247, 37, 134, 254, 200, 6, 241, 172,
        35, 112, 21, 197, 112, 215, 199, 130, 73, 207, 125, 119, 64,
    ], // 2
    [
        6, 104, 130, 165, 218, 177, 134, 212, 214, 63, 166, 96, 15, 158, 163, 213, 205, 254, 242,
        162, 129, 28, 137, 115, 17, 40, 167, 41, 215, 232, 184, 151,
    ], // 3
    [
        6, 93, 179, 20, 141, 141, 165, 50, 155, 234, 236, 80, 66, 120, 92, 105, 242, 206, 7, 9,
        226, 109, 70, 139, 218, 30, 37, 92, 89, 155, 86, 134,
    ], // 4
    [
        25, 146, 111, 170, 35, 176, 115, 125, 70, 127, 148, 118, 240, 248, 75, 41, 104, 255, 102,
        102, 225, 106, 35, 228, 212, 72, 152, 248, 132, 80, 71, 100,
    ], // 5
    [
        40, 124, 72, 90, 114, 204, 200, 212, 216, 6, 146, 217, 126, 182, 44, 22, 73, 83, 160, 66,
        39, 145, 246, 175, 98, 20, 169, 167, 173, 34, 121, 192,
    ], // 6
    [
        31, 114, 158, 16, 62, 125, 65, 95, 114, 141, 201, 69, 227, 182, 226, 196, 10, 192, 203, 54,
        158, 83, 43, 165, 10, 86, 151, 144, 205, 222, 42, 204,
    ], // 7
    [
        24, 135, 231, 31, 146, 33, 127, 254, 134, 98, 14, 110, 165, 167, 26, 211, 82, 31, 173, 228,
        200, 50, 3, 255, 163, 232, 56, 254, 61, 110, 114, 3,
    ], // 8
    [
        41, 90, 167, 142, 86, 199, 160, 154, 134, 79, 47, 65, 117, 16, 0, 149, 243, 231, 185, 239,
        42, 145, 26, 248, 124, 176, 243, 247, 238, 242, 119, 0,
    ], // 9
    [
        5, 23, 3, 42, 121, 107, 3, 64, 220, 95, 157, 242, 139, 31, 211, 32, 218, 186, 36, 213, 164,
        83, 53, 161, 55, 22, 115, 0, 238, 54, 136, 40,
    ], // 10
    [
        21, 250, 223, 73, 71, 210, 164, 12, 123, 67, 158, 131, 234, 60, 151, 159, 247, 37, 170,
        209, 28, 71, 170, 175, 137, 42, 171, 65, 61, 178, 220, 221,
    ], // 11
    [
        0, 172, 183, 35, 107, 109, 135, 244, 135, 91, 59, 157, 23, 32, 169, 224, 104, 44, 112, 228,
        188, 109, 84, 237, 246, 31, 170, 43, 201, 56, 65, 214,
    ], // 12
    [
        9, 131, 109, 217, 5, 77, 86, 10, 230, 14, 166, 168, 3, 52, 4, 179, 228, 3, 9, 246, 238, 77,
        23, 10, 203, 146, 230, 102, 126, 134, 199, 117,
    ], // 13
    [
        33, 152, 148, 107, 23, 249, 186, 3, 93, 126, 231, 40, 116, 28, 165, 244, 229, 135, 92, 182,
        175, 178, 150, 132, 166, 245, 249, 168, 47, 238, 196, 130,
    ], // 14
    [
        21, 212, 177, 104, 48, 96, 77, 190, 11, 50, 18, 227, 31, 149, 116, 120, 124, 21, 176, 245,
        78, 94, 36, 176, 128, 104, 126, 122, 110, 246, 212, 85,
    ], // 15
    [
        45, 7, 247, 62, 4, 207, 10, 83, 128, 55, 186, 7, 86, 22, 81, 172, 151, 155, 176, 14, 23, 5,
        199, 93, 220, 149, 22, 236, 75, 138, 106, 118,
    ], // 16
    [
        2, 248, 115, 26, 234, 40, 154, 107, 64, 16, 0, 72, 126, 140, 105, 37, 201, 34, 64, 126,
        236, 165, 143, 46, 24, 204, 138, 217, 182, 197, 209, 63,
    ], // 17
    [
        10, 48, 5, 60, 23, 135, 199, 151, 130, 230, 11, 200, 216, 37, 233, 227, 35, 200, 169, 2,
        249, 58, 165, 146, 60, 36, 209, 125, 22, 219, 146, 92,
    ], // 18
    [
        14, 163, 5, 141, 153, 88, 186, 95, 228, 65, 251, 215, 157, 201, 104, 244, 73, 33, 93, 222,
        230, 97, 70, 22, 26, 252, 243, 76, 52, 191, 164, 144,
    ], // 19
    [
        39, 185, 147, 126, 71, 166, 89, 131, 173, 80, 165, 183, 246, 185, 207, 5, 66, 201, 26, 141,
        250, 23, 20, 206, 248, 144, 19, 67, 138, 6, 249, 183,
    ], // 20
    [
        45, 52, 123, 228, 229, 71, 197, 131, 124, 27, 33, 114, 50, 38, 40, 160, 196, 141, 102, 129,
        147, 25, 103, 145, 179, 16, 103, 75, 4, 83, 192, 57,
    ], // 21
    [
        3, 242, 70, 27, 53, 184, 146, 252, 140, 88, 151, 6, 40, 61, 16, 131, 244, 210, 214, 107,
        228, 249, 126, 70, 26, 186, 242, 240, 111, 137, 207, 253,
    ], // 22
    [
        37, 155, 143, 160, 8, 44, 246, 6, 111, 0, 90, 10, 73, 0, 103, 18, 254, 29, 207, 239, 106,
        152, 214, 143, 122, 180, 69, 248, 138, 219, 97, 167,
    ], // 23
    [
        25, 128, 165, 247, 234, 192, 157, 170, 199, 178, 210, 23, 155, 161, 217, 112, 251, 63, 2,
        19, 221, 144, 97, 49, 40, 245, 213, 88, 99, 216, 68, 20,
    ], // 24
    [
        28, 252, 217, 74, 171, 194, 60, 172, 212, 204, 171, 34, 232, 125, 35, 3, 32, 13, 9, 176,
        48, 66, 178, 4, 127, 3, 210, 224, 222, 245, 126, 133,
    ], // 25
    [
        16, 43, 220, 129, 172, 191, 140, 82, 211, 88, 113, 162, 31, 242, 117, 22, 221, 190, 110,
        49, 239, 81, 116, 12, 73, 189, 46, 226, 177, 152, 12, 33,
    ], // 26
    [
        47, 173, 132, 243, 136, 162, 99, 231, 20, 199, 179, 159, 176, 221, 36, 190, 97, 88, 185,
        226, 20, 128, 170, 58, 96, 119, 135, 7, 136, 159, 118, 173,
    ], // 27
    [
        42, 206, 148, 45, 48, 190, 203, 54, 159, 28, 253, 2, 91, 83, 148, 214, 238, 76, 151, 245,
        89, 48, 4, 138, 24, 251, 80, 17, 40, 200, 119, 119,
    ], // 28
    [
        9, 48, 254, 204, 191, 118, 42, 107, 35, 154, 206, 226, 195, 105, 222, 154, 49, 189, 62, 35,
        44, 144, 198, 74, 241, 65, 148, 92, 28, 65, 84, 99,
    ], // 29
    [
        26, 89, 226, 186, 85, 241, 232, 41, 188, 162, 198, 49, 106, 156, 205, 8, 1, 125, 46, 155,
        245, 50, 148, 44, 38, 216, 35, 101, 202, 96, 75, 88,
    ], // 30
    [
        26, 142, 132, 12, 132, 226, 251, 82, 18, 214, 31, 9, 173, 95, 145, 214, 167, 10, 131, 7,
        78, 148, 39, 114, 239, 116, 180, 45, 18, 161, 31, 80,
    ], // 31
    [
        19, 75, 80, 223, 2, 226, 204, 185, 139, 89, 175, 44, 44, 85, 215, 164, 31, 241, 2, 104, 23,
        48, 196, 43, 163, 100, 219, 255, 18, 113, 207, 98,
    ], // 32
];

/// Number of levels the compiled zero hash tables cover.
pub const ZERO_HASH_LEVELS: u32 = 33;

fn zero_hashes(curve: Curve) -> &'static [[u8; 32]; ZERO_HASH_LEVELS as usize] {
    match curve {
        Curve::Bn254 => &BN254_ZERO_HASHES,
    }
}

/// Returns `curve`'s zero hash at `level`, or `None` at or above
/// [`ZERO_HASH_LEVELS`].
pub fn zero_hash(env: &Env, curve: Curve, level: u32) -> Option<U256> {
    let bytes = zero_hashes(curve).get(usize::try_from(level).ok()?)?;
    Some(U256::from_be_bytes(env, &Bytes::from_array(env, bytes)))
}

/// Returns `curve`'s zero hash for each level of a Merkle tree, lowest level
/// first.
///
/// Prefer [`zero_hash`] when a single level is needed; this allocates the whole
/// table.
pub fn get_zeroes(env: &Env, curve: Curve) -> Vec<U256> {
    let mut zeroes = Vec::new(env);
    for bytes in zero_hashes(curve) {
        zeroes.push_back(U256::from_be_bytes(env, &Bytes::from_array(env, bytes)));
    }
    zeroes
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn zero_hash_matches_get_zeroes_at_every_level() {
        let env = Env::default();
        let zeroes = get_zeroes(&env, Curve::Bn254);

        for level in 0..ZERO_HASH_LEVELS {
            assert_eq!(zero_hash(&env, Curve::Bn254, level), zeroes.get(level));
        }
    }

    /// The table's own construction rule, checked against the hash function
    /// rather than against another reader of the same constants.
    #[test]
    fn each_zero_hash_is_the_level_below_compressed_with_itself() {
        let env = Env::default();

        for level in 1..ZERO_HASH_LEVELS {
            let below = zero_hash(&env, Curve::Bn254, level.saturating_sub(1))
                .unwrap_or_else(|| panic!("expected a zero hash below level {level}"));
            let derived = poseidon2_compress(&env, Curve::Bn254, below.clone(), below);

            assert_eq!(
                zero_hash(&env, Curve::Bn254, level),
                Some(derived),
                "level {level}"
            );
        }
    }

    #[test]
    fn zero_hash_is_none_above_the_table() {
        let env = Env::default();

        assert_eq!(zero_hash(&env, Curve::Bn254, ZERO_HASH_LEVELS), None);
    }
}
