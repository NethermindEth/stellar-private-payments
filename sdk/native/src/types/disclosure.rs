use super::{Curve, Field, U256};
use anyhow::{Result, anyhow};
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeSeq};

/// Current selective-disclosure receipt version.
pub const DISCLOSURE_RECEIPT_VERSION: u32 = 1;

/// Initial selective-disclosure circuit entry point.
pub const SELECTIVE_DISCLOSURE_1_CIRCUIT: &str = "selectiveDisclosure_1";

/// Merkle tree depth expected by `selectiveDisclosure_1`.
pub const SELECTIVE_DISCLOSURE_1_LEVELS: u32 = 20;

/// Number of notes disclosed by `selectiveDisclosure_1`.
pub const SELECTIVE_DISCLOSURE_1_N_NOTES: u32 = 1;

/// Two-note selective-disclosure circuit entry point.
pub const SELECTIVE_DISCLOSURE_2_CIRCUIT: &str = "selectiveDisclosure_2";

/// Merkle tree depth expected by `selectiveDisclosure_2`.
pub const SELECTIVE_DISCLOSURE_2_LEVELS: u32 = 20;

/// Number of notes disclosed by `selectiveDisclosure_2`.
pub const SELECTIVE_DISCLOSURE_2_N_NOTES: u32 = 2;

/// Three-note selective-disclosure circuit entry point.
pub const SELECTIVE_DISCLOSURE_3_CIRCUIT: &str = "selectiveDisclosure_3";

/// Merkle tree depth expected by `selectiveDisclosure_3`.
pub const SELECTIVE_DISCLOSURE_3_LEVELS: u32 = 20;

/// Number of notes disclosed by `selectiveDisclosure_3`.
pub const SELECTIVE_DISCLOSURE_3_N_NOTES: u32 = 3;

/// Four-note selective-disclosure circuit entry point.
pub const SELECTIVE_DISCLOSURE_4_CIRCUIT: &str = "selectiveDisclosure_4";

/// Merkle tree depth expected by `selectiveDisclosure_4`.
pub const SELECTIVE_DISCLOSURE_4_LEVELS: u32 = 20;

/// Number of notes disclosed by `selectiveDisclosure_4`.
pub const SELECTIVE_DISCLOSURE_4_N_NOTES: u32 = 4;

/// Portable receipt proving ownership of one or more disclosed notes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisclosureReceipt {
    /// Receipt schema version.
    pub version: u32,
    /// Circuit metadata and verifying-key binding.
    pub circuit: DisclosureCircuitMetadata,
    /// Pool, authority, and protocol context bound into `ext_context_hash`.
    pub context: DisclosureContext,
    /// Named public inputs for the selective disclosure circuit.
    pub public_inputs: DisclosurePublicInputs,
    /// Compressed Groth16 proof encoded as `0x`-prefixed lowercase hex.
    pub proof_compressed_hex: String,
    /// Issuance timestamp string. Informational only. Neither the proof nor the
    /// context hash binds it.
    pub issued_at: String,
}

impl DisclosureReceipt {
    /// Validates schema-level invariants before verification.
    /// This does not perform Groth16 verification or root-history checks.
    pub fn validate(&self) -> Result<()> {
        if self.version != DISCLOSURE_RECEIPT_VERSION {
            return Err(anyhow!("Unsupported disclosure receipt version"));
        }
        self.circuit.validate()?;
        self.context.validate()?;
        self.public_inputs.validate(self.circuit.n_notes)?;
        self.proof_compressed_bytes()?;

        if self.issued_at.is_empty() {
            return Err(anyhow!("issued_at cannot be empty"));
        }

        Ok(())
    }

    /// Decodes the compressed Groth16 proof bytes carried by this receipt.
    ///
    /// # Returns
    /// Returns the compressed proof encoded in `proof_compressed_hex`.
    ///
    /// # Errors
    /// Returns an error if the proof is not canonical `0x`-prefixed lowercase
    /// hex or is not a compressed proof on the receipt's curve.
    pub fn proof_compressed_bytes(&self) -> Result<Vec<u8>> {
        parse_0x_hex_exact(
            "proof_compressed_hex",
            &self.proof_compressed_hex,
            self.circuit.curve.compressed_proof_bytes(),
        )
    }
}

/// Circuit identity and verifying-key binding carried by a receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisclosureCircuitMetadata {
    /// Circuit entry-point name, e.g. `selectiveDisclosure_1`.
    pub name: String,
    /// Curve the circuit and its proof are over.
    pub curve: Curve,
    /// Pool Merkle tree depth expected by the circuit.
    pub levels: u32,
    /// Number of note disclosures represented by this circuit instance.
    pub n_notes: u32,
    /// Hash of the verifying key encoded as `0x`-prefixed lowercase 32-byte
    /// hex.
    pub vk_hash: String,
}

impl DisclosureCircuitMetadata {
    /// Validates metadata fields that are independent of any concrete registry.
    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty() {
            return Err(anyhow!("Circuit name cannot be empty"));
        }
        if self.levels == 0 {
            return Err(anyhow!("Circuit levels cannot be zero"));
        }
        if self.n_notes == 0 {
            return Err(anyhow!("Circuit n_notes cannot be zero"));
        }
        parse_0x_hex_exact("vk_hash", &self.vk_hash, 32)?;
        Ok(())
    }
}

/// Receipt context that is hashed into `ext_context_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisclosureContext {
    /// Network name from the active deployment configuration.
    pub network: String,
    /// Pool contract address.
    pub pool_address: String,
    /// Human-readable authority label.
    pub authority_label: String,
    /// Authority identity payload encoded as `0x`-prefixed lowercase hex.
    pub authority_identity_payload_hex: String,
    /// Purpose string shown to the user and bound into the receipt context.
    pub purpose: String,
    /// Optional anti-replay nonce encoded as a field element.
    pub context_nonce: Field,
}

impl DisclosureContext {
    /// Validates context metadata before recomputing the context hash.
    pub fn validate(&self) -> Result<()> {
        if self.network.is_empty() {
            return Err(anyhow!("Network cannot be empty"));
        }
        if self.pool_address.is_empty() {
            return Err(anyhow!("pool_address cannot be empty"));
        }
        if self.authority_label.is_empty() {
            return Err(anyhow!("authority_label cannot be empty"));
        }
        parse_0x_hex(
            "authority_identity_payload_hex",
            &self.authority_identity_payload_hex,
        )?;
        if self.purpose.is_empty() {
            return Err(anyhow!("Purpose cannot be empty"));
        }
        Ok(())
    }
}

/// Public inputs exposed by `selectiveDisclosure_N`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisclosurePublicInputs {
    /// Merkle roots proven by the receipt.
    pub roots: Vec<Field>,
    /// Disclosed note commitments proven under `roots`.
    pub note_commitments: Vec<Field>,
    /// Hash of pool, authority, purpose, and nonce context.
    pub ext_context_hash: Field,
    /// Nullifiers computed in-circuit for each disclosed note.
    pub nullifiers: Vec<Field>,
    /// Disclosed amounts for each note, serialized as decimal strings so the
    /// receipt is human-readable while still representing field elements.
    #[serde(
        serialize_with = "serialize_amounts",
        deserialize_with = "deserialize_amounts"
    )]
    pub amounts: Vec<Field>,
}

fn serialize_amounts<S: Serializer>(
    amounts: &[Field],
    serializer: S,
) -> core::result::Result<S::Ok, S::Error> {
    let mut seq = serializer.serialize_seq(Some(amounts.len()))?;
    for amount in amounts {
        seq.serialize_element(&amount.0.to_string())?;
    }
    seq.end()
}

fn deserialize_amounts<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> core::result::Result<Vec<Field>, D::Error> {
    let strings = Vec::<String>::deserialize(deserializer)?;
    strings
        .into_iter()
        .map(|s| {
            let v = U256::from_dec_str(&s).map_err(serde::de::Error::custom)?;
            Field::try_from_u256(v).map_err(serde::de::Error::custom)
        })
        .collect()
}

/// Returns the first value that appears more than once, if any.
pub(crate) fn first_duplicate(values: &[Field]) -> Option<Field> {
    let mut seen = std::collections::HashSet::with_capacity(values.len());
    values.iter().copied().find(|value| !seen.insert(*value))
}

impl DisclosurePublicInputs {
    /// Validates public-input shape against the circuit's note count.
    pub fn validate(&self, n_notes: u32) -> Result<()> {
        let n_notes = usize::try_from(n_notes).map_err(|_| anyhow!("n_notes out of range"))?;
        if self.roots.len() != n_notes {
            return Err(anyhow!("Roots length does not match n_notes"));
        }
        if self.note_commitments.len() != n_notes {
            return Err(anyhow!("note_commitments length does not match n_notes"));
        }
        if self.nullifiers.len() != n_notes {
            return Err(anyhow!("nullifiers length does not match n_notes"));
        }
        if self.amounts.len() != n_notes {
            return Err(anyhow!("amounts length does not match n_notes"));
        }

        // Reject duplicate commitments in the disclosed note slots.
        if let Some(duplicate) = first_duplicate(&self.note_commitments) {
            return Err(anyhow!(
                "duplicate note commitment in disclosure: {duplicate}"
            ));
        }
        // Distinct notes have distinct nullifiers, even when commitments
        // repeat.
        if let Some(duplicate) = first_duplicate(&self.nullifiers) {
            return Err(anyhow!("duplicate nullifier in disclosure: {duplicate}"));
        }

        Ok(())
    }
}

/// Verification status returned.
///
/// # Security semantics
/// A receipt's cryptographic and contextual validity is confirmed when
/// `proof_verified && context_verified && known_root_status` are all `true`.
/// The `nullifiers_unspent` flag is separate: a valid receipt may disclose
/// previously spent notes (e.g., to prove a past payment). The fields are
/// kept separate so callers can enforce their specific business logic (e.g.,
/// requiring unspent notes) while diagnosing exactly why validation failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisclosureVerificationReport {
    /// Whether the Groth16 proof verified against the receipt public inputs.
    pub proof_verified: bool,
    /// Whether the receipt context recomputed to the public `ext_context_hash`.
    pub context_verified: bool,
    /// Status of the known-root freshness check.
    pub known_root_status: bool,
    /// Status of the spent-nullifier check. `true` means none of the disclosed
    /// nullifiers have been spent on-chain.
    pub nullifiers_unspent: bool,
    /// Indices (0-based) of disclosed nullifiers that have already been spent
    /// on-chain. Empty when `nullifiers_unspent` is `true` or the check could
    /// not complete.
    pub spent_nullifier_indices: Vec<u32>,
}

impl DisclosureVerificationReport {
    /// Returns `true` when the proof, context, and root freshness checks all
    /// pass. This confirms the mathematical validity of the disclosure.
    pub fn is_cryptographically_valid(&self) -> bool {
        self.proof_verified && self.context_verified && self.known_root_status
    }

    /// Returns `true` only when the disclosure is cryptographically valid
    /// *and* all disclosed notes are currently unspent.
    pub fn is_valid_and_unspent(&self) -> bool {
        self.is_cryptographically_valid() && self.nullifiers_unspent
    }
}
/// Parses a strict `0x`-prefixed lowercase hex string.
///
/// The receipt format uses this for proof bytes, verifying-key hashes, and
/// context payloads so JSON parsing fails before any verifier logic runs.
/// Uppercase hex and missing prefixes are rejected to keep receipts canonical.
///
/// # Arguments
/// * `name` - Field name used in validation error messages.
/// * `value` - Hex string to parse. It must start with `0x`, use lowercase hex
///   digits, and contain at least one byte.
///
/// # Returns
/// Returns the decoded bytes when the string is canonical.
fn parse_0x_hex(name: &str, value: &str) -> Result<Vec<u8>> {
    let Some(hex_value) = value.strip_prefix("0x") else {
        return Err(anyhow!("{name}: expected 0x prefix"));
    };
    if hex_value.is_empty() {
        return Err(anyhow!("{name}: hex payload cannot be empty"));
    }
    if !hex_value.len().is_multiple_of(2) {
        return Err(anyhow!("{name}: hex payload must have even length"));
    }
    if hex_value.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(anyhow!("{name}: expected lowercase hex"));
    }

    hex::decode(hex_value).map_err(|e| anyhow!("{name}: invalid hex: {e}"))
}

/// Parses a strict hex string and checks the decoded byte length.
///
/// # Arguments
/// * `name` - Field name used in validation error messages.
/// * `value` - Hex string to parse.
/// * `expected_bytes` - Required decoded byte length.
///
/// # Returns
/// Returns the decoded bytes when the string is canonical and has the expected
/// length.
fn parse_0x_hex_exact(name: &str, value: &str, expected_bytes: usize) -> Result<Vec<u8>> {
    let bytes = parse_0x_hex(name, value)?;
    if bytes.len() != expected_bytes {
        return Err(anyhow!(
            "{name}: expected {} bytes, got {}",
            expected_bytes,
            bytes.len()
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(value: u64) -> Field {
        Field(crate::types::U256::from(value))
    }

    fn valid_receipt() -> DisclosureReceipt {
        DisclosureReceipt {
            version: DISCLOSURE_RECEIPT_VERSION,
            circuit: DisclosureCircuitMetadata {
                name: SELECTIVE_DISCLOSURE_1_CIRCUIT.to_string(),
                curve: Curve::Bn254,
                levels: SELECTIVE_DISCLOSURE_1_LEVELS,
                n_notes: SELECTIVE_DISCLOSURE_1_N_NOTES,
                vk_hash: format!("0x{}", "11".repeat(32)),
            },
            context: DisclosureContext {
                network: "testnet".to_string(),
                pool_address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    .to_string(),
                authority_label: "Authority XYZ".to_string(),
                authority_identity_payload_hex: "0x617574686f72697479".to_string(),
                purpose: "kyc-review".to_string(),
                context_nonce: field(7),
            },
            public_inputs: DisclosurePublicInputs {
                roots: vec![field(1)],
                note_commitments: vec![field(2)],
                ext_context_hash: field(3),
                nullifiers: vec![field(4)],
                amounts: vec![field(5)],
            },
            proof_compressed_hex: format!(
                "0x{}",
                "aa".repeat(Curve::Bn254.compressed_proof_bytes())
            ),
            issued_at: "2026-05-19T14:00:00Z".to_string(),
        }
    }

    #[test]
    fn receipt_round_trips_and_validates() -> Result<()> {
        let receipt = valid_receipt();
        let json = serde_json::to_string(&receipt)?;
        let parsed: DisclosureReceipt = serde_json::from_str(&json)?;

        assert_eq!(parsed, receipt);
        parsed.validate()?;

        Ok(())
    }

    #[test]
    fn receipt_amounts_serialize_as_decimal_strings() -> Result<()> {
        let receipt = valid_receipt();
        let json = serde_json::to_string(&receipt)?;

        assert!(
            json.contains(r#""amounts":["5"]"#),
            "amounts should be serialized as decimal strings, got: {json}"
        );

        // Also verify deserializing decimal amounts works.
        let parsed: DisclosureReceipt = serde_json::from_str(&json)?;
        assert_eq!(parsed.public_inputs.amounts, receipt.public_inputs.amounts);

        Ok(())
    }

    #[test]
    fn receipt_rejects_unknown_fields() {
        let json = r#"{
            "version": 1,
            "unexpected": true,
            "circuit": {"name": "selectiveDisclosure_1", "levels": 20, "nNotes": 1, "vkHash": "0x1111111111111111111111111111111111111111111111111111111111111111"},
            "context": {"network": "testnet", "poolAddress": "CAAA", "authorityLabel": "A", "authorityIdentityPayloadHex": "0x61", "purpose": "p", "contextNonce": "0x0000000000000000000000000000000000000000000000000000000000000000"},
            "publicInputs": {"roots": [], "noteCommitments": [], "extContextHash": "0x0000000000000000000000000000000000000000000000000000000000000000"},
            "proofCompressedHex": "0x",
            "issuedAt": "now"
        }"#;

        assert!(serde_json::from_str::<DisclosureReceipt>(json).is_err());
    }

    #[test]
    fn validate_rejects_unsupported_version() {
        let mut receipt = valid_receipt();
        receipt.version = 2;

        assert!(receipt.validate().is_err());
    }

    /// The proof is sized by the receipt's curve, so a BN254-sized proof
    /// labelled BLS12-381 is refused.
    #[test]
    fn validate_sizes_the_proof_by_the_curve() -> Result<()> {
        for curve in Curve::ALL {
            let mut receipt = valid_receipt();
            receipt.circuit.curve = curve;
            receipt.proof_compressed_hex =
                format!("0x{}", "aa".repeat(curve.compressed_proof_bytes()));
            receipt.validate()?;
            assert_eq!(
                receipt.proof_compressed_bytes()?.len(),
                curve.compressed_proof_bytes()
            );
        }

        let mut receipt = valid_receipt();
        receipt.circuit.curve = Curve::Bls12_381;
        assert!(receipt.validate().is_err());
        Ok(())
    }

    #[test]
    fn a_receipt_without_a_curve_is_refused() -> Result<()> {
        let mut json = serde_json::to_value(valid_receipt())?;
        assert_eq!(json["circuit"]["curve"], "bn254");
        json["circuit"]
            .as_object_mut()
            .expect("object")
            .remove("curve");
        assert!(serde_json::from_value::<DisclosureReceipt>(json).is_err());
        Ok(())
    }

    #[test]
    fn validate_rejects_malformed_proof_hex() {
        let mut receipt = valid_receipt();
        receipt.proof_compressed_hex = "0xaa".to_string();

        assert!(receipt.validate().is_err());
    }

    #[test]
    fn validate_rejects_missing_hex_prefix() {
        let mut receipt = valid_receipt();
        receipt.circuit.vk_hash = "11".repeat(32);

        assert!(receipt.validate().is_err());
    }

    #[test]
    fn validate_rejects_uppercase_hex() {
        let mut receipt = valid_receipt();
        receipt.context.authority_identity_payload_hex = "0xAA".to_string();

        assert!(receipt.validate().is_err());
    }

    #[test]
    fn validate_rejects_public_input_count_mismatch() {
        let mut receipt = valid_receipt();
        receipt.public_inputs.note_commitments.push(field(4));

        assert!(receipt.validate().is_err());
    }

    fn multi_note_public_inputs(
        note_commitments: Vec<Field>,
        nullifiers: Vec<Field>,
    ) -> DisclosurePublicInputs {
        let note_count = note_commitments.len();
        DisclosurePublicInputs {
            // Notes legitimately share a Merkle root, so roots are not required
            // to be unique; only commitments and nullifiers are.
            roots: vec![field(1); note_commitments.len()],
            note_commitments,
            ext_context_hash: field(3),
            nullifiers,
            amounts: vec![field(5); note_count],
        }
    }

    #[test]
    fn validate_accepts_distinct_multi_note() -> Result<()> {
        let public_inputs =
            multi_note_public_inputs(vec![field(2), field(3)], vec![field(4), field(5)]);

        public_inputs.validate(2)?;

        Ok(())
    }

    #[test]
    fn validate_rejects_duplicate_note_commitments() {
        // Repeating the same note across slots would double-count its amount
        // and inflate the disclosed balance (#647).
        let public_inputs =
            multi_note_public_inputs(vec![field(2), field(2)], vec![field(4), field(5)]);

        assert!(public_inputs.validate(2).is_err());
    }

    #[test]
    fn validate_rejects_duplicate_nullifiers() {
        let public_inputs =
            multi_note_public_inputs(vec![field(2), field(3)], vec![field(4), field(4)]);

        assert!(public_inputs.validate(2).is_err());
    }
}
