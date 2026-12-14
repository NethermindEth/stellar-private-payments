// Vendored from circom-witness-rs 0.3.0 (MIT), as published on crates.io:
//   https://github.com/philsippl/circom-witness-rs
//
// Local changes: the evaluator is generic over the scalar field (`WitnessField`)
// instead of fixed to BN254, with the modulus and Montgomery constant taken
// from the field; `Shl` masks to the modulus' bit length instead of 254 bits;
// the graph generator (`build-witness`) compiles the circuit for the prime in
// `CIRCOM_PRIME` (default `bn128`) and uses that prime's field.

pub mod graph;

#[cfg(feature = "build-witness")]
pub mod generate;

#[cfg(feature = "build-witness")]
mod field;

use std::{collections::HashMap, sync::Arc};

use ark_ff::{BigInt, PrimeField};
use ruint::aliases::U256;
use serde::{Deserialize, Serialize};

use crate::graph::Node;

/// A prime field whose elements fit the evaluator's 256-bit words.
pub trait WitnessField: PrimeField<BigInt = BigInt<4>> {}

impl<F: PrimeField<BigInt = BigInt<4>>> WitnessField for F {}

pub type BlackBoxFunction<F> = Arc<dyn Fn(&[F]) -> F + Send + Sync + 'static>;

/// The modulus of `F`.
pub fn modulus<F: WitnessField>() -> U256 {
    U256::from_limbs(F::MODULUS.0)
}

/// `-p^-1 mod 2^64`, the Montgomery constant for the modulus `p` of `F`.
pub fn montgomery_inv<F: WitnessField>() -> u64 {
    // Newton's iteration doubles the correct low bits of `p^-1` each step,
    // starting from the 1 bit every odd `p` gives.
    let p0 = F::MODULUS.0[0];
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(p0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct HashSignalInfo {
    pub hash: u64,
    pub signalid: u64,
    pub signalsize: u64,
}

#[derive(Clone)]
pub struct Graph<F> {
    pub nodes: Vec<Node<F>>,
    pub signals: Vec<usize>,
    pub input_mapping: Vec<HashSignalInfo>,
}

fn fnv1a(s: &str) -> u64 {
    let mut hash: u64 = 0xCBF29CE484222325;
    for c in s.bytes() {
        hash ^= c as u64;
        hash = hash.wrapping_mul(0x100000001B3);
    }
    hash
}

/// Loads the graph from bytes
pub fn init_graph<F: WitnessField>(graph_bytes: &[u8]) -> eyre::Result<Graph<F>> {
    let (nodes, signals, input_mapping): (Vec<Node<F>>, Vec<usize>, Vec<HashSignalInfo>) =
        postcard::from_bytes(graph_bytes)?;

    Ok(Graph {
        nodes,
        signals,
        input_mapping,
    })
}

/// Calculates the number of needed inputs
pub fn get_inputs_size<F>(graph: &Graph<F>) -> usize {
    let mut start = false;
    let mut max_index = 0usize;
    for node in graph.nodes.iter() {
        if let Node::Input(i) = node {
            if *i > max_index {
                max_index = *i;
            }
            start = true
        } else if start {
            break;
        }
    }
    max_index + 1
}

/// Allocates inputs vec with position 0 set to 1
pub fn get_inputs_buffer(size: usize) -> Vec<U256> {
    let mut inputs = vec![U256::ZERO; size];
    inputs[0] = U256::from(1);
    inputs
}

/// Calculates the position of the given signal in the inputs buffer
pub fn get_input_mapping<F>(input_list: &Vec<String>, graph: &Graph<F>) -> HashMap<String, usize> {
    let mut input_mapping = HashMap::new();
    for key in input_list {
        let h = fnv1a(key);
        let pos = graph
            .input_mapping
            .iter()
            .position(|x| x.hash == h)
            .unwrap();
        let si = (graph.input_mapping[pos].signalid) as usize;
        input_mapping.insert(key.to_string(), si);
    }
    input_mapping
}

/// Sets all provided inputs given the mapping and inputs buffer
pub fn populate_inputs(
    input_list: &HashMap<String, Vec<U256>>,
    input_mapping: &HashMap<String, usize>,
    input_buffer: &mut [U256],
) {
    for (key, value) in input_list {
        let start = input_mapping[key];
        let end = start + value.len();
        input_buffer[start..end].copy_from_slice(value);
    }
}

/// Calculate witness based on serialized graph and inputs
pub fn calculate_witness<F: WitnessField>(
    input_list: HashMap<String, Vec<U256>>,
    graph: &Graph<F>,
    bbfs: Option<&HashMap<String, BlackBoxFunction<F>>>,
) -> eyre::Result<Vec<U256>> {
    let mut inputs_buffer = get_inputs_buffer(get_inputs_size(graph));
    let input_mapping = get_input_mapping(&input_list.keys().cloned().collect(), graph);
    populate_inputs(&input_list, &input_mapping, &mut inputs_buffer);
    graph::evaluate(&graph.nodes, &inputs_buffer, &graph.signals, bbfs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ruint::uint;

    type Fr = ark_bn254::Fr;

    #[test]
    fn bn254_constants_match_upstream() {
        assert_eq!(
            modulus::<Fr>(),
            uint!(21888242871839275222246405745257275088548364400416034343698204186575808495617_U256)
        );
        assert_eq!(montgomery_inv::<Fr>(), 14042775128853446655);
    }

    #[test]
    fn shl_masks_to_the_modulus_bits() {
        let shl = |a: U256, b: u64| graph::Operation::Shl.eval::<Fr>(a, U256::from(b));
        assert_eq!(shl(U256::ONE, 253), U256::ONE << 253);
        assert_eq!(shl(U256::ONE, 254), U256::ZERO);
    }
}
