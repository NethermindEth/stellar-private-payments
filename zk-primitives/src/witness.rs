// Adapted from the graph evaluator of circom-witness-rs 0.3.0
// (https://github.com/philsippl/circom-witness-rs), MIT licensed:
// see LICENSE-MIT in this crate. Copyright (c) 2023 Philipp Sippl.
//
// Changes: generic over the scalar field instead of fixed to BN254, and
// malformed graphs, unknown inputs and division by zero return errors instead
// of panicking.

//! Evaluation of the witness graphs `circom-witness-rs` generates from circom
//! circuits.

use alloc::{string::String, sync::Arc, vec, vec::Vec};
use core::fmt;
use std::collections::HashMap;

use ark_ff::{BigInt, PrimeField};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use ruint::aliases::U256;
use serde::{Deserialize, Serialize};

/// A prime field whose elements fit the evaluator's 256-bit words.
pub trait WitnessField: PrimeField<BigInt = BigInt<4>> {}

impl<F: PrimeField<BigInt = BigInt<4>>> WitnessField for F {}

/// A hint the graph calls by name for a non-quadratic (`<--`) assignment.
pub type BlackBoxFunction<F> = Arc<dyn Fn(&[F]) -> F + Send + Sync + 'static>;

/// The modulus of `F`.
pub fn modulus<F: WitnessField>() -> U256 {
    U256::from_limbs(F::MODULUS.0)
}

#[derive(Debug)]
#[non_exhaustive]
pub enum WitnessError {
    Decode(postcard::Error),
    InvalidGraph(&'static str),
    UnknownInput(String),
    InputOutOfRange(String),
    NoBlackBoxes,
    MissingBlackBox(String),
    DivisionByZero,
    Unsupported(Operation),
}

impl fmt::Display for WitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "invalid witness graph encoding: {e}"),
            Self::InvalidGraph(reason) => write!(f, "invalid witness graph: {reason}"),
            Self::UnknownInput(name) => write!(f, "the graph has no input {name:?}"),
            Self::InputOutOfRange(name) => write!(f, "input {name:?} exceeds the input signals"),
            Self::NoBlackBoxes => f.write_str("no black box functions provided"),
            Self::MissingBlackBox(name) => write!(f, "black box function {name:?} not found"),
            Self::DivisionByZero => f.write_str("division by zero"),
            Self::Unsupported(op) => write!(f, "operation {op:?} is not supported in the field"),
        }
    }
}

impl core::error::Error for WitnessError {}

#[derive(Hash, PartialEq, Eq, Debug, Clone, Copy, Serialize, Deserialize)]
pub enum Operation {
    Mul,
    MMul,
    Add,
    Sub,
    Eq,
    Neq,
    Lt,
    Gt,
    Leq,
    Geq,
    Lor,
    Shl,
    Shr,
    Band,
    Neg,
    Inv,
    Div,
    Mod,
    Pow,
    Land,
    IDiv,
}

/// One node of a witness graph. References to other nodes are indices of
/// earlier nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F: CanonicalSerialize",
    deserialize = "F: CanonicalDeserialize"
))]
pub enum Node<F> {
    Input(usize),
    Constant(U256),
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    MontConstant(F),
    Op(Operation, usize, usize),
    BBF(String, Vec<usize>),
}

/// An entry of circom's input hash table: the fnv1a hash of an input name and
/// the signals it assigns.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct HashSignalInfo {
    pub hash: u64,
    pub signalid: u64,
    pub signalsize: u64,
}

#[derive(Clone)]
pub struct Graph<F> {
    pub nodes: Vec<Node<F>>,
    /// The node of each witness signal.
    pub signals: Vec<usize>,
    pub input_mapping: Vec<HashSignalInfo>,
}

/// Decodes a graph serialized by the generator.
pub fn init_graph<F: WitnessField>(graph_bytes: &[u8]) -> Result<Graph<F>, WitnessError> {
    let (nodes, signals, input_mapping) =
        postcard::from_bytes(graph_bytes).map_err(WitnessError::Decode)?;
    Ok(Graph {
        nodes,
        signals,
        input_mapping,
    })
}

/// Evaluates `graph` on the inputs, keyed by signal name, and returns the
/// witness.
pub fn calculate_witness<F: WitnessField>(
    input_list: HashMap<String, Vec<U256>>,
    graph: &Graph<F>,
    bbfs: Option<&HashMap<String, BlackBoxFunction<F>>>,
) -> Result<Vec<U256>, WitnessError> {
    let mut inputs = vec![U256::ZERO; inputs_size(graph)?];
    if let Some(one) = inputs.first_mut() {
        *one = U256::from(1u8);
    }
    for (name, values) in &input_list {
        let hash = fnv1a(name);
        let info = graph
            .input_mapping
            .iter()
            .find(|info| info.hash == hash)
            .ok_or_else(|| WitnessError::UnknownInput(name.clone()))?;
        let slot = usize::try_from(info.signalid)
            .ok()
            .and_then(|start| inputs.get_mut(start..start.checked_add(values.len())?))
            .ok_or_else(|| WitnessError::InputOutOfRange(name.clone()))?;
        slot.copy_from_slice(values);
    }
    evaluate(&graph.nodes, &inputs, &graph.signals, bbfs)
}

/// The length of the input buffer: one past the largest index of the input
/// nodes at the start of the graph.
fn inputs_size<F>(graph: &Graph<F>) -> Result<usize, WitnessError> {
    let max_index = graph
        .nodes
        .iter()
        .skip_while(|node| !matches!(node, Node::Input(_)))
        .map_while(|node| match node {
            Node::Input(i) => Some(*i),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    max_index
        .checked_add(1)
        .ok_or(WitnessError::InvalidGraph("input index overflows"))
}

/// The 64-bit FNV-1a hash circom keys input names by.
pub fn fnv1a(s: &str) -> u64 {
    let mut hash: u64 = 0xCBF2_9CE4_8422_2325;
    for byte in s.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

fn evaluate<F: WitnessField>(
    nodes: &[Node<F>],
    inputs: &[U256],
    outputs: &[usize],
    bbfs: Option<&HashMap<String, BlackBoxFunction<F>>>,
) -> Result<Vec<U256>, WitnessError> {
    check_references(nodes, outputs)?;

    let mut values: Vec<F> = Vec::with_capacity(nodes.len());
    for node in nodes {
        let value = match node {
            Node::Constant(c) => to_field(*c),
            Node::MontConstant(c) => *c,
            Node::Input(i) => to_field(inputs.get(*i).copied().unwrap_or(U256::MAX)),
            Node::Op(op, a, b) => eval_op(*op, values[*a], values[*b])?,
            Node::BBF(name, params) => {
                let bbfs = bbfs.ok_or(WitnessError::NoBlackBoxes)?;
                let name = strip_suffix_number(name);
                let bbf = bbfs
                    .get(name)
                    .ok_or_else(|| WitnessError::MissingBlackBox(name.into()))?;
                let params: Vec<F> = params.iter().map(|&i| values[i]).collect();
                bbf(&params)
            }
        };
        values.push(value);
    }

    Ok(outputs.iter().map(|&i| to_u256(values[i])).collect())
}

/// Every node refers only to earlier nodes, and every output to a node.
fn check_references<F>(nodes: &[Node<F>], outputs: &[usize]) -> Result<(), WitnessError> {
    for (i, node) in nodes.iter().enumerate() {
        let backward = match node {
            Node::Op(_, a, b) => *a < i && *b < i,
            Node::BBF(_, params) => params.iter().all(|&p| p < i),
            Node::Input(_) | Node::Constant(_) | Node::MontConstant(_) => true,
        };
        if !backward {
            return Err(WitnessError::InvalidGraph("a node refers to a later node"));
        }
    }
    if outputs.iter().any(|&o| o >= nodes.len()) {
        return Err(WitnessError::InvalidGraph(
            "an output refers to a missing node",
        ));
    }
    Ok(())
}

// Field operations reduce modulo the field's prime and cannot overflow.
#[allow(clippy::arithmetic_side_effects)]
fn eval_op<F: WitnessField>(op: Operation, a: F, b: F) -> Result<F, WitnessError> {
    use Operation::*;
    Ok(match op {
        Add => a + b,
        Sub => a - b,
        Mul => a * b,
        Eq => F::from(a == b),
        Neg => -a,
        Div => a * b.inverse().ok_or(WitnessError::DivisionByZero)?,
        IDiv => to_field(
            to_u256(a)
                .checked_div(to_u256(b))
                .ok_or(WitnessError::DivisionByZero)?,
        ),
        Mod => to_field(
            to_u256(a)
                .checked_rem(to_u256(b))
                .ok_or(WitnessError::DivisionByZero)?,
        ),
        _ => return Err(WitnessError::Unsupported(op)),
    })
}

/// `x` as an element of `F`, reduced when it is not below the modulus.
fn to_field<F: WitnessField>(x: U256) -> F {
    F::from_bigint(BigInt(x.into_limbs()))
        .unwrap_or_else(|| F::from_le_bytes_mod_order(&x.to_le_bytes::<32>()))
}

fn to_u256<F: WitnessField>(x: F) -> U256 {
    U256::from_limbs(x.into_bigint().0)
}

/// Black-box hints keep their name without circom's numeric suffix
/// (`bbf_inv_3` calls `bbf_inv`).
fn strip_suffix_number(s: &str) -> &str {
    match s.rsplit_once('_') {
        Some((prefix, suffix)) if suffix.bytes().all(|c| c.is_ascii_digit()) => prefix,
        _ => s,
    }
}

fn ark_se<S, A: CanonicalSerialize>(a: &A, s: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let mut bytes = Vec::new();
    a.serialize_with_mode(&mut bytes, Compress::Yes)
        .map_err(serde::ser::Error::custom)?;
    s.serialize_bytes(&bytes)
}

fn ark_de<'de, D, A: CanonicalDeserialize>(data: D) -> Result<A, D::Error>
where
    D: serde::de::Deserializer<'de>,
{
    let bytes: Vec<u8> = Deserialize::deserialize(data)?;
    A::deserialize_with_mode(bytes.as_slice(), Compress::Yes, Validate::Yes)
        .map_err(serde::de::Error::custom)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use ruint::uint;

    type Fr = ark_bn254::Fr;

    #[test]
    fn bn254_modulus_matches_upstream() {
        assert_eq!(
            modulus::<Fr>(),
            uint!(
                21888242871839275222246405745257275088548364400416034343698204186575808495617_U256
            )
        );
    }

    #[test]
    fn suffix_numbers_are_stripped() {
        assert_eq!(strip_suffix_number("bbf_inv_3"), "bbf_inv");
        assert_eq!(strip_suffix_number("bbf_inv"), "bbf_inv");
        assert_eq!(strip_suffix_number("bbf_"), "bbf");
    }

    /// `out = (a * b) / c`, with `a` and `b` one input array and `c` another.
    fn graph() -> Graph<Fr> {
        Graph {
            nodes: vec![
                Node::Input(1),
                Node::Input(2),
                Node::Input(3),
                Node::Op(Operation::Mul, 0, 1),
                Node::Op(Operation::Div, 3, 2),
            ],
            signals: vec![4],
            input_mapping: vec![
                HashSignalInfo {
                    hash: fnv1a("ab"),
                    signalid: 1,
                    signalsize: 2,
                },
                HashSignalInfo {
                    hash: fnv1a("c"),
                    signalid: 3,
                    signalsize: 1,
                },
            ],
        }
    }

    fn inputs(c: u64) -> HashMap<String, Vec<U256>> {
        HashMap::from([
            ("ab".to_string(), vec![U256::from(6u8), U256::from(7u8)]),
            ("c".to_string(), vec![U256::from(c)]),
        ])
    }

    #[test]
    fn evaluates_and_round_trips_through_postcard() -> Result<(), WitnessError> {
        let graph = graph();
        assert_eq!(
            calculate_witness(inputs(2), &graph, None)?,
            vec![U256::from(21u8)]
        );

        let bytes = postcard::to_allocvec(&(&graph.nodes, &graph.signals, &graph.input_mapping))
            .map_err(WitnessError::Decode)?;
        let decoded = init_graph::<Fr>(&bytes)?;
        assert_eq!(decoded.nodes, graph.nodes);
        Ok(())
    }

    #[test]
    fn bad_inputs_and_graphs_are_errors() {
        let graph = graph();
        let unknown = HashMap::from([("d".to_string(), vec![U256::ZERO])]);
        assert!(matches!(
            calculate_witness(unknown, &graph, None),
            Err(WitnessError::UnknownInput(_))
        ));
        let too_long = HashMap::from([("c".to_string(), vec![U256::ZERO; 2])]);
        assert!(matches!(
            calculate_witness(too_long, &graph, None),
            Err(WitnessError::InputOutOfRange(_))
        ));
        assert!(matches!(
            calculate_witness(inputs(0), &graph, None),
            Err(WitnessError::DivisionByZero)
        ));

        let mut forward = graph.clone();
        forward.nodes[3] = Node::Op(Operation::Mul, 0, 4);
        assert!(matches!(
            calculate_witness(inputs(2), &forward, None),
            Err(WitnessError::InvalidGraph(_))
        ));
    }
}
