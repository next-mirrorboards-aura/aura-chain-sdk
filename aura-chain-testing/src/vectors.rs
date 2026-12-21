//! Stany aury z dowodami z wektorów Go `aura-chain-sdk` (`testdata/light`): parametry staking
//! (`staking.json`) i kolejne stany z kontem (`states.json`).

use mirrorboards_chain_sdk::proof::{Op, Proven};
use serde::Deserialize;

/// Katalog wektorów lekkiego klienta.
const LIGHT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/light");

#[derive(Deserialize)]
struct VectorOp {
    #[serde(rename = "type")]
    kind: String,
    key: String,
    data: String,
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("a hex vector")
}

fn ops(ops: &[VectorOp]) -> Vec<Op> {
    ops.iter()
        .map(|op| Op {
            kind: op.kind.clone(),
            key: unhex(&op.key),
            data: unhex(&op.data),
        })
        .collect()
}

fn read<T: serde::de::DeserializeOwned>(name: &str) -> T {
    let path = format!("{LIGHT}/{name}");
    serde_json::from_slice(&std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}")))
        .unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// Korzeń stanu aury i dowód parametrów staking względem niego.
#[derive(Debug, Clone)]
pub struct Staking {
    pub root: Vec<u8>,
    pub proven: Proven,
}

#[derive(Deserialize)]
struct StakingVectors {
    cases: Vec<StakingCase>,
}

#[derive(Deserialize)]
struct StakingCase {
    name: String,
    root: String,
    ops: Vec<VectorOp>,
    value: Option<String>,
}

/// Parametry staking przypadku `name` z `staking.json`.
pub fn staking(name: &str) -> Staking {
    let vectors: StakingVectors = read("staking.json");
    let case = vectors
        .cases
        .into_iter()
        .find(|case| case.name == name)
        .unwrap_or_else(|| panic!("no staking vector {name}"));
    Staking {
        root: unhex(&case.root),
        proven: Proven {
            value: case.value.as_deref().map(unhex).expect("staking params"),
            ops: ops(&case.ops),
        },
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatesVector {
    #[allow(dead_code)]
    description: String,
    address: String,
    public_key: String,
    absent: String,
    absent_public_key: String,
    states: Vec<StateVector>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateVector {
    name: String,
    root: String,
    number: u64,
    sequence: u64,
    params: ProofVector,
    account: ProofVector,
    absent: ProofVector,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofVector {
    store: String,
    key: String,
    ops: Vec<VectorOp>,
    value: Option<String>,
}

/// Wpis `key` magazynu `store` z dowodem.
#[derive(Debug, Clone)]
pub struct Entry {
    pub store: String,
    pub key: Vec<u8>,
    pub proven: Proven,
}

impl From<ProofVector> for Entry {
    fn from(vector: ProofVector) -> Self {
        Self {
            store: vector.store,
            key: unhex(&vector.key),
            proven: Proven {
                value: vector.value.as_deref().map(unhex).unwrap_or_default(),
                ops: ops(&vector.ops),
            },
        }
    }
}

/// Jeden stan aury: korzeń, numer i sekwencja konta i wpisy z dowodem względem korzenia
/// (parametry staking, konto, brak drugiego konta).
#[derive(Debug, Clone)]
pub struct State {
    pub name: String,
    pub root: Vec<u8>,
    pub number: u64,
    pub sequence: u64,
    pub entries: Vec<Entry>,
}

impl State {
    /// Wpis `key` magazynu `store` z dowodem, gdy stan go ma.
    pub fn proven(&self, store: &str, key: &[u8]) -> Option<Proven> {
        self.entries
            .iter()
            .find(|entry| entry.store == store && entry.key == key)
            .map(|entry| entry.proven.clone())
    }
}

/// Kolejne stany aury z `states.json`: adres konta i jego klucz publiczny, adres konta, którego
/// nie ma, i jego klucz, oraz stany.
#[derive(Debug, Clone)]
pub struct States {
    pub address: String,
    pub public_key: Vec<u8>,
    pub absent: String,
    pub absent_public_key: Vec<u8>,
    pub states: Vec<State>,
}

impl States {
    pub fn read() -> Self {
        let vector: StatesVector = read("states.json");
        Self {
            address: vector.address,
            public_key: unhex(&vector.public_key),
            absent: vector.absent,
            absent_public_key: unhex(&vector.absent_public_key),
            states: vector
                .states
                .into_iter()
                .map(|state| State {
                    name: state.name,
                    root: unhex(&state.root),
                    number: state.number,
                    sequence: state.sequence,
                    entries: vec![
                        state.params.into(),
                        state.account.into(),
                        state.absent.into(),
                    ],
                })
                .collect(),
        }
    }

    /// Stan o korzeniu `root`.
    pub fn at(&self, root: &[u8]) -> Option<&State> {
        self.states.iter().find(|state| state.root == root)
    }
}
