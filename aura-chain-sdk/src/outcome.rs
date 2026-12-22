//! Wynik transakcji aury z dowodem (FW-296): transakcja o skrócie T jest w bloku wysokości h na
//! pozycji i, a jej wynik to R, gdy:
//! - nagłówek h+1 jest na zaufanym łańcuchu ([`Linked`]), a jego `last_block_id` to skrót
//!   nagłówka h (więc i h jest na tym łańcuchu, choć przyszedł od węzła);
//! - `data_hash` nagłówka h to drzewo Merkle CometBFT nad skrótami SHA-256 transakcji bloku
//!   (`Txs.Hash`);
//! - `last_results_hash` nagłówka h+1 to drzewo nad wynikami bloku h zakodowanymi w protobufie
//!   jako `ExecTxResult` z samymi polami deterministycznymi: `code`, `data`, `gas_wanted`,
//!   `gas_used` (`NewResults(...).Hash`);
//! - skrótów jest tyle, ile wyników, a T stoi w bloku na pozycji i.
//!
//! CometBFT nie odrzuca transakcji powtórzonej w bloku, a proponujący aury jej nie usuwa, więc T
//! może stać w bloku kilka razy, np. [T, U, T]: pierwsze T pada w ante (sekwencja konta się nie
//! podbija), U zasila konto, drugie T przechodzi. Przy sekwencjach przejść może najwyżej jedno
//! wystąpienie, więc skutkiem T jest wystąpienie z kodem 0, a gdy go nie ma, pierwsze. Kod 0 jest
//! ostateczny. Porażka z bloku nigdy nie jest ostateczna sama: T odrzucony w ante może wejść do
//! późniejszego bloku. Ostateczna jest dopiero z dowodem stanu konta na zaufanej wysokości ponad
//! `timeout_height` T z sekwencją nie większą niż sekwencja T (tego pilnuje wołający).
//!
//! Dowiedzione są tylko pola pod skrótem: `code` (zero albo nie), `data` i gaz. `codespace`,
//! `log`, `info` i zdarzenia nie są pod skrótem, więc znaczenie niezerowego kodu (zależne od
//! `codespace`) nie jest dowiedzione i żadna decyzja od niego nie zależy.
//!
//! Brak T w bloku jest dowiedziony samą listą skrótów zgodną z `data_hash` ([`InBlock::Absent`]).
//!
//! Dowód ma postać zwięzłą ([`Compact`]): pełna lista skrótów transakcji, skróty liści wszystkich
//! wyników i pełne wyniki tylko na pozycjach T. Tyle też podaje węzeł (`aura.results.v1`,
//! [`crate::comet::Outcomes`]), bez zdarzeń wyników, więc dowód mieści się w ramce demona skarbca,
//! a odpowiedź węzła w [`crate::light::OUTCOMES_LIMIT`]. Liście wyników
//! T sprawdzający koduje i skraca sam, a pozycje bierze z listy skrótów transakcji, więc dowód
//! nie niesie indeksów ani ścieżek.
//!
//! Drzewo liczy tendermint (`merkle::MerkleHash`, ta sama rekursja co
//! `simple_hash_from_byte_vectors`), a wynik koduje jego `Protobuf`: bez własnego kodu Merkle
//! i kodowania. Wektory: Go `aura/light`, `testdata/light/results.json`.

use tendermint::abci::types::ExecTxResult;
use tendermint::crypto::default::Sha256;
use tendermint::merkle::{Hash, MerkleHash, simple_hash_from_byte_vectors};
use tendermint_proto::Protobuf;
use tendermint_proto::v0_38::abci::ExecTxResult as RawExecTxResult;

use tendermint::block::Header;

use crate::light::{BLOCK_MAX_TXS, Linked};

/// Wynik transakcji w tej części, którą obejmuje `last_results_hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Kod wyniku: 0 to sukces.
    pub code: u32,
    /// Dane wyniku.
    pub data: Vec<u8>,
    /// Gaz, o który prosiła transakcja.
    pub gas_wanted: i64,
    /// Gaz zużyty.
    pub gas_used: i64,
}

impl Outcome {
    /// Liść drzewa wyników: protobuf `ExecTxResult` z samymi polami deterministycznymi.
    fn leaf(&self) -> Vec<u8> {
        let result = ExecTxResult {
            code: self.code.into(),
            data: self.data.clone().into(),
            gas_wanted: self.gas_wanted,
            gas_used: self.gas_used,
            ..ExecTxResult::default()
        };
        <ExecTxResult as Protobuf<RawExecTxResult>>::encode_vec(result)
    }

    /// Skrót liścia drzewa wyników (`0x00 || liść`).
    pub fn leaf_hash(&self) -> [u8; 32] {
        Sha256::default().leaf_hash(&self.leaf())
    }
}

/// Transakcja bloku z wynikiem, dowiedziona nagłówkami h i h+1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proven {
    /// Wysokość bloku transakcji.
    pub height: u64,
    /// Pozycja wystąpienia, które jest skutkiem transakcji: z kodem 0, a gdy go nie ma, pierwsza.
    pub index: usize,
    /// Wszystkie pozycje transakcji w bloku, rosnąco.
    pub indices: Vec<usize>,
    /// Wynik wystąpienia z pozycji `index`.
    pub outcome: Outcome,
}

/// Co blok mówi o transakcji, z dowodem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InBlock {
    /// Transakcja jest w bloku z tym wynikiem.
    Present(Proven),
    /// Transakcji nie ma w bloku tej wysokości: pełna lista skrótów daje `data_hash`.
    Absent {
        /// Wysokość bloku.
        height: u64,
    },
}

/// Co blok mówi o transakcji, z dowodem zwięzłym i bajtami transakcji bloku: sprawdzający bez
/// węzła ocenia z nich sam, co jeszcze zrobiły transakcje bloku.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// Co blok mówi o transakcji, sprawdzone ze zwięzłego dowodu.
    pub found: InBlock,
    /// Zwięzły dowód, z którego to wynika.
    pub compact: Compact,
    /// Bajty transakcji bloku w kolejności bloku; ich skróty SHA-256 to `compact.tx_hashes`.
    pub transactions: Vec<Vec<u8>>,
}

/// Zwięzły dowód wyniku transakcji T w bloku (opis modułu).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compact {
    /// Skróty SHA-256 wszystkich transakcji bloku w kolejności bloku.
    pub tx_hashes: Vec<[u8; 32]>,
    /// Skróty liści ([`Outcome::leaf_hash`]) wszystkich wyników bloku w tej samej kolejności.
    pub result_leaves: Vec<[u8; 32]>,
    /// Pełne wyniki na pozycjach T w liście skrótów, rosnąco; pusta, gdy T w bloku nie ma.
    pub outcomes: Vec<Outcome>,
}

impl Compact {
    /// Zwięzły dowód dla `tx` z pełnych list skrótów transakcji i wyników bloku.
    pub fn of_block(
        height: u64,
        tx_hashes: &[[u8; 32]],
        outcomes: &[Outcome],
        tx: &[u8; 32],
    ) -> Result<Self, OutcomeError> {
        if tx_hashes.len() != outcomes.len() {
            return Err(OutcomeError::Count {
                height,
                txs: tx_hashes.len(),
                results: outcomes.len(),
            });
        }
        Ok(Self {
            tx_hashes: tx_hashes.to_vec(),
            result_leaves: outcomes.iter().map(Outcome::leaf_hash).collect(),
            outcomes: positions(tx_hashes, tx)
                .map(|index| outcomes[index].clone())
                .collect(),
        })
    }
}

/// Dlaczego wyniku transakcji nie dowiedziono.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OutcomeError {
    /// Drugi nagłówek nie jest nagłówkiem następnej wysokości.
    #[error("the header of height {next} does not follow the block of height {height}")]
    NotNext {
        /// Wysokość bloku.
        height: u64,
        /// Wysokość drugiego nagłówka.
        next: u64,
    },
    /// Nagłówek h+1 wskazuje inny blok niż h.
    #[error("the header of height {next} points to another block than the one of height {height}")]
    NotLinked {
        /// Wysokość bloku.
        height: u64,
        /// Wysokość nagłówka, który go wskazuje.
        next: u64,
    },
    /// Liczba skrótów transakcji różni się od liczby wyników.
    #[error("the block of height {height} has {txs} transactions and {results} results")]
    Count {
        /// Wysokość bloku.
        height: u64,
        /// Liczba skrótów transakcji.
        txs: usize,
        /// Liczba wyników.
        results: usize,
    },
    /// Skróty transakcji nie dają `data_hash` nagłówka.
    #[error("the transactions do not give the data hash of the block of height {height}")]
    DataHash {
        /// Wysokość bloku.
        height: u64,
    },
    /// Wyniki nie dają `last_results_hash` nagłówka h+1.
    #[error("the results do not give the results hash of the block of height {height}")]
    ResultsHash {
        /// Wysokość bloku.
        height: u64,
    },
    /// Blok ma więcej transakcji, niż aura przyjmuje w bloku (FW-303).
    #[error("the block of height {height} has {txs} transactions, more than {BLOCK_MAX_TXS}")]
    TooMany {
        /// Wysokość bloku.
        height: u64,
        /// Liczba skrótów transakcji.
        txs: usize,
    },
    /// Wyników transakcji na jej pozycjach jest inna liczba niż tych pozycji.
    #[error(
        "the block of height {height} has the transaction {positions} times and {outcomes} of its results"
    )]
    Outcomes {
        /// Wysokość bloku.
        height: u64,
        /// Liczba pozycji transakcji w bloku.
        positions: usize,
        /// Liczba podanych wyników.
        outcomes: usize,
    },
    /// Wynik nie jest liściem drzewa wyników na pozycji transakcji.
    #[error("the result at {index} is not the result of the block of height {height} there")]
    Leaf {
        /// Wysokość bloku.
        height: u64,
        /// Pozycja w bloku.
        index: usize,
    },
}

/// `data_hash` bloku o transakcjach o skrótach `tx_hashes` (SHA-256 każdej transakcji).
pub fn data_hash(tx_hashes: &[[u8; 32]]) -> [u8; 32] {
    simple_hash_from_byte_vectors::<Sha256>(tx_hashes)
}

/// `last_results_hash` następnego nagłówka dla wyników `outcomes` bloku.
pub fn results_hash(outcomes: &[Outcome]) -> [u8; 32] {
    let leaves: Vec<Vec<u8>> = outcomes.iter().map(Outcome::leaf).collect();
    simple_hash_from_byte_vectors::<Sha256>(&leaves)
}

/// `last_results_hash` z gotowych skrótów liści: rekursja tendermint
/// ([`MerkleHash::hash_byte_vectors`]), w której liściem jest już jego skrót.
pub fn results_hash_of_leaves(leaves: &[[u8; 32]]) -> [u8; 32] {
    Leaves(Sha256::default()).hash_byte_vectors(leaves)
}

/// Drzewo nad skrótami liści: skrót liścia przechodzi bez zmiany, reszta jak w tendermint.
struct Leaves(Sha256);

impl MerkleHash for Leaves {
    fn empty_hash(&mut self) -> Hash {
        self.0.empty_hash()
    }

    fn leaf_hash(&mut self, bytes: &[u8]) -> Hash {
        // Wołane tylko z `hash_byte_vectors` nad `[[u8; 32]]`.
        bytes.try_into().expect("a leaf hash has 32 bytes")
    }

    fn inner_hash(&mut self, left: Hash, right: Hash) -> Hash {
        self.0.inner_hash(left, right)
    }
}

/// Pozycje transakcji `tx` w liście `tx_hashes`, rosnąco.
fn positions<'a>(tx_hashes: &'a [[u8; 32]], tx: &'a [u8; 32]) -> impl Iterator<Item = usize> + 'a {
    tx_hashes
        .iter()
        .enumerate()
        .filter(move |(_, hash)| *hash == tx)
        .map(|(index, _)| index)
}

/// Dowodzi, co blok nagłówka `block` (od węzła, bez sprawdzenia) mówi o transakcji o skrócie
/// `tx`: `next` to nagłówek następnej wysokości na zaufanym łańcuchu, który wskazuje `block`,
/// a `tx_hashes` i `outcomes` to skróty transakcji i wyniki całego bloku w kolejności bloku.
/// Wynik to skutek transakcji (opis modułu przy powtórzeniach) albo jej brak.
pub fn prove(
    block: &Header,
    next: &Linked,
    tx_hashes: &[[u8; 32]],
    outcomes: &[Outcome],
    tx: &[u8; 32],
) -> Result<InBlock, OutcomeError> {
    let compact = Compact::of_block(block.height.value(), tx_hashes, outcomes, tx)?;
    verify(block, next, &compact, tx)
}

/// Jak [`prove`], ze zwięzłego dowodu `compact`.
pub fn verify(
    block: &Header,
    next: &Linked,
    compact: &Compact,
    tx: &[u8; 32],
) -> Result<InBlock, OutcomeError> {
    let height = block.height.value();
    if next.height() != height + 1 {
        return Err(OutcomeError::NotNext {
            height,
            next: next.height(),
        });
    }
    let next_header = next.header();
    if next_header.last_block_id.map(|id| id.hash) != Some(block.hash()) {
        return Err(OutcomeError::NotLinked {
            height,
            next: next.height(),
        });
    }
    let Compact {
        tx_hashes,
        result_leaves,
        outcomes,
    } = compact;
    if tx_hashes.len() > BLOCK_MAX_TXS {
        return Err(OutcomeError::TooMany {
            height,
            txs: tx_hashes.len(),
        });
    }
    if tx_hashes.len() != result_leaves.len() {
        return Err(OutcomeError::Count {
            height,
            txs: tx_hashes.len(),
            results: result_leaves.len(),
        });
    }
    if block.data_hash.map(|hash| hash.as_bytes().to_vec()) != Some(data_hash(tx_hashes).to_vec()) {
        return Err(OutcomeError::DataHash { height });
    }
    if next_header
        .last_results_hash
        .map(|hash| hash.as_bytes().to_vec())
        != Some(results_hash_of_leaves(result_leaves).to_vec())
    {
        return Err(OutcomeError::ResultsHash { height });
    }
    let indices: Vec<usize> = positions(tx_hashes, tx).collect();
    if indices.len() != outcomes.len() {
        return Err(OutcomeError::Outcomes {
            height,
            positions: indices.len(),
            outcomes: outcomes.len(),
        });
    }
    for (index, outcome) in indices.iter().zip(outcomes) {
        if outcome.leaf_hash() != result_leaves[*index] {
            return Err(OutcomeError::Leaf {
                height,
                index: *index,
            });
        }
    }
    let Some(first) = indices.first().copied() else {
        return Ok(InBlock::Absent { height });
    };
    let (index, outcome) = indices
        .iter()
        .copied()
        .zip(outcomes)
        .find(|(_, outcome)| outcome.code == 0)
        .unwrap_or((first, &outcomes[0]));
    Ok(InBlock::Present(Proven {
        height,
        index,
        indices,
        outcome: outcome.clone(),
    }))
}
