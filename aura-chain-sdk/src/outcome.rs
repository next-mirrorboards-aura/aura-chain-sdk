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
//! Drzewo liczy tendermint (`merkle::simple_hash_from_byte_vectors`), a wynik koduje jego
//! `Protobuf`: bez własnego kodu Merkle i kodowania. Całe listy skrótów i wyników pobiera `x`;
//! demon skarbca dostaje je bez bloku. Wektory: Go `aura/light`, `testdata/light/results.json`.

use tendermint::abci::types::ExecTxResult;
use tendermint::crypto::default::Sha256;
use tendermint::merkle::simple_hash_from_byte_vectors;
use tendermint_proto::Protobuf;
use tendermint_proto::v0_38::abci::ExecTxResult as RawExecTxResult;

use tendermint::block::Header;

use crate::light::Linked;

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
    /// Transakcji nie ma w bloku.
    #[error("the transaction is not in the block of height {height}")]
    NotInBlock {
        /// Wysokość bloku.
        height: u64,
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

/// Dowodzi wyniku transakcji o skrócie `tx` w bloku nagłówka `block` (od węzła, bez sprawdzenia):
/// `next` to nagłówek następnej wysokości na zaufanym łańcuchu, który wskazuje `block`,
/// a `tx_hashes` i `outcomes` to skróty transakcji i wyniki całego bloku w kolejności bloku. Wynik to skutek transakcji (opis modułu przy powtórzeniach).
pub fn prove(
    block: &Header,
    next: &Linked,
    tx_hashes: &[[u8; 32]],
    outcomes: &[Outcome],
    tx: &[u8; 32],
) -> Result<Proven, OutcomeError> {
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
    if tx_hashes.len() != outcomes.len() {
        return Err(OutcomeError::Count {
            height,
            txs: tx_hashes.len(),
            results: outcomes.len(),
        });
    }
    if block.data_hash.map(|hash| hash.as_bytes().to_vec()) != Some(data_hash(tx_hashes).to_vec()) {
        return Err(OutcomeError::DataHash { height });
    }
    if next_header
        .last_results_hash
        .map(|hash| hash.as_bytes().to_vec())
        != Some(results_hash(outcomes).to_vec())
    {
        return Err(OutcomeError::ResultsHash { height });
    }
    let indices: Vec<usize> = tx_hashes
        .iter()
        .enumerate()
        .filter(|(_, hash)| *hash == tx)
        .map(|(index, _)| index)
        .collect();
    let first = *indices.first().ok_or(OutcomeError::NotInBlock { height })?;
    let index = indices
        .iter()
        .copied()
        .find(|index| outcomes[*index].code == 0)
        .unwrap_or(first);
    Ok(Proven {
        height,
        index,
        indices,
        outcome: outcomes[index].clone(),
    })
}
