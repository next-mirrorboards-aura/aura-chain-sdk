//! Bloki testowe lekkiego klienta: tendermint-testgen podpisany prawdziwymi kluczami ed25519
//! z `consensus_hash` protokołu i łańcuch podpisany przez CometBFT (wektor Go).

#![allow(dead_code)] // Nie każdy test używa każdej części.

use std::time::Duration;

use aura_chain_sdk::light::{
    self, CLOCK_DRIFT, CONSENSUS_HASH, Checkpoint, Linked, TRUST_PERIOD_CAP, TrustPeriod, Trusted,
};
use aura_chain_sdk::outcome::Outcome;
use serde::Deserialize;
use tendermint::block::signed_header::SignedHeader;
use tendermint::block::{self as tm_block, CommitSig};
use tendermint::validator::Set;
use tendermint::vote::{self, SignedVote, ValidatorIndex};
use tendermint::{Hash, Time};
use tendermint_light_client_verifier::types::LightBlock;
use tendermint_testgen::{Commit, Generator, Header, Validator, Vote};

pub const CHAIN: &str = "aura-light-test";
pub const DAY: u64 = 24 * 60 * 60;
/// Okres zaufania testów: z okresu odwiązania 21 dni, czyli 14 dni.
pub fn period() -> TrustPeriod {
    TrustPeriod::of_unbonding(Duration::from_secs(21 * DAY))
}
/// Okres zaufania w sekundach.
pub const PERIOD: u64 = TRUST_PERIOD_CAP.as_secs();
/// Dryf zegara w sekundach.
pub const DRIFT: i64 = CLOCK_DRIFT.as_secs() as i64;
/// Czas bloku 1 w sekundach od epoki; kolejne bloki co 5 s.
pub const START: i64 = 1_800_000_000;

pub fn validators(names: &[&str]) -> Vec<Validator> {
    names
        .iter()
        .map(|name| Validator::new(name).voting_power(50))
        .collect()
}

pub fn time(height: u64) -> Time {
    Time::from_unix_timestamp(START + 5 * height as i64, 0).unwrap()
}

/// Czas bloku `height` przesunięty o `seconds` (ujemne: wcześniej).
pub fn shifted(height: u64, seconds: i64) -> Time {
    Time::from_unix_timestamp(START + 5 * height as i64 + seconds, 0).unwrap()
}

pub fn after(height: u64, seconds: u64) -> Time {
    (time(height) + Duration::from_secs(seconds)).unwrap()
}

pub fn header(height: u64, vals: &[Validator], next: &[Validator]) -> Header {
    Header::new(vals)
        .height(height)
        .chain_id(CHAIN)
        .next_validators(next)
        .time(time(height))
}

/// Blok wysokości `height` zbioru `vals` z następnym `next`, podpisany przez `signers`.
pub fn signed_by(
    height: u64,
    vals: &[Validator],
    next: &[Validator],
    signers: &[Validator],
) -> LightBlock {
    let header = header(height, vals, next);
    let votes = signers
        .iter()
        .map(|signer| Vote::new(signer.clone(), header.clone()))
        .collect();
    let commit = Commit::new_with_votes(header.clone(), 1, votes);
    convert(
        tendermint_testgen::LightBlock::new(header, commit)
            .validators(vals)
            .next_validators(next),
        signers,
    )
}

/// Blok wysokości `height` zbioru `vals` z następnym `next`, podpisany przez cały zbiór.
pub fn block(height: u64, vals: &[Validator], next: &[Validator]) -> LightBlock {
    let header = header(height, vals, next);
    convert(
        tendermint_testgen::LightBlock::new(header.clone(), Commit::new(header, 1))
            .validators(vals)
            .next_validators(next),
        vals,
    )
}

/// Blok z testgen z `consensus_hash` protokołu (testgen wpisuje tam skrót walidatorów),
/// podpisany od nowa przez tych z `signers`, którzy podpisali go w testgen: głosy jak w testgen
/// (`Vote::generate`), z kluczem walidatora testgen.
pub fn convert(block: tendermint_testgen::LightBlock, signers: &[Validator]) -> LightBlock {
    let block = block.generate().unwrap();
    let mut header = block.signed_header.header;
    header.consensus_hash = Hash::Sha256(CONSENSUS_HASH);
    let id = tm_block::Id {
        hash: header.hash(),
        part_set_header: tm_block::parts::Header::new(1, header.hash()).unwrap(),
    };
    let mut commit = block.signed_header.commit;
    commit.block_id = id;
    for (index, signature) in commit.signatures.iter_mut().enumerate() {
        let CommitSig::BlockIdFlagCommit {
            validator_address,
            timestamp,
            signature,
        } = signature
        else {
            continue;
        };
        let signer = signers
            .iter()
            .find(|signer| signer.generate().unwrap().address == *validator_address)
            .expect("a signer of the commit");
        let vote = vote::Vote {
            vote_type: vote::Type::Precommit,
            height: header.height,
            round: commit.round,
            block_id: Some(id),
            timestamp: Some(*timestamp),
            validator_address: *validator_address,
            validator_index: ValidatorIndex::try_from(index as u32).unwrap(),
            // Miejsce na podpis jak w testgen: SignedVote bierze tylko głos z podpisem, a bajty do
            // podpisu go nie obejmują.
            signature: tendermint::Signature::new(vec![0; 64]).unwrap(),
            extension: vec![],
            extension_signature: None,
        };
        let bytes = SignedVote::from_vote(vote, header.chain_id.clone())
            .unwrap()
            .sign_bytes();
        let key =
            ed25519_consensus::SigningKey::try_from(signer.get_private_key().unwrap()).unwrap();
        *signature = Some(key.sign(&bytes).into());
    }
    LightBlock::new(
        SignedHeader::new(header, commit).unwrap(),
        block.validators,
        block.next_validators,
        block.provider,
    )
}

pub fn checkpoint(block: &LightBlock) -> Checkpoint {
    let header = &block.signed_header.header;
    Checkpoint {
        chain_id: header.chain_id.to_string(),
        height: header.height.value(),
        hash: header.hash().as_bytes().try_into().unwrap(),
    }
}

pub fn trusted(block: LightBlock) -> Trusted {
    let height = block.signed_header.header.height.value();
    light::enter(&checkpoint(&block), block, period(), after(height, 1)).unwrap()
}

/// Łańcuch nagłówków podpisany przez CometBFT (wektor Go `testdata/light/headers.json`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CometHeaders {
    #[allow(dead_code)]
    description: String,
    chain_id: String,
    blocks: Vec<CometBlock>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CometBlock {
    hash: String,
    signed_header: SignedHeader,
    validators: Vec<tendermint::validator::Info>,
    next_validators: Vec<tendermint::validator::Info>,
    txs: Vec<String>,
    tx_hashes: Vec<String>,
    results: Vec<CometResult>,
}

/// Wynik transakcji jak w `/block_results`, z polami, których skrót wyników nie obejmuje.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CometResult {
    code: u32,
    data: String,
    gas_wanted: i64,
    gas_used: i64,
    #[allow(dead_code)]
    log: String,
    #[allow(dead_code)]
    info: String,
    #[allow(dead_code)]
    codespace: String,
}

/// Blok wektora CometBFT: blok lekkiego klienta, skrót nagłówka policzony przez CometBFT,
/// transakcje, ich skróty i wyniki.
pub struct Comet {
    pub block: LightBlock,
    pub hash: String,
    pub txs: Vec<Vec<u8>>,
    pub tx_hashes: Vec<[u8; 32]>,
    pub outcomes: Vec<Outcome>,
}

/// Bloki wektora CometBFT i chain-id; indeks = wysokość (blok 0 to kopia bloku 1, nieużywana).
pub fn comet() -> (Vec<Comet>, String) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/light/headers.json"
    );
    let vector: CometHeaders = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut blocks: Vec<Comet> = vector
        .blocks
        .into_iter()
        .map(|block| Comet {
            block: LightBlock::new(
                block.signed_header,
                Set::without_proposer(block.validators),
                Set::without_proposer(block.next_validators),
                tendermint::node::Id::new([0; 20]),
            ),
            hash: block.hash,
            txs: block
                .txs
                .iter()
                .map(|tx| hex::decode(tx).unwrap())
                .collect(),
            tx_hashes: block
                .tx_hashes
                .iter()
                .map(|hash| hex::decode(hash).unwrap().try_into().unwrap())
                .collect(),
            outcomes: block
                .results
                .into_iter()
                .map(|result| Outcome {
                    code: result.code,
                    data: hex::decode(result.data).unwrap(),
                    gas_wanted: result.gas_wanted,
                    gas_used: result.gas_used,
                })
                .collect(),
        })
        .collect();
    let first = Comet {
        block: blocks[0].block.clone(),
        hash: blocks[0].hash.clone(),
        txs: blocks[0].txs.clone(),
        tx_hashes: blocks[0].tx_hashes.clone(),
        outcomes: blocks[0].outcomes.clone(),
    };
    blocks.insert(0, first);
    (blocks, vector.chain_id)
}

/// Bloki wektora CometBFT, skróty ich nagłówków policzone przez CometBFT i chain-id; indeks =
/// wysokość.
pub fn comet_chain() -> (Vec<LightBlock>, Vec<String>, String) {
    let (blocks, chain_id) = comet();
    let hashes = blocks.iter().map(|block| block.hash.clone()).collect();
    (
        blocks.into_iter().map(|block| block.block).collect(),
        hashes,
        chain_id,
    )
}

/// Chwila po wszystkich blokach wektora CometBFT (blok 8 ma czas 2027-01-01T00:00:40Z).
pub fn comet_now() -> Time {
    "2027-01-01T00:01:00Z".parse().unwrap()
}

/// Wchodzi do zaufania z bloku wektora CometBFT.
pub fn trusted_at(block: &LightBlock) -> Trusted {
    light::enter(&checkpoint(block), block.clone(), period(), comet_now()).unwrap()
}

/// Nagłówek bloku CometBFT na zaufanym łańcuchu (sam zaufany).
pub fn linked_at(block: &LightBlock) -> Linked {
    Linked::from(&trusted_at(block))
}
