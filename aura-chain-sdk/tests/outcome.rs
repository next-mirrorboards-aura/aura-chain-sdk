//! Wynik transakcji z dowodem: skróty bloku i wyników z wektorów Go (CometBFT) oraz dowody na
//! łańcuchu nagłówków podpisanym przez CometBFT.

mod common;

use aura_chain_sdk::light::Linked;
use aura_chain_sdk::outcome::{self, Outcome, OutcomeError, Proven};
use common::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Results {
    #[allow(dead_code)]
    description: String,
    blocks: Vec<Block>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Block {
    name: String,
    txs: Vec<String>,
    tx_hashes: Vec<String>,
    results: Vec<Result>,
    data_hash: String,
    last_results_hash: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Result {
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

fn hash(text: &str) -> [u8; 32] {
    hex::decode(text).unwrap().try_into().unwrap()
}

#[test]
fn the_block_and_results_hashes_are_those_cometbft_computes() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/light/results.json"
    );
    let vector: Results = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert!(vector.blocks.iter().any(|block| block.txs.is_empty()));
    for block in vector.blocks {
        let hashes: Vec<[u8; 32]> = block.tx_hashes.iter().map(|text| hash(text)).collect();
        for (tx, expected) in block.txs.iter().zip(&hashes) {
            let tx = hex::decode(tx).unwrap();
            assert_eq!(
                <[u8; 32]>::from(Sha256::digest(&tx)),
                *expected,
                "{}",
                block.name
            );
        }
        let outcomes: Vec<Outcome> = block
            .results
            .into_iter()
            .map(|result| Outcome {
                code: result.code,
                data: hex::decode(result.data).unwrap(),
                gas_wanted: result.gas_wanted,
                gas_used: result.gas_used,
            })
            .collect();
        assert_eq!(
            outcome::data_hash(&hashes),
            hash(&block.data_hash),
            "{}",
            block.name
        );
        assert_eq!(
            outcome::results_hash(&outcomes),
            hash(&block.last_results_hash),
            "{}",
            block.name
        );
    }
}

#[test]
fn every_transaction_of_a_cometbft_block_is_proven_with_its_result() {
    let (chain, _) = comet();
    let mut proven = 0;
    for height in 1..chain.len() - 1 {
        let block = chain[height].block.signed_header.header.clone();
        let next = linked_at(&chain[height + 1].block);
        let Comet {
            txs,
            tx_hashes,
            outcomes,
            ..
        } = &chain[height];
        for tx in txs {
            let tx: [u8; 32] = Sha256::digest(tx).into();
            let indices: Vec<usize> = (0..txs.len())
                .filter(|index| <[u8; 32]>::from(Sha256::digest(&txs[*index])) == tx)
                .collect();
            // Skutkiem jest wystąpienie z kodem 0, a gdy go nie ma, pierwsze.
            let index = indices
                .iter()
                .copied()
                .find(|index| outcomes[*index].code == 0)
                .unwrap_or(indices[0]);
            assert_eq!(
                outcome::prove(&block, &next, tx_hashes, outcomes, &tx),
                Ok(Proven {
                    height: height as u64,
                    index,
                    indices,
                    outcome: outcomes[index].clone(),
                })
            );
            proven += 1;
        }
        // Transakcji spoza bloku nie ma w nim, także w bloku pustym.
        assert_eq!(
            outcome::prove(&block, &next, tx_hashes, outcomes, &[0xee; 32]),
            Err(OutcomeError::NotInBlock {
                height: height as u64
            })
        );
    }
    assert_eq!(proven, 2 + 3 + 4 + 6);
}

#[test]
fn a_transaction_twice_in_a_block_has_the_result_of_its_success() {
    let (chain, _) = comet();
    let prove = |height: usize, index: usize| {
        let block = chain[height].block.signed_header.header.clone();
        let next = linked_at(&chain[height + 1].block);
        let Comet {
            tx_hashes,
            outcomes,
            ..
        } = &chain[height];
        outcome::prove(&block, &next, tx_hashes, outcomes, &tx_hashes[index]).unwrap()
    };

    // Wysokość 3: przechodzi pierwsze wystąpienie, powtórka pada.
    let first = prove(3, 0);
    assert_eq!((first.index, first.indices), (0, vec![0, 2]));
    assert_eq!(first.outcome.code, 0);
    assert_ne!(chain[3].outcomes[2].code, 0);

    // Wysokość 7: pierwsze wystąpienie pada, powtórka na końcu przechodzi.
    let last = prove(7, 1);
    assert_eq!((last.index, last.indices), (5, vec![1, 5]));
    assert_eq!(last.outcome, chain[7].outcomes[5]);
    assert_eq!(last.outcome.code, 0);
    assert_ne!(chain[7].outcomes[1].code, 0);

    // Wysokość 5: oba wystąpienia padają, skutkiem jest pierwsze.
    let failed = prove(5, 1);
    assert_eq!((failed.index, failed.indices), (1, vec![1, 3]));
    assert_ne!(failed.outcome.code, 0);
    assert_ne!(chain[5].outcomes[3], chain[5].outcomes[1]);

    // Wysokość 2: oba przechodzą (przy sekwencjach niemożliwe), skutkiem jest pierwsze.
    let twice = prove(2, 0);
    assert_eq!((twice.index, twice.indices), (0, vec![0, 1]));
    assert_eq!(twice.outcome, chain[2].outcomes[0]);
    assert_ne!(chain[2].outcomes[1], chain[2].outcomes[0]);

    // Bez powtórki jedna pozycja.
    let single = prove(7, 2);
    assert_eq!((single.index, single.indices), (2, vec![2]));
}

#[test]
fn a_result_is_not_proven_with_other_headers_transactions_or_results() {
    let (chain, _) = comet();
    // Blok 5 ma cztery transakcje (druga powtórzona na końcu), a zbiór walidatorów zmienia się przed nim (A do 4, B od 5).
    let Comet {
        tx_hashes,
        outcomes,
        ..
    } = &chain[5];
    let block = chain[5].block.signed_header.header.clone();
    let next = linked_at(&chain[6].block);
    let tx = tx_hashes[1];
    let prove = |hashes: &[[u8; 32]], outcomes: &[Outcome]| {
        outcome::prove(&block, &next, hashes, outcomes, &tx)
    };
    assert_eq!(prove(tx_hashes, outcomes).unwrap().index, 1);

    // Nagłówek nie z następnej wysokości.
    assert_eq!(
        outcome::prove(
            &block,
            &linked_at(&chain[7].block),
            tx_hashes,
            outcomes,
            &tx
        ),
        Err(OutcomeError::NotNext { height: 5, next: 7 })
    );
    assert_eq!(
        outcome::prove(
            &block,
            &linked_at(&chain[5].block),
            tx_hashes,
            outcomes,
            &tx
        ),
        Err(OutcomeError::NotNext { height: 5, next: 5 })
    );

    // Nagłówek wysokości 6 z innego łańcucha nie wskazuje bloku 5.
    let a = validators(&["a1", "a2", "a3"]);
    let other = Linked::from(&trusted(common::block(6, &a, &a)));
    assert_eq!(
        outcome::prove(&block, &other, tx_hashes, outcomes, &tx),
        Err(OutcomeError::NotLinked { height: 5, next: 6 })
    );

    // Lista bez jednej transakcji albo bez jednego wyniku.
    assert_eq!(
        prove(&tx_hashes[..2], &outcomes[..2]),
        Err(OutcomeError::DataHash { height: 5 })
    );
    assert_eq!(
        prove(tx_hashes, &outcomes[..2]),
        Err(OutcomeError::Count {
            height: 5,
            txs: 4,
            results: 2
        })
    );

    // Transakcje w innej kolejności albo jedna podmieniona.
    let mut swapped = tx_hashes.clone();
    swapped.swap(0, 2);
    assert_eq!(
        prove(&swapped, outcomes),
        Err(OutcomeError::DataHash { height: 5 })
    );
    let mut forged = tx_hashes.clone();
    forged[0][31] ^= 1;
    assert_eq!(
        prove(&forged, outcomes),
        Err(OutcomeError::DataHash { height: 5 })
    );

    // Każde pole deterministyczne wyniku jest pod skrótem.
    let changes: [fn(&mut Outcome); 4] = [
        |outcome| outcome.code += 1,
        |outcome| outcome.data.push(0),
        |outcome| outcome.gas_wanted += 1,
        |outcome| outcome.gas_used += 1,
    ];
    for change in changes {
        let mut changed = outcomes.clone();
        change(&mut changed[1]);
        assert_eq!(
            prove(tx_hashes, &changed),
            Err(OutcomeError::ResultsHash { height: 5 })
        );
    }
    let mut swapped = outcomes.clone();
    swapped.swap(0, 1);
    assert_eq!(
        prove(tx_hashes, &swapped),
        Err(OutcomeError::ResultsHash { height: 5 })
    );
}
