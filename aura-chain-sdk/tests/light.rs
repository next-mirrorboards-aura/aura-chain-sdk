//! Lekki klient: wejście z punktu kontrolnego, odświeżenie z bisekcją i odmowy, na blokach
//! podpisanych prawdziwymi kluczami ed25519 (tendermint-testgen).

mod common;

use std::time::Duration;

use aura_chain_sdk::light::{
    self, Anchor, BLOCK_MAX_BYTES, BLOCK_MAX_GAS, BLOCK_MAX_TXS, BlockBytes, CONSENSUS_HASH,
    Checkpoint, LightError, Linked, MAX_BACK, MAX_BLOCKS, MAX_VALIDATORS, OUTCOMES_LIMIT,
    RESPONSE_GAS_PER_BYTE, Step, TRUST_PERIOD_CAP, TrustPeriod, Trusted, Update,
};
use aura_chain_testing::blocks::{corrupt, corrupt_at};
use common::*;
use serde::Deserialize;
use tendermint::Time;
use tendermint::block::CommitSig;
use tendermint::block::signed_header::SignedHeader;
use tendermint::validator::Set;
use tendermint::vote::Power;
use tendermint_light_client_verifier::options::Options;
use tendermint_light_client_verifier::types::{LightBlock, TrustThreshold};
use tendermint_light_client_verifier::{ProdVerifier, Verdict, Verifier};
use tendermint_testgen::{Commit, Generator, Header, Validator};

/// Wysokość, do której dochodzi odświeżenie zbioru zmienianego co blok, zanim skończą mu się bloki.
const REACHED: u64 = 32;

/// Cofnięty zegar `now` wobec nagłówka `height` łańcucha testów.
fn behind(height: u64, now: Time) -> LightError {
    LightError::ClockBehind {
        height,
        time: time(height),
        now,
    }
}

/// Odmowa weryfikatora dla wysokości `height` z powodem, który zawiera `text`.
#[track_caller]
fn invalid(error: LightError, height: u64, text: &str) {
    match &error {
        LightError::Invalid {
            height: got,
            reason,
        } if *got == height && reason.contains(text) => {}
        _ => panic!("not an invalid header {height} with {text:?}: {error:?}"),
    }
}

/// Prowadzi odświeżenie do końca, biorąc bloki z `chain` (indeks = wysokość), i zwraca
/// zaufany wynik oraz wysokości, o które prosiło.
fn run(
    trusted: Trusted,
    target: u64,
    chain: &[LightBlock],
    now: Time,
) -> (Result<Trusted, LightError>, Vec<u64>) {
    let (done, fetched, _) = run_keeping(trusted, target, chain, now);
    (done, fetched)
}

/// Jak [`run`], ale zwraca też najwyższy nagłówek, któremu odświeżenie zaufało.
fn run_keeping(
    trusted: Trusted,
    target: u64,
    chain: &[LightBlock],
    now: Time,
) -> (Result<Trusted, LightError>, Vec<u64>, Trusted) {
    let mut fetched = Vec::new();
    let (mut update, mut step) = Update::new(trusted, target, period(), now).unwrap();
    loop {
        match step {
            Step::Done(trusted) => {
                let reached = update.trusted().clone();
                return (Ok(*trusted), fetched, reached);
            }
            Step::Fetch(height) => {
                fetched.push(height);
                match update.feed(chain[height as usize].clone(), now) {
                    Ok(next) => step = next,
                    Err(error) => return (Err(error), fetched, update.trusted().clone()),
                }
            }
        }
    }
}

#[test]
fn the_trust_period_is_the_shorter_of_14_days_and_two_thirds_of_unbonding() {
    let of = |days: u64| TrustPeriod::of_unbonding(Duration::from_secs(days * DAY)).duration();
    assert_eq!(of(21), TRUST_PERIOD_CAP);
    assert_eq!(of(30), TRUST_PERIOD_CAP);
    assert_eq!(of(15), Duration::from_secs(10 * DAY));
    assert_eq!(
        TrustPeriod::of_unbonding(Duration::from_secs(21 * DAY - 3)).duration(),
        Duration::from_secs(14 * DAY - 2)
    );
    // Największe odwiązanie nie przepełnia rachunku.
    assert_eq!(
        TrustPeriod::of_unbonding(Duration::MAX).duration(),
        TRUST_PERIOD_CAP
    );
}

/// Blok przechodzi przez bajty protobuf bez zmian, a bajty, które nie są postacią kanoniczną
/// (dodatkowe pole, którego dekoder nie zna, albo śmieci), to odmowa z nazwą części.
#[test]
fn a_block_reads_back_only_from_its_canonical_bytes() {
    let a = validators(&["a1", "a2", "a3"]);
    let b = validators(&["b1"]);
    let block = block(10, &a, &b);
    let bytes = BlockBytes::of(&block);
    let unknown_field = |mut part: Vec<u8>| {
        part.extend([0xf8, 0x07, 0x01]);
        part
    };
    // Dostawca (`provider`) nie należy do bloku: bajty go nie niosą.
    let back = bytes.block().unwrap();
    assert_eq!(back.signed_header, block.signed_header);
    assert_eq!(back.validators, block.validators);
    assert_eq!(back.next_validators, block.next_validators);
    assert_eq!(BlockBytes::of(&back), bytes);
    let header = light::header_bytes(&block.signed_header.header);
    assert_eq!(
        light::header_of_bytes(&header).unwrap(),
        block.signed_header.header
    );
    assert_eq!(
        light::header_of_bytes(&unknown_field(header)),
        Err(LightError::Bytes { what: "header" })
    );
    for (bytes, what) in [
        (
            BlockBytes {
                signed_header: unknown_field(bytes.signed_header.clone()),
                ..bytes.clone()
            },
            "signed header",
        ),
        (
            BlockBytes {
                validators: unknown_field(bytes.validators.clone()),
                ..bytes.clone()
            },
            "validators",
        ),
        (
            BlockBytes {
                next_validators: vec![0xff],
                ..bytes.clone()
            },
            "next validators",
        ),
    ] {
        assert_eq!(bytes.block(), Err(LightError::Bytes { what }));
    }
}

#[test]
fn the_checkpoint_block_enters_with_its_chain_height_and_hash() {
    let a = validators(&["a1", "a2", "a3"]);
    let first = block(10, &a, &a);
    let point = checkpoint(&first);
    let trusted = light::enter(&point, first.clone(), period(), after(10, 1)).unwrap();
    assert_eq!(trusted.height(), 10);
    assert_eq!(trusted.chain_id(), CHAIN);
    assert_eq!(trusted.hash().as_bytes(), point.hash);
    assert_eq!(trusted.time(), time(10));
    assert_eq!(trusted.block(), &first);

    let refuse = |point: Checkpoint, block: LightBlock, now: Time| {
        light::enter(&point, block, period(), now).unwrap_err()
    };
    let other = Checkpoint {
        chain_id: "other".into(),
        ..point.clone()
    };
    assert!(
        matches!(refuse(other, first.clone(), after(10, 1)), LightError::NotTheCheckpoint(text) if text.contains("chain-id"))
    );
    let higher = Checkpoint {
        height: 11,
        ..point.clone()
    };
    assert!(
        matches!(refuse(higher, first.clone(), after(10, 1)), LightError::NotTheCheckpoint(text) if text.contains("height 10"))
    );
    let mut hash = point.hash;
    hash[0] ^= 1;
    let forged = Checkpoint {
        hash,
        ..point.clone()
    };
    assert!(
        matches!(refuse(forged, first.clone(), after(10, 1)), LightError::NotTheCheckpoint(text) if text.contains("hash"))
    );

    // Za stary i z zegarem cofniętym poniżej czasu nagłówka.
    assert_eq!(
        refuse(point.clone(), first.clone(), after(10, PERIOD)),
        LightError::Expired { height: 10 }
    );
    let before = shifted(10, -DRIFT - 1);
    assert_eq!(
        refuse(point.clone(), first.clone(), before),
        behind(10, shifted(10, -DRIFT - 1))
    );
    let within = shifted(10, -DRIFT);
    light::enter(&point, first, period(), within).unwrap();
}

#[test]
fn the_checkpoint_needs_two_thirds_of_its_validators() {
    let a = validators(&["a1", "a2", "a3"]);
    let short = signed_by(10, &a, &a, &a[..2]);
    let error = light::enter(&checkpoint(&short), short, period(), after(10, 1)).unwrap_err();
    invalid(
        error,
        10,
        "insufficient signers overlap: VotingPower(total=150 tallied=100 trust_threshold=2/3)",
    );

    // Zbiór następny inny niż w nagłówku: skrót się nie zgadza.
    let b = validators(&["b1", "b2", "b3"]);
    let mut swapped = block(10, &a, &a);
    swapped.next_validators = block(10, &b, &b).validators;
    let error = light::enter(&checkpoint(&swapped), swapped, period(), after(10, 1)).unwrap_err();
    invalid(error, 10, "invalid next validator set");
}

#[test]
fn validators_with_foreign_or_repeated_addresses_are_refused() {
    let a = validators(&["a1", "a2", "a3"]);
    let good = block(10, &a, &a);

    let mut repeated = good.clone();
    let mut infos = repeated.validators.validators().clone();
    infos.push(infos[0].clone());
    repeated.validators = Set::without_proposer(infos);
    let error = light::enter(&checkpoint(&repeated), repeated, period(), after(10, 1)).unwrap_err();
    assert!(
        matches!(&error, LightError::Validators { height: 10, reason } if reason.contains("twice")),
        "{error}"
    );

    let mut foreign = good.clone();
    let mut infos = foreign.next_validators.validators().clone();
    infos[1].address = infos[0].address;
    foreign.next_validators = Set::without_proposer(infos);
    let error = light::enter(&checkpoint(&foreign), foreign, period(), after(10, 1)).unwrap_err();
    assert!(
        matches!(&error, LightError::Validators { height: 10, reason } if reason.contains("not the address of its key")),
        "{error}"
    );

    // Ten sam klucz pod dwoma adresami: adres drugiego nie jest adresem jego klucza.
    let mut shared = good;
    let mut infos = shared.validators.validators().clone();
    infos[1].pub_key = infos[0].pub_key;
    shared.validators = Set::without_proposer(infos);
    let error = light::enter(&checkpoint(&shared), shared, period(), after(10, 1)).unwrap_err();
    assert!(
        matches!(&error, LightError::Validators { height: 10, reason } if reason.contains("not the address of its key")),
        "{error}"
    );
}

#[test]
fn an_update_to_the_trusted_height_is_done_and_below_it_is_refused() {
    let a = validators(&["a1", "a2"]);
    let first = trusted(block(10, &a, &a));
    let (_, step) = Update::new(first.clone(), 10, period(), after(10, 1)).unwrap();
    assert_eq!(step, Step::Done(Box::new(first.clone())));
    let error = Update::new(first.clone(), 9, period(), after(10, 1)).unwrap_err();
    assert_eq!(
        error,
        LightError::Backwards {
            target: 9,
            trusted: 10
        }
    );

    // Węzeł, który stoi na zaufanej wysokości, nie przedłuża zaufania: wygasłe albo z cofniętym
    // zegarem nie odświeża się do żadnego celu.
    for target in [10, 11] {
        assert_eq!(
            Update::new(first.clone(), target, period(), after(10, PERIOD)).unwrap_err(),
            LightError::Expired { height: 10 }
        );
        assert_eq!(
            Update::new(first.clone(), target, period(), shifted(10, -DRIFT - 1)).unwrap_err(),
            behind(10, shifted(10, -DRIFT - 1))
        );
    }
    first.check(period(), after(10, PERIOD - 1)).unwrap();
    assert_eq!(
        first.check(period(), after(10, PERIOD)),
        Err(LightError::Expired { height: 10 })
    );
}

#[test]
fn the_next_height_and_a_skip_under_the_same_validators_need_one_block() {
    let a = validators(&["a1", "a2", "a3"]);
    let chain: Vec<LightBlock> = (0..=20)
        .map(|height| block(height.max(1), &a, &a))
        .collect();
    let first = trusted(chain[10].clone());

    let (next, fetched) = run(first.clone(), 11, &chain, after(11, 1));
    assert_eq!(next.unwrap().block(), &chain[11]);
    assert_eq!(fetched, [11]);

    let (skip, fetched) = run(first, 20, &chain, after(20, 1));
    let skip = skip.unwrap();
    assert_eq!(skip.height(), 20);
    assert_eq!(
        skip.app_hash(),
        chain[20].signed_header.header.app_hash.as_bytes()
    );
    assert_eq!(fetched, [20]);
}

#[test]
fn a_new_validator_set_is_reached_by_bisection() {
    let a = validators(&["a1", "a2", "a3"]);
    let b = validators(&["b1", "b2", "b3"]);
    // Do wysokości 2 podpisuje A; blok 2 zapowiada B, od 3 podpisuje B.
    let chain: Vec<LightBlock> = (0..=5)
        .map(|height| match height {
            0..=1 => block(1, &a, &a),
            2 => block(height, &a, &b),
            _ => block(height, &b, &b),
        })
        .collect();
    let (done, fetched) = run(trusted(chain[1].clone()), 5, &chain, after(5, 1));
    assert_eq!(done.unwrap().block(), &chain[5]);
    assert_eq!(fetched, [5, 3, 2]);
}

#[test]
fn a_validator_set_that_changes_every_block_runs_out_of_blocks() {
    // Każda wysokość ma nowy zbiór, więc żaden skok nie przechodzi i odświeżenie pobiera każdą
    // wysokość po drodze.
    let last = MAX_BLOCKS as u64 + 2;
    let sets: Vec<Vec<Validator>> = (0..=last + 1)
        .map(|height| validators(&[&format!("v{height}a"), &format!("v{height}b")]))
        .collect();
    let chain: Vec<LightBlock> = (0..=last)
        .map(|height| {
            let height = height.max(1);
            block(height, &sets[height as usize], &sets[height as usize + 1])
        })
        .collect();
    let (done, fetched, reached) =
        run_keeping(trusted(chain[1].clone()), last, &chain, after(last, 1));
    assert_eq!(done.unwrap_err(), LightError::TooManyBlocks);
    assert_eq!(fetched.len(), MAX_BLOCKS);
    // Postęp zostaje: następne odświeżenie zaczyna od niego i dochodzi do celu.
    assert_eq!(reached.height(), REACHED);
    assert_eq!(reached.block(), &chain[REACHED as usize]);
    let (done, _) = run(reached, last, &chain, after(last, 1));
    assert_eq!(done.unwrap().block(), &chain[last as usize]);

    let (done, fetched) = run(trusted(chain[1].clone()), 5, &chain, after(5, 1));
    assert_eq!(done.unwrap().block(), &chain[5]);
    assert_eq!(fetched, [5, 3, 2, 4]);
}

#[test]
fn a_skip_without_a_third_of_the_trusted_power_is_not_trusted() {
    let a = validators(&["a1", "a2", "a3"]);
    let b = validators(&["b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8"]);
    // Cel podpisany przez +2/3 nowego zbioru, z jednym walidatorem A z ośmiu: bez +1/3
    // zaufanego zbioru skok nie przechodzi, a blok pośredni jest sfałszowany.
    let mut mixed = b[..7].to_vec();
    mixed.push(a[0].clone());
    let chain: Vec<LightBlock> = (0..=9)
        .map(|height| match height {
            0..=1 => block(1, &a, &a),
            _ => block(height, &mixed, &mixed),
        })
        .collect();
    let (done, fetched) = run(trusted(chain[1].clone()), 9, &chain, after(9, 1));
    // Blok 2 zapowiada zbiór, którego nagłówek 1 nie zapowiedział: sfałszowana zmiana zbioru.
    invalid(done.unwrap_err(), 2, "invalid next validator set");
    assert_eq!(fetched, [9, 5, 3, 2]);
}

#[test]
fn forged_blocks_are_refused() {
    let a = validators(&["a1", "a2", "a3"]);
    let b = validators(&["b1", "b2", "b3"]);
    let chain: Vec<LightBlock> = (0..=12)
        .map(|height| block(height.max(1), &a, &a))
        .collect();
    let first = trusted(chain[10].clone());
    let feed = |block: LightBlock, now: Time| {
        let height = block.signed_header.header.height.value();
        let (mut update, _) = Update::new(first.clone(), height, period(), after(10, 1)).unwrap();
        update.feed(block, now)
    };

    // Za mało podpisów następnego bloku.
    let short = signed_by(11, &a, &a, &a[..2]);
    invalid(
        feed(short, after(11, 1)).unwrap_err(),
        11,
        "insufficient signers overlap: VotingPower(total=150 tallied=100 trust_threshold=2/3)",
    );

    // Zbiór następny podmieniony (H3): nie zgadza się ze skrótem nagłówka.
    let mut swapped = chain[11].clone();
    swapped.next_validators = block(11, &b, &b).validators;
    invalid(
        feed(swapped, after(11, 1)).unwrap_err(),
        11,
        "invalid next validator set",
    );

    // Adres walidatora nie z jego klucza: odmowa zbioru, zanim weryfikator policzy skróty.
    let mut foreign = chain[11].clone();
    let mut infos = foreign.validators.validators().clone();
    infos[1].address = infos[0].address;
    foreign.validators = Set::without_proposer(infos);
    assert!(matches!(
        feed(foreign, after(11, 1)),
        Err(LightError::Validators { height: 11, reason }) if reason.contains("not the address of its key")
    ));

    // Inny chain-id.
    let header = Header::new(&a)
        .height(11)
        .chain_id("other")
        .next_validators(&a)
        .time(time(11));
    let other = signed(
        tendermint_testgen::LightBlock::new(header.clone(), Commit::new(header, 1)),
        &a,
        None,
    );
    invalid(
        feed(other, after(11, 1)).unwrap_err(),
        11,
        "chain-id mismatch: got=other expected=aura-light-test",
    );

    // Zegar dzwoniącego spóźniony o 5 s względem walidatorów to zwykła różnica zegarów.
    feed(chain[11].clone(), shifted(11, -5)).unwrap();

    // Z przyszłości: czas nagłówka dalej niż dryf przed `now`. Podpisany przez zaufanych
    // walidatorów to cofnięty zegar, a z podpisem, który się nie zgadza, to odmowa węzła.
    let early = shifted(12, -DRIFT - 1);
    assert_eq!(
        feed(chain[12].clone(), early),
        Err(LightError::ClockBehind {
            height: 12,
            time: time(12),
            now: early,
        })
    );
    feed(chain[12].clone(), shifted(12, -DRIFT + 1)).unwrap();
    // Następny blok tak samo: zbiór następny zaufanego nagłówka podpisał nagłówek z przyszłości.
    let back = shifted(11, -DRIFT - 1);
    assert_eq!(feed(chain[11].clone(), back), Err(behind(11, back)));
    let future = LightError::FromTheFuture {
        height: 12,
        time: time(12),
        now: early,
    };
    let mut forged = chain[12].clone();
    corrupt(&mut forged, "a1");
    assert_eq!(feed(forged, early), Err(future.clone()));
    assert_eq!(feed(signed_by(12, &b, &b, &b), early), Err(future));

    // Zaufany nagłówek wygasł albo zegar cofnął się poniżej niego.
    assert_eq!(
        feed(chain[11].clone(), after(10, PERIOD)),
        Err(LightError::Expired { height: 10 })
    );
    let back = shifted(10, -DRIFT - 1);
    assert_eq!(feed(chain[11].clone(), back), Err(behind(10, back)));
}

#[test]
fn the_update_takes_only_the_height_it_asked_for_and_ends_once() {
    let a = validators(&["a1", "a2"]);
    let chain: Vec<LightBlock> = (0..=12)
        .map(|height| block(height.max(1), &a, &a))
        .collect();
    let (mut update, step) =
        Update::new(trusted(chain[10].clone()), 12, period(), after(12, 1)).unwrap();
    assert_eq!(step, Step::Fetch(12));
    assert_eq!(
        update.feed(chain[11].clone(), after(12, 1)),
        Err(LightError::WrongHeight {
            wanted: 12,
            got: 11
        })
    );
    // Po odmowie automat nie prosi już o nic.
    assert_eq!(
        update.feed(chain[12].clone(), after(12, 1)),
        Err(LightError::Over)
    );

    let (mut update, _) =
        Update::new(trusted(chain[10].clone()), 12, period(), after(12, 1)).unwrap();
    assert!(matches!(
        update.feed(chain[12].clone(), after(12, 1)),
        Ok(Step::Done(_))
    ));
    assert_eq!(
        update.feed(chain[12].clone(), after(12, 1)),
        Err(LightError::Over)
    );
}

#[test]
fn a_skip_needs_only_more_than_a_third_of_the_trusted_power() {
    let a = validators(&["a1", "a2", "a3"]);
    // Cel podpisują a1 i a2 (2/3 mocy zaufanego zbioru, więcej niż 1/3, ale nie więcej niż 2/3)
    // oraz trzech nowych walidatorów.
    let mixed = validators(&["a1", "a2", "b1", "b2", "b3"]);
    let chain: Vec<LightBlock> = (0..=9)
        .map(|height| match height {
            0..=1 => block(1, &a, &a),
            _ => block(height, &mixed, &mixed),
        })
        .collect();
    let (done, fetched) = run(trusted(chain[1].clone()), 9, &chain, after(9, 1));
    assert_eq!(done.unwrap().block(), &chain[9]);
    assert_eq!(fetched, [9]);

    // 2/5 mocy zaufanego zbioru (między 1/3 a 1/2) też wystarcza na jeden skok.
    let five = validators(&["a1", "a2", "a3", "a4", "a5"]);
    let chain: Vec<LightBlock> = (0..=9)
        .map(|height| match height {
            0..=1 => block(1, &five, &five),
            _ => block(height, &mixed, &mixed),
        })
        .collect();
    let (done, fetched) = run(trusted(chain[1].clone()), 9, &chain, after(9, 1));
    assert_eq!(done.unwrap().block(), &chain[9]);
    assert_eq!(fetched, [9]);
}

#[test]
fn a_skip_that_cannot_reach_a_third_of_the_trusted_power_skips_the_signatures() {
    // Cel CometBFT z zepsutym podpisem, bez nikogo z zaufanego zbioru: bez wstępnego testu
    // weryfikator sprawdziłby podpisy i odmówił, z nim od razu jest bisekcja (a nagłówek wraca do
    // weryfikatora, gdy zaufanie dojdzie do sąsiedniej wysokości).
    let (chain, _, _) = comet_chain();
    let mut forged = chain[8].clone();
    let signer = forged.validators.validators()[0].address;
    corrupt_at(&mut forged, signer);
    let (mut update, _) = Update::new(trusted_at(&chain[1]), 8, period(), comet_now()).unwrap();
    assert_eq!(update.feed(forged.clone(), comet_now()), Ok(Step::Fetch(4)));
    // Ten sam cel sprawdzony z sąsiedniej wysokości: odmowa podpisu.
    let (mut update, _) = Update::new(trusted_at(&chain[7]), 8, period(), comet_now()).unwrap();
    invalid(
        update.feed(forged, comet_now()).unwrap_err(),
        8,
        "signature",
    );

    // Dokładnie 1/3 mocy zaufanego zbioru to jeszcze bez szans: bisekcja, choć podpis b1 jest
    // zepsuty.
    let a = validators(&["a1", "a2", "a3"]);
    let third = validators(&["a1", "b1", "b2"]);
    let mut target = block(10, &third, &third);
    corrupt(&mut target, "b1");
    let (mut update, _) =
        Update::new(trusted(block(1, &a, &a)), 10, period(), after(10, 1)).unwrap();
    assert_eq!(update.feed(target, after(10, 1)), Ok(Step::Fetch(5)));
    // Ponad 1/3: weryfikator sprawdza podpisy i odmawia.
    let more = validators(&["a1", "a2", "b1"]);
    let mut target = block(10, &more, &more);
    corrupt(&mut target, "b1");
    let (mut update, _) =
        Update::new(trusted(block(1, &a, &a)), 10, period(), after(10, 1)).unwrap();
    invalid(
        update.feed(target, after(10, 1)).unwrap_err(),
        10,
        "signature",
    );
}

#[test]
fn a_nil_vote_of_a_trusted_validator_is_no_trust() {
    // Cel, w którym a1 i a2 z zaufanego zbioru głosują Nil, a podpis b1 jest zepsuty: bez nikogo
    // z zaufanego zbioru za blokiem skok nie ma szans, więc bisekcja bez sprawdzania podpisów.
    let a = validators(&["a1", "a2", "a3"]);
    let mixed = validators(&["a1", "a2", "b1", "b2", "b3"]);
    let mut target = block(10, &mixed, &mixed);
    corrupt(&mut target, "b1");
    for name in ["a1", "a2"] {
        let address = Validator::new(name).generate().unwrap().address;
        for signature in &mut target.signed_header.commit.signatures {
            if let CommitSig::BlockIdFlagCommit {
                validator_address,
                timestamp,
                signature: signed,
            } = signature
                && *validator_address == address
            {
                *signature = CommitSig::BlockIdFlagNil {
                    validator_address: *validator_address,
                    timestamp: *timestamp,
                    signature: signed.clone(),
                };
            }
        }
    }
    let (mut update, _) =
        Update::new(trusted(block(1, &a, &a)), 10, period(), after(10, 1)).unwrap();
    assert_eq!(update.feed(target, after(10, 1)), Ok(Step::Fetch(5)));
}

#[test]
fn a_bad_header_is_refused_at_once_even_without_a_third_of_the_trusted_power() {
    // Cel z przyszłości bez nikogo z zaufanego zbioru: odmowa od razu, nie bisekcja.
    let a = validators(&["a1", "a2", "a3"]);
    let b = validators(&["b1", "b2", "b3"]);
    let target = block(10, &b, &b);
    let (mut update, _) =
        Update::new(trusted(block(1, &a, &a)), 10, period(), after(1, 1)).unwrap();
    assert_eq!(
        update.feed(target, after(1, 1)),
        Err(LightError::FromTheFuture {
            height: 10,
            time: time(10),
            now: after(1, 1),
        })
    );
    // Zbiór niezgodny ze skrótem nagłówka.
    let mut target = block(10, &b, &b);
    target.validators = block(10, &a, &a).validators;
    let (mut update, _) =
        Update::new(trusted(block(1, &a, &a)), 10, period(), after(10, 1)).unwrap();
    invalid(
        update.feed(target, after(10, 1)).unwrap_err(),
        10,
        "validator",
    );
    // Cel z czasem wcześniejszym niż zaufany.
    let early = header(30, &b, &b).time(time(5));
    let target = signed(
        tendermint_testgen::LightBlock::new(early.clone(), Commit::new(early, 1))
            .validators(&b)
            .next_validators(&b),
        &b,
        None,
    );
    let (mut update, _) =
        Update::new(trusted(block(20, &a, &a)), 30, period(), after(30, 1)).unwrap();
    invalid(update.feed(target, after(30, 1)).unwrap_err(), 30, "time");
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Consensus {
    #[allow(dead_code)]
    description: String,
    block_max_bytes: u64,
    block_max_gas: i64,
    block_max_txs: usize,
    consensus_hash: String,
    max_validators: usize,
    outcomes_limit: usize,
    response_gas_per_byte: i64,
    trust_period_cap_seconds: u64,
}

#[test]
fn the_block_parameters_are_those_of_the_go_vector() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/light/consensus.json"
    );
    let vector: Consensus = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(vector.block_max_bytes, BLOCK_MAX_BYTES);
    assert_eq!(vector.block_max_gas, BLOCK_MAX_GAS);
    assert_eq!(vector.block_max_txs, BLOCK_MAX_TXS);
    assert_eq!(vector.consensus_hash, hex::encode(CONSENSUS_HASH));
    assert_eq!(vector.max_validators, MAX_VALIDATORS);
    assert_eq!(vector.outcomes_limit, OUTCOMES_LIMIT);
    assert_eq!(vector.response_gas_per_byte, RESPONSE_GAS_PER_BYTE);
    assert_eq!(vector.trust_period_cap_seconds, TRUST_PERIOD_CAP.as_secs());
}

#[test]
fn a_header_with_other_block_parameters_is_refused() {
    let a = validators(&["a1", "a2", "a3"]);
    // Blok testgen bez podmiany: consensus_hash to u niego skrót walidatorów.
    let header = header(10, &a, &a);
    let raw = tendermint_testgen::LightBlock::new(header.clone(), Commit::new(header, 1))
        .generate()
        .unwrap();
    let foreign = LightBlock::new(
        raw.signed_header,
        raw.validators,
        raw.next_validators,
        raw.provider,
    );
    assert_eq!(
        light::enter(
            &checkpoint(&foreign),
            foreign.clone(),
            period(),
            after(10, 1)
        ),
        Err(LightError::BlockParameters { height: 10 })
    );

    let (mut update, _) =
        Update::new(trusted(block(9, &a, &a)), 10, period(), after(10, 1)).unwrap();
    assert_eq!(
        update.feed(foreign.clone(), after(10, 1)),
        Err(LightError::BlockParameters { height: 10 })
    );
    // Podpisany nagłówek z przyszłości: najpierw parametry bloku (FW-300), dopiero potem zegar.
    let early = shifted(10, -DRIFT - 1);
    let (mut update, _) = Update::new(trusted(block(9, &a, &a)), 10, period(), early).unwrap();
    assert_eq!(
        update.feed(foreign.clone(), early),
        Err(LightError::BlockParameters { height: 10 })
    );

    // Nagłówek z innymi parametrami, którego walidatorzy nie podpisali (podmieniony AppHash):
    // to podróbka węzła, nie zmiana parametrów aury, więc odmowa weryfikatora, nie FW-300.
    let mut forged = foreign;
    forged.signed_header = SignedHeader::new(
        tendermint::block::Header {
            app_hash: tendermint::AppHash::try_from(vec![7; 32]).unwrap(),
            ..forged.signed_header.header
        },
        forged.signed_header.commit,
    )
    .unwrap();
    let (mut update, _) =
        Update::new(trusted(block(9, &a, &a)), 10, period(), after(10, 1)).unwrap();
    invalid(
        update.feed(forged, after(10, 1)).unwrap_err(),
        10,
        "invalid commit value",
    );
}

#[test]
fn a_validator_set_without_validators_power_or_with_too_many_is_refused() {
    let a = validators(&["a1", "a2", "a3"]);
    let good = block(10, &a, &a);
    let refused = |block: LightBlock| {
        let error = light::enter(&checkpoint(&block), block, period(), after(10, 1)).unwrap_err();
        match error {
            LightError::Validators { height: 10, reason } => reason,
            error => panic!("{error}"),
        }
    };

    let mut empty = good.clone();
    empty.validators = Set::without_proposer(vec![]);
    assert!(refused(empty).contains("0 validators"));

    let first = good.validators.validators()[0].clone();
    let mut many = good.clone();
    many.next_validators.validators = vec![first.clone(); MAX_VALIDATORS + 1];
    assert!(refused(many).contains(&format!("{} validators", MAX_VALIDATORS + 1)));
    // Dokładnie MAX_VALIDATORS przechodzi limit liczby (i odpada dopiero na powtórzeniu).
    let mut most = good.clone();
    most.next_validators.validators = vec![first; MAX_VALIDATORS];
    assert!(refused(most).contains("twice"));

    let mut powerless = good.clone();
    powerless.validators.validators[1].power = Power::from(0_u32);
    assert!(refused(powerless).contains("no power"));

    // Suma mocy ponad limit, także taka, która przepełniłaby u64.
    for power in [Set::MAX_TOTAL_VOTING_POWER / 2, u64::MAX / 2] {
        let mut heavy = good.clone();
        for info in &mut heavy.next_validators.validators {
            info.power = Power::try_from(power).unwrap();
        }
        assert!(refused(heavy).contains("voting power is above"));
    }
    // Suma równa limitowi przechodzi limit mocy (i odpada dopiero na skrócie zbioru).
    let mut full = good;
    let count = full.next_validators.validators.len() as u64;
    let share = Set::MAX_TOTAL_VOTING_POWER / count;
    for (index, info) in full.next_validators.validators.iter_mut().enumerate() {
        let power = if index == 0 {
            Set::MAX_TOTAL_VOTING_POWER - (count - 1) * share
        } else {
            share
        };
        info.power = Power::try_from(power).unwrap();
    }
    let error = light::enter(&checkpoint(&full), full, period(), after(10, 1)).unwrap_err();
    invalid(error, 10, "invalid next validator set");
}

#[test]
fn headers_signed_by_cometbft_are_trusted_with_its_hashes() {
    let (chain, hashes, chain_id) = comet_chain();
    for (height, block) in chain.iter().enumerate().skip(1) {
        let header = &block.signed_header.header;
        assert_eq!(header.height.value(), height as u64);
        // Skrót nagłówka i zbiorów walidatorów liczony tu jest tym, który policzył CometBFT.
        assert_eq!(header.hash().to_string(), hashes[height]);
        assert_eq!(block.validators.hash(), header.validators_hash);
        assert_eq!(block.next_validators.hash(), header.next_validators_hash);
    }

    let point = checkpoint(&chain[1]);
    assert_eq!(point.chain_id, chain_id);
    let first = light::enter(&point, chain[1].clone(), period(), comet_now()).unwrap();

    let (next, fetched) = run(first.clone(), 2, &chain, comet_now());
    assert_eq!(next.unwrap().block(), &chain[2]);
    assert_eq!(fetched, [2]);

    let (skip, fetched) = run(first.clone(), 3, &chain, comet_now());
    assert_eq!(skip.unwrap().block(), &chain[3]);
    assert_eq!(fetched, [3]);

    // Zbiór B nie ma nic wspólnego z A: do 8 przez nagłówek 4, który zapowiada B.
    let (done, fetched) = run(first, 8, &chain, comet_now());
    assert_eq!(done.unwrap().block(), &chain[8]);
    assert_eq!(fetched, [8, 4]);
}

#[test]
fn a_trusted_header_is_the_same_from_any_node_and_with_any_signatures() {
    let a = validators(&["a1", "a2", "a3", "a4"]);
    let all = block(10, &a, &a);
    let first = trusted(all.clone());

    let mut elsewhere = all;
    elsewhere.provider = tendermint::node::Id::new([7; 20]);
    assert_eq!(trusted(elsewhere), first);
    // Ten sam blok podpisany przez trzech z czterech.
    assert_eq!(trusted(signed_by(10, &a, &a, &a[..3])), first);

    assert_ne!(trusted(block(11, &a, &a)), first);
    // Ta sama wysokość, inny nagłówek.
    let b = validators(&["b1", "b2", "b3"]);
    assert_ne!(trusted(block(10, &b, &b)), first);
    let (chain, _, _) = comet_chain();
    assert_ne!(trusted_at(&chain[2]), trusted_at(&chain[1]));
}

#[test]
fn validators_from_a_node_are_checked_before_the_set_is_built() {
    let a = validators(&["a1", "a2", "a3"]);
    let good = block(10, &a, &a);
    let infos = good.validators.validators().clone();
    // Ten sam zbiór w dowolnej kolejności ma skrót z nagłówka (proponujący nie wchodzi do skrótu).
    let mut reversed = infos.clone();
    reversed.reverse();
    for infos in [infos.clone(), reversed] {
        let set = light::validators(10, infos).unwrap();
        assert_eq!(set.hash(), good.signed_header.header.validators_hash);
    }

    let refused = |infos: Vec<tendermint::validator::Info>| match light::validators(10, infos) {
        Err(LightError::Validators { height: 10, reason }) => reason,
        other => panic!("{other:?}"),
    };
    // Moc i64::MAX u jednego walidatora: `Set::new` by spanikował, tu jest odmowa.
    let mut huge = infos.clone();
    huge[0].power = Power::try_from(i64::MAX as u64).unwrap();
    assert!(refused(huge).contains("voting power is above"));
    // Suma ponad limit z mocy, z których żadna sama go nie przekracza.
    let mut sum = infos.clone();
    for info in &mut sum {
        info.power = Power::try_from(Set::MAX_TOTAL_VOTING_POWER / 2).unwrap();
    }
    assert!(refused(sum).contains("voting power is above"));
    assert!(refused(vec![]).contains("0 validators"));
    let mut twice = infos.clone();
    twice.push(infos[0].clone());
    assert!(refused(twice).contains("twice"));
    let mut foreign = infos.clone();
    foreign[0].address = infos[1].address;
    assert!(refused(foreign).contains("not the address of its key"));
    let mut powerless = infos;
    powerless[2].power = Power::from(0_u32);
    assert!(refused(powerless).contains("no power"));
}

#[test]
fn a_past_header_is_linked_only_through_the_last_block_ids_from_the_trusted_one() {
    let (chain, _, _) = comet_chain();
    let header = |height: usize| chain[height].signed_header.header.clone();
    let top = trusted_at(&chain[8]);

    let linked = top.back(&[header(7), header(6), header(5)]).unwrap();
    assert_eq!(linked.header(), &header(5));
    assert_eq!((linked.height(), linked.hash()), (5, header(5).hash()));
    assert_eq!(linked, Linked::from(&trusted_at(&chain[5])));
    assert_eq!(top.back(&[header(7)]).unwrap().height(), 7);
    // Do pierwszego nagłówka łańcucha.
    let all: Vec<_> = (1..8).rev().map(header).collect();
    assert_eq!(top.back(&all).unwrap().height(), 1);

    let unlinked =
        |headers: &[tendermint::block::Header], height: u64, text: &str| match top.back(headers) {
            Err(LightError::Unlinked {
                height: got,
                reason,
            }) if got == height && reason.contains(text) => {}
            other => panic!("not unlinked at {height} with {text:?}: {other:?}"),
        };
    // Ogniwo zerwane w środku: nagłówek 6 z innym AppHash.
    let mut forged = header(6);
    forged.app_hash = tendermint::AppHash::try_from(vec![7; 32]).unwrap();
    unlinked(
        &[header(7), forged, header(5)],
        6,
        "is not the last block of the header of height 7",
    );
    // Pominięta wysokość, ta sama wysokość, nagłówek wyższy od zaufanego.
    unlinked(&[header(7), header(5)], 5, "of height 7");
    unlinked(&[header(7), header(7)], 7, "of height 7");
    unlinked(&[header(8)], 8, "of height 8");
    // Poniżej pierwszego nagłówka nie ma poprzednika.
    let mut below: Vec<_> = (1..8).rev().map(header).collect();
    below.push(header(1));
    unlinked(&below, 1, "of height 1");
    unlinked(&[], 8, "0 headers back");
    unlinked(
        &vec![header(7); MAX_BACK + 1],
        8,
        &format!("{} headers back", MAX_BACK + 1),
    );
    // Dokładnie MAX_BACK przechodzi limit liczby (i odpada dopiero na drugim ogniwie).
    unlinked(&vec![header(7); MAX_BACK], 7, "of height 7");
}

#[test]
fn the_chain_back_has_every_header_and_continues_from_a_linked_one() {
    let (chain, _, _) = comet_chain();
    let header = |height: usize| chain[height].signed_header.header.clone();
    let top = trusted_at(&chain[8]);
    let linked = Linked::from(&top)
        .chain(&[header(7), header(6), header(5)])
        .unwrap();
    let heights: Vec<u64> = linked.iter().map(Linked::height).collect();
    assert_eq!(heights, [7, 6, 5]);
    for (got, height) in linked.iter().zip([7, 6, 5]) {
        assert_eq!(got.header(), &header(height));
    }
    // Od związanego nagłówka łańcuch idzie dalej tak samo jak od zaufanego.
    let lower = linked[2].chain(&[header(4), header(3)]).unwrap();
    assert_eq!(lower[1], Linked::from(&trusted_at(&chain[3])));
    assert_eq!(linked[2].back(&[header(4)]).unwrap().height(), 4);
    assert!(matches!(
        linked[2].chain(&[header(3)]),
        Err(LightError::Unlinked { height: 3, .. })
    ));
}

#[test]
fn an_anchor_is_only_the_header_with_its_chain_height_and_hash() {
    let (chain, _, _) = comet_chain();
    let header = |height: usize| chain[height].signed_header.header.clone();
    let top = trusted_at(&chain[8]);
    let linked = top.back(&[header(7), header(6)]).unwrap();
    let anchor = Anchor::from(&linked);
    assert_eq!(
        (anchor.height(), anchor.chain_id()),
        (6, header(6).chain_id.as_str())
    );
    assert_eq!(anchor, Anchor::from(&trusted_at(&chain[6])));
    let restored = Anchor::restore(anchor.chain_id().to_owned(), anchor.height(), anchor.hash());
    assert_eq!(Linked::anchored(&restored, header(6)), Ok(linked.clone()));
    // Od przystanku łańcuch w dół jak od zaufanego.
    assert_eq!(
        Linked::anchored(&restored, header(6))
            .unwrap()
            .back(&[header(5), header(4)])
            .unwrap(),
        Linked::from(&trusted_at(&chain[4]))
    );

    // Inny nagłówek tej wysokości, inna wysokość, inny łańcuch.
    let mut forged = header(6);
    forged.app_hash = tendermint::AppHash::try_from(vec![7; 32]).unwrap();
    assert!(matches!(
        Linked::anchored(&restored, forged),
        Err(LightError::Unlinked { height: 6, .. })
    ));
    assert!(matches!(
        Linked::anchored(&restored, header(5)),
        Err(LightError::Unlinked { height: 5, .. })
    ));
    let other = Anchor::restore("other-chain".to_owned(), 6, anchor.hash());
    assert!(matches!(
        Linked::anchored(&other, header(6)),
        Err(LightError::OtherChain { .. })
    ));
}

#[test]
fn an_update_stops_at_the_block_after_the_timeout_of_an_entry_without_an_anchor() {
    assert_eq!(light::ANCHOR_SPAN, 28);
    assert_eq!(light::ANCHOR_SPAN + light::TIMEOUT_BLOCKS, MAX_BACK as u64);
    // Wpis podpisany przy zaufanej wysokości 50: timeout 150, przystanek 151.
    assert_eq!(light::target(50, 400, [150]), 151);
    assert_eq!(light::target(50, 120, [150]), 120);
    assert_eq!(light::target(50, 151, [150]), 151);
    // Najbliższy z kilku wpisów; wpisów za zaufaną już się nie zatrzymuje.
    assert_eq!(light::target(50, 400, [170, 150, 160]), 151);
    assert_eq!(light::target(150, 400, [150]), 151);
    assert_eq!(light::target(151, 400, [150]), 400);
    assert_eq!(light::target(50, 400, []), 400);
    assert_eq!(light::target(50, 400, [u64::MAX]), 400);

    // Przystanek wpisu z timeout 150 to nagłówek z [151, 178].
    assert!(!light::anchors(150, 150));
    assert!(light::anchors(151, 150));
    assert!(light::anchors(178, 150));
    assert!(!light::anchors(179, 150));
    assert!(!light::anchors(100, 150));
}

#[test]
fn the_check_without_signatures_keeps_the_verdict_of_the_verifier() {
    let (chain, _, _) = comet_chain();
    let options = Options {
        trust_threshold: TrustThreshold::ONE_THIRD,
        trusting_period: period().duration(),
        clock_drift: light::CLOCK_DRIFT,
    };
    let (mut trusted_seen, mut bisected) = (0, 0);
    for from in 1..8_u64 {
        for to in from + 1..=8_u64 {
            let trusted = trusted_at(&chain[from as usize]);
            let verdict = ProdVerifier::default().verify_update_header(
                chain[to as usize].as_untrusted_state(),
                trusted.block().as_trusted_state(),
                &options,
                comet_now(),
            );
            let (mut update, _) = Update::new(trusted, to, period(), comet_now()).unwrap();
            let step = update.feed(chain[to as usize].clone(), comet_now());
            match verdict {
                Verdict::Success => {
                    assert_eq!(
                        step,
                        Ok(Step::Done(Box::new(trusted_at(&chain[to as usize]))))
                    );
                    trusted_seen += 1;
                }
                Verdict::NotEnoughTrust(_) => {
                    assert_eq!(
                        step,
                        Ok(Step::Fetch(from + (to - from) / 2)),
                        "{from} -> {to}"
                    );
                    bisected += 1;
                }
                Verdict::Invalid(detail) => panic!("{from} -> {to}: {detail}"),
            }
        }
    }
    // Oba werdykty występują: przejścia w obrębie zbioru i przez zmianę zbioru.
    assert!(
        trusted_seen > 0 && bisected > 0,
        "{trusted_seen} {bisected}"
    );
}

/// Powrót z bloku, któremu wołający już ufał (FW-302): te same sprawdzenia co przy punkcie poza
/// jego skrótem, a chain-id to chain-id instalacji.
#[test]
fn a_restored_block_passes_the_checks_of_the_checkpoint_but_its_hash() {
    let a = validators(&["a1", "a2", "a3"]);
    let saved = block(10, &a, &a);
    let restored = light::restore(CHAIN, saved.clone(), period(), after(10, 1)).unwrap();
    assert_eq!(restored.height(), 10);
    assert_eq!(restored.chain_id(), CHAIN);
    assert_eq!(restored.time(), time(10));
    assert_eq!(restored.block(), &saved);

    let refuse =
        |block: LightBlock, now: Time| light::restore(CHAIN, block, period(), now).unwrap_err();
    assert_eq!(
        light::restore("other", saved.clone(), period(), after(10, 1)),
        Err(LightError::OtherChain {
            chain_id: CHAIN.to_owned()
        })
    );
    invalid(
        refuse(signed_by(10, &a, &a, &a[..2]), after(10, 1)),
        10,
        "insufficient signers overlap",
    );
    let b = validators(&["b1", "b2", "b3"]);
    let mut swapped = saved.clone();
    swapped.next_validators = block(10, &b, &b).validators;
    invalid(
        refuse(swapped, after(10, 1)),
        10,
        "invalid next validator set",
    );
    let mut repeated = saved.clone();
    let mut infos = repeated.validators.validators().clone();
    infos.push(infos[0].clone());
    repeated.validators = Set::without_proposer(infos);
    assert!(
        matches!(refuse(repeated, after(10, 1)), LightError::Validators { height: 10, reason } if reason.contains("twice"))
    );
    let header = header(10, &a, &a);
    let raw = tendermint_testgen::LightBlock::new(header.clone(), Commit::new(header, 1))
        .generate()
        .unwrap();
    let foreign = LightBlock::new(
        raw.signed_header,
        raw.validators,
        raw.next_validators,
        raw.provider,
    );
    assert_eq!(
        refuse(foreign, after(10, 1)),
        LightError::BlockParameters { height: 10 }
    );

    assert_eq!(
        refuse(saved.clone(), after(10, PERIOD)),
        LightError::Expired { height: 10 }
    );
    assert_eq!(
        refuse(saved.clone(), shifted(10, -DRIFT - 1)),
        behind(10, shifted(10, -DRIFT - 1))
    );
    light::restore(CHAIN, saved, period(), shifted(10, -DRIFT)).unwrap();
}

/// Zapisany blok jako początek łańcucha w dół: te same sprawdzenia co przy odtworzeniu, ale bez
/// okresu zaufania, więc także długo po jego końcu.
#[test]
fn a_saved_block_links_down_after_its_trust_period_with_the_same_checks() {
    let a = validators(&["a1", "a2", "a3"]);
    let saved = block(10, &a, &a);
    let late = after(10, 10 * PERIOD);
    assert!(matches!(
        light::restore(CHAIN, saved.clone(), period(), late),
        Err(LightError::Expired { height: 10 })
    ));
    let linked = light::restore_linked(CHAIN, saved.clone()).unwrap();
    assert_eq!(linked.header(), &saved.signed_header.header);
    assert_eq!(
        light::restore_linked("other", saved.clone()),
        Err(LightError::OtherChain {
            chain_id: CHAIN.to_owned()
        })
    );
    invalid(
        light::restore_linked(CHAIN, signed_by(10, &a, &a, &a[..2])).unwrap_err(),
        10,
        "insufficient signers overlap",
    );
}
