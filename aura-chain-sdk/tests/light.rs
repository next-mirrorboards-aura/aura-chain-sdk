//! Lekki klient: wejście z punktu kontrolnego, odświeżenie z bisekcją i odmowy, na blokach
//! podpisanych prawdziwymi kluczami ed25519 (tendermint-testgen).

use std::time::Duration;

use aura_chain_sdk::light::{
    self, BLOCK_MAX_BYTES, BLOCK_MAX_GAS, CLOCK_DRIFT, CONSENSUS_HASH, Checkpoint, LightError,
    MAX_BLOCKS, MAX_VALIDATORS, Step, TRUST_PERIOD_CAP, TrustPeriod, Trusted, Update,
};
use serde::Deserialize;
use tendermint::block::signed_header::SignedHeader;
use tendermint::block::{self as tm_block, CommitSig};
use tendermint::validator::Set;
use tendermint::vote::{self, Power, SignedVote, ValidatorIndex};
use tendermint::{Hash, Time};
use tendermint_light_client_verifier::types::LightBlock;
use tendermint_testgen::{Commit, Generator, Header, Validator, Vote};

const CHAIN: &str = "aura-light-test";
const DAY: u64 = 24 * 60 * 60;
/// Okres zaufania testów: z okresu odwiązania 21 dni, czyli 14 dni.
fn period() -> TrustPeriod {
    TrustPeriod::of_unbonding(Duration::from_secs(21 * DAY))
}
/// Okres zaufania w sekundach.
const PERIOD: u64 = TRUST_PERIOD_CAP.as_secs();
/// Dryf zegara w sekundach.
const DRIFT: i64 = CLOCK_DRIFT.as_secs() as i64;
/// Czas bloku 1 w sekundach od epoki; kolejne bloki co 5 s.
const START: i64 = 1_800_000_000;
/// Wysokość, do której dochodzi odświeżenie zbioru zmienianego co blok, zanim skończą mu się bloki.
const REACHED: u64 = 32;

fn validators(names: &[&str]) -> Vec<Validator> {
    names
        .iter()
        .map(|name| Validator::new(name).voting_power(50))
        .collect()
}

fn time(height: u64) -> Time {
    Time::from_unix_timestamp(START + 5 * height as i64, 0).unwrap()
}

/// Czas bloku `height` przesunięty o `seconds` (ujemne: wcześniej).
fn shifted(height: u64, seconds: i64) -> Time {
    Time::from_unix_timestamp(START + 5 * height as i64 + seconds, 0).unwrap()
}

fn after(height: u64, seconds: u64) -> Time {
    (time(height) + Duration::from_secs(seconds)).unwrap()
}

fn header(height: u64, vals: &[Validator], next: &[Validator]) -> Header {
    Header::new(vals)
        .height(height)
        .chain_id(CHAIN)
        .next_validators(next)
        .time(time(height))
}

/// Blok wysokości `height` zbioru `vals` z następnym `next`, podpisany przez `signers`.
fn signed_by(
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
fn block(height: u64, vals: &[Validator], next: &[Validator]) -> LightBlock {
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
fn convert(block: tendermint_testgen::LightBlock, signers: &[Validator]) -> LightBlock {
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

fn checkpoint(block: &LightBlock) -> Checkpoint {
    let header = &block.signed_header.header;
    Checkpoint {
        chain_id: header.chain_id.to_string(),
        height: header.height.value(),
        hash: header.hash().as_bytes().try_into().unwrap(),
    }
}

fn trusted(block: LightBlock) -> Trusted {
    let height = block.signed_header.header.height.value();
    light::enter(&checkpoint(&block), block, period(), after(height, 1)).unwrap()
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
        LightError::ClockBehind { height: 10 }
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
            LightError::ClockBehind { height: 10 }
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
    let other = convert(
        tendermint_testgen::LightBlock::new(header.clone(), Commit::new(header, 1)),
        &a,
    );
    invalid(
        feed(other, after(11, 1)).unwrap_err(),
        11,
        "chain-id mismatch: got=other expected=aura-light-test",
    );

    // Zegar dzwoniącego spóźniony o 5 s względem walidatorów to zwykła różnica zegarów.
    feed(chain[11].clone(), shifted(11, -5)).unwrap();

    // Z przyszłości: czas nagłówka dalej niż dryf przed `now`.
    let early = shifted(12, -DRIFT - 1);
    invalid(
        feed(chain[12].clone(), early).unwrap_err(),
        12,
        "header from the future: header_time=2027-01-15T08:01:00Z now=2027-01-15T08:00:49Z",
    );
    feed(chain[12].clone(), shifted(12, -DRIFT + 1)).unwrap();

    // Zaufany nagłówek wygasł albo zegar cofnął się poniżej niego.
    assert_eq!(
        feed(chain[11].clone(), after(10, PERIOD)),
        Err(LightError::Expired { height: 10 })
    );
    let behind = shifted(10, -DRIFT - 1);
    assert_eq!(
        feed(chain[11].clone(), behind),
        Err(LightError::ClockBehind { height: 10 })
    );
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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Consensus {
    #[allow(dead_code)]
    description: String,
    block_max_bytes: u64,
    block_max_gas: i64,
    consensus_hash: String,
    max_validators: usize,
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
    assert_eq!(vector.consensus_hash, hex::encode(CONSENSUS_HASH));
    assert_eq!(vector.max_validators, MAX_VALIDATORS);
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
}

/// Bloki wektora CometBFT; indeks = wysokość (blok 0 to kopia bloku 1, nieużywana).
fn comet_chain() -> (Vec<LightBlock>, Vec<String>, String) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/light/headers.json"
    );
    let vector: CometHeaders = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut blocks = Vec::new();
    let mut hashes = Vec::new();
    for block in vector.blocks {
        hashes.push(block.hash);
        blocks.push(LightBlock::new(
            block.signed_header,
            Set::without_proposer(block.validators),
            Set::without_proposer(block.next_validators),
            tendermint::node::Id::new([0; 20]),
        ));
    }
    blocks.insert(0, blocks[0].clone());
    hashes.insert(0, hashes[0].clone());
    (blocks, hashes, vector.chain_id)
}

/// Chwila po wszystkich blokach wektora CometBFT (blok 8 ma czas 2027-01-01T00:00:40Z).
fn comet_now() -> Time {
    "2027-01-01T00:01:00Z".parse().unwrap()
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

/// Wchodzi do zaufania z bloku wektora CometBFT.
fn trusted_at(block: &LightBlock) -> Trusted {
    light::enter(&checkpoint(block), block.clone(), period(), comet_now()).unwrap()
}
