//! Lekki klient aury (FW-296, FW-299): stan zaufania wchodzi z punktu kontrolnego instalacji
//! (FW-298) i rośnie tylko nagłówkami sprawdzonymi podpisami walidatorów.
//!
//! Rdzeń nie ma sieci ani zegara: bloki i chwilę `now` podaje wołający, więc ten sam kod działa
//! w strażniku, w `x`, w demonie skarbca i w przeglądarce (FW-293). Weryfikację jednego nagłówka
//! robi `tendermint-light-client-verifier` (to samo, czego używa ibc-rs): +2/3 mocy jego zbioru
//! walidatorów, a przy pominięciu wysokości także +1/3 mocy zaufanego zbioru następnego.
//! [`Update`] prowadzi bisekcję jako automat: mówi, który blok pobrać, i przyjmuje go w
//! [`Update::feed`], bez własnego wejścia-wyjścia.
//!
//! Niezmienniki:
//! - zaufany nagłówek ma swój zbiór walidatorów i zbiór następny, oba sprawdzone skrótami z
//!   nagłówka (`LightBlock` nie ma bloku bez zbioru następnego);
//! - każdy zbiór ma adresy wyprowadzone z kluczy i bez powtórzeń (więc i klucze się nie
//!   powtarzają);
//! - wysokość zaufana nigdy nie maleje, a nagłówek o tej samej wysokości i innym skrócie to
//!   rozwidlenie, nie nowy stan;
//! - zegar cofnięty poniżej czasu zaufanego nagłówka (z dryfem) to odmowa, nie dłuższe zaufanie;
//! - każdy nagłówek ma parametry bloku protokołu ([`CONSENSUS_HASH`], FW-300).

use std::collections::HashSet;
use std::time::Duration;

use tendermint::account;
use tendermint::validator::Set;
use tendermint::{Hash, Time};
use tendermint_light_client_verifier::options::Options;
use tendermint_light_client_verifier::types::{LightBlock, TrustThreshold};
use tendermint_light_client_verifier::{ProdVerifier, Verdict, Verifier};

/// Największy blok aury w bajtach: stała protokołu, wspólna dla każdej aury (FW-300).
pub const BLOCK_MAX_BYTES: u64 = 2_097_152;

/// Największy gaz bloku aury: stała protokołu (FW-300).
pub const BLOCK_MAX_GAS: i64 = 100_000_000;

/// `consensus_hash` nagłówka aury z parametrami [`BLOCK_MAX_BYTES`] i [`BLOCK_MAX_GAS`]: skrót,
/// który CometBFT liczy z parametrów bloku (wektor Go `testdata/light/consensus.json`). Inny
/// skrót znaczy, że aura ma inne parametry bloku, niż zna ten kod, więc wszystko, co z nich
/// wynika (limity bloku i wyników), byłoby złe: odmowa.
pub const CONSENSUS_HASH: [u8; 32] = [
    0x49, 0x12, 0x87, 0xd0, 0x00, 0x6b, 0x59, 0xcd, 0x45, 0xb2, 0xb2, 0x96, 0x1c, 0xac, 0x15, 0x18,
    0xa2, 0x7b, 0x1f, 0x89, 0x34, 0x27, 0x8d, 0x33, 0x0c, 0xd7, 0xfc, 0x60, 0x62, 0xa8, 0x76, 0xe0,
];

/// Najdłuższy okres zaufania (FW-299): krótszy z 14 dni i 2/3 okresu odwiązania aury.
pub const TRUST_PERIOD_CAP: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// Największa różnica zegarów, o którą nagłówek może wyprzedzać chwilę `now`, a zaufany nagłówek
/// może być późniejszy od `now`, zanim zegar uzna się za cofnięty.
pub const CLOCK_DRIFT: Duration = Duration::from_secs(10);

/// Najwięcej bloków, które jedno odświeżenie pobiera przy bisekcji; więcej to błąd, nie pętla.
pub const MAX_BLOCKS: usize = 32;

/// Okres zaufania dla okresu odwiązania aury `unbonding` (FW-299).
pub fn trust_period(unbonding: Duration) -> Duration {
    TRUST_PERIOD_CAP.min(unbonding * 2 / 3)
}

/// Punkt kontrolny instalacji: nagłówek aury, któremu ufa się bez sprawdzania podpisami
/// poprzednich (FW-298: podpisany kluczem operatora instalacji).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// Chain-id aury.
    pub chain_id: String,
    /// Wysokość nagłówka.
    pub height: u64,
    /// Skrót nagłówka.
    pub hash: [u8; 32],
}

/// Zaufany nagłówek aury z jego zbiorem walidatorów i zbiorem następnym.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trusted {
    block: LightBlock,
}

impl Trusted {
    /// Chain-id aury.
    pub fn chain_id(&self) -> &str {
        self.block.signed_header.header.chain_id.as_str()
    }

    /// Wysokość nagłówka.
    pub fn height(&self) -> u64 {
        self.block.signed_header.header.height.value()
    }

    /// Skrót nagłówka.
    pub fn hash(&self) -> Hash {
        self.block.signed_header.header.hash()
    }

    /// Czas nagłówka.
    pub fn time(&self) -> Time {
        self.block.signed_header.header.time
    }

    /// AppHash: korzeń stanu po bloku o wysokości o jeden niższej.
    pub fn app_hash(&self) -> &[u8] {
        self.block.signed_header.header.app_hash.as_bytes()
    }

    /// Cały sprawdzony blok: nagłówek, podpisy i oba zbiory walidatorów.
    pub fn block(&self) -> &LightBlock {
        &self.block
    }
}

/// Dlaczego nagłówek albo blok nie wszedł do zaufania.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LightError {
    /// Blok nie jest blokiem punktu kontrolnego.
    #[error("the block is not the checkpoint: {0}")]
    NotTheCheckpoint(String),
    /// Zbiór walidatorów jest zły sam w sobie (adres nie z klucza albo powtórzony).
    #[error("the validators of height {height} are invalid: {reason}")]
    Validators {
        /// Wysokość bloku.
        height: u64,
        /// Opis.
        reason: String,
    },
    /// Nagłówek ma inne parametry bloku niż protokół (FW-300).
    #[error(
        "the aura header of height {height} has other block parameters than this code knows (FW-300); update it"
    )]
    BlockParameters {
        /// Wysokość nagłówka.
        height: u64,
    },
    /// Weryfikator odrzucił blok.
    #[error("the header of height {height} is invalid: {reason}")]
    Invalid {
        /// Wysokość nagłówka.
        height: u64,
        /// Opis weryfikatora.
        reason: String,
    },
    /// Zaufany nagłówek jest starszy niż okres zaufania: potrzebny świeży punkt kontrolny.
    #[error("the trusted header of height {height} is older than the trust period")]
    Expired {
        /// Wysokość zaufanego nagłówka.
        height: u64,
    },
    /// Chwila `now` jest wcześniejsza niż czas zaufanego nagłówka o więcej niż dryf.
    #[error("the clock is behind the trusted header of height {height}")]
    ClockBehind {
        /// Wysokość zaufanego nagłówka.
        height: u64,
    },
    /// Cel odświeżenia jest niższy od zaufanej wysokości.
    #[error("the target height {target} is below the trusted height {trusted}")]
    Backwards {
        /// Cel.
        target: u64,
        /// Zaufana wysokość.
        trusted: u64,
    },
    /// Przyszedł blok innej wysokości niż ta, o którą prosił automat.
    #[error("the block has height {got}, not the height {wanted} the update asked for")]
    WrongHeight {
        /// Wysokość, o którą prosił automat.
        wanted: u64,
        /// Wysokość bloku.
        got: u64,
    },
    /// Bisekcja potrzebowała więcej bloków niż [`MAX_BLOCKS`].
    #[error("the update needed more than {MAX_BLOCKS} blocks")]
    TooManyBlocks,
    /// Odświeżenie już się skończyło.
    #[error("the update is over")]
    Over,
}

/// Wchodzi do zaufania z punktu kontrolnego: `block` ma jego chain-id, wysokość i skrót, zbiory
/// walidatorów zgodne z nagłówkiem, podpisy +2/3 mocy swojego zbioru i czas w okresie zaufania
/// `period` w chwili `now`.
pub fn enter(
    checkpoint: &Checkpoint,
    block: LightBlock,
    period: Duration,
    now: Time,
) -> Result<Trusted, LightError> {
    let header = &block.signed_header.header;
    let height = header.height.value();
    if header.chain_id.as_str() != checkpoint.chain_id {
        return Err(LightError::NotTheCheckpoint(format!(
            "chain-id {}, not {}",
            header.chain_id, checkpoint.chain_id
        )));
    }
    if height != checkpoint.height {
        return Err(LightError::NotTheCheckpoint(format!(
            "height {height}, not {}",
            checkpoint.height
        )));
    }
    if header.hash().as_bytes() != checkpoint.hash {
        return Err(LightError::NotTheCheckpoint(format!(
            "the hash of the header is {}, not {}",
            header.hash(),
            hex::encode_upper(checkpoint.hash)
        )));
    }
    sound(&block)?;
    parameters(&block)?;

    let verifier = ProdVerifier::default();
    let untrusted = block.as_untrusted_state();
    verdict(height, verifier.verify_validator_sets(&untrusted))?;
    verdict(height, verifier.verify_commit(&untrusted))?;

    let trusted = Trusted { block };
    fresh(&trusted, period, now)?;

    Ok(trusted)
}

/// Krok odświeżenia: blok do pobrania albo nowy zaufany nagłówek.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Pobierz blok tej wysokości i podaj go [`Update::feed`].
    Fetch(u64),
    /// Odświeżenie skończone: nagłówek celu jest zaufany.
    Done(Box<Trusted>),
}

/// Odświeżenie zaufania do wysokości celu, z bisekcją przy pominięciu, gdy zaufany zbiór nie ma
/// +1/3 mocy w podpisach celu.
#[derive(Debug)]
pub struct Update {
    trusted: Trusted,
    /// Pobrane bloki, którym jeszcze nie ufamy; cel na dnie, ostatnio pobrany na wierzchu.
    pending: Vec<LightBlock>,
    wanted: Option<u64>,
    fetched: usize,
    options: Options,
}

impl Update {
    /// Zaczyna odświeżenie `trusted` do wysokości `target` z okresem zaufania `period`. Gdy cel
    /// jest zaufaną wysokością, odświeżenie od razu się kończy.
    pub fn new(
        trusted: Trusted,
        target: u64,
        period: Duration,
    ) -> Result<(Self, Step), LightError> {
        let options = Options {
            trust_threshold: TrustThreshold::ONE_THIRD,
            trusting_period: period,
            clock_drift: CLOCK_DRIFT,
        };
        let height = trusted.height();
        let (wanted, step) = match target.cmp(&height) {
            std::cmp::Ordering::Less => {
                return Err(LightError::Backwards {
                    target,
                    trusted: height,
                });
            }
            std::cmp::Ordering::Equal => (None, Step::Done(Box::new(trusted.clone()))),
            std::cmp::Ordering::Greater => (Some(target), Step::Fetch(target)),
        };
        let update = Self {
            trusted,
            pending: Vec::new(),
            wanted,
            fetched: 0,
            options,
        };
        Ok((update, step))
    }

    /// Przyjmuje blok wysokości z ostatniego [`Step::Fetch`] w chwili `now` i mówi, co dalej.
    pub fn feed(&mut self, block: LightBlock, now: Time) -> Result<Step, LightError> {
        let wanted = self.wanted.take().ok_or(LightError::Over)?;
        let got = block.signed_header.header.height.value();
        if got != wanted {
            return Err(LightError::WrongHeight { wanted, got });
        }
        self.fetched += 1;
        if self.fetched > MAX_BLOCKS {
            return Err(LightError::TooManyBlocks);
        }
        sound(&block)?;
        parameters(&block)?;
        fresh(&self.trusted, self.options.trusting_period, now)?;
        self.pending.push(block);

        let verifier = ProdVerifier::default();
        while let Some(untrusted) = self.pending.last() {
            let height = untrusted.signed_header.header.height.value();
            let verdict = verifier.verify_update_header(
                untrusted.as_untrusted_state(),
                self.trusted.block.as_trusted_state(),
                &self.options,
                now,
            );
            match verdict {
                Verdict::Success => {
                    let block = self.pending.pop().expect("the loop holds a pending block");
                    self.trusted = Trusted { block };
                }
                Verdict::NotEnoughTrust(_) => {
                    // Sąsiednie wysokości sprawdza się kolejno, bez progu 1/3, więc tu cel jest
                    // co najmniej dwa bloki dalej i środek leży między nimi.
                    let pivot = self.trusted.height() + (height - self.trusted.height()) / 2;
                    self.wanted = Some(pivot);
                    return Ok(Step::Fetch(pivot));
                }
                Verdict::Invalid(detail) => {
                    return Err(LightError::Invalid {
                        height,
                        reason: detail.to_string(),
                    });
                }
            }
        }

        Ok(Step::Done(Box::new(self.trusted.clone())))
    }
}

/// Zaufany nagłówek jest w okresie zaufania w chwili `now`, a `now` nie jest cofnięte poniżej
/// jego czasu o więcej niż [`CLOCK_DRIFT`].
fn fresh(trusted: &Trusted, period: Duration, now: Time) -> Result<(), LightError> {
    let height = trusted.height();
    let time = trusted.time();
    let behind = (time - CLOCK_DRIFT).map_err(|_| LightError::ClockBehind { height })?;
    if now < behind {
        return Err(LightError::ClockBehind { height });
    }
    let end = (time + period).map_err(|_| LightError::Expired { height })?;
    if now >= end {
        return Err(LightError::Expired { height });
    }
    Ok(())
}

/// Oba zbiory walidatorów bloku mają adresy wyprowadzone z kluczy i bez powtórzeń; adres jest
/// skrótem klucza, więc różne adresy to też różne klucze.
fn sound(block: &LightBlock) -> Result<(), LightError> {
    let height = block.signed_header.header.height.value();
    for set in [&block.validators, &block.next_validators] {
        distinct(set).map_err(|reason| LightError::Validators { height, reason })?;
    }
    Ok(())
}

/// Nagłówek bloku ma parametry bloku protokołu: jego `consensus_hash` to [`CONSENSUS_HASH`].
fn parameters(block: &LightBlock) -> Result<(), LightError> {
    let header = &block.signed_header.header;
    if header.consensus_hash.as_bytes() != CONSENSUS_HASH {
        return Err(LightError::BlockParameters {
            height: header.height.value(),
        });
    }
    Ok(())
}

fn distinct(set: &Set) -> Result<(), String> {
    let mut addresses = HashSet::new();
    for validator in set.validators() {
        if account::Id::from(validator.pub_key) != validator.address {
            return Err(format!(
                "the address {} is not the address of its key",
                validator.address
            ));
        }
        if !addresses.insert(validator.address) {
            return Err(format!("the address {} is there twice", validator.address));
        }
    }
    Ok(())
}

fn verdict(height: u64, verdict: Verdict) -> Result<(), LightError> {
    match verdict {
        Verdict::Success => Ok(()),
        Verdict::NotEnoughTrust(tally) => Err(LightError::Invalid {
            height,
            reason: format!("not enough voting power signed: {tally}"),
        }),
        Verdict::Invalid(detail) => Err(LightError::Invalid {
            height,
            reason: detail.to_string(),
        }),
    }
}
