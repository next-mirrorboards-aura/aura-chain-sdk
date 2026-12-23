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
//! - zbiór ma od 1 do [`MAX_VALIDATORS`] walidatorów, każdy z mocą, a suma mocy mieści się
//!   w [`Set::MAX_TOTAL_VOTING_POWER`] (arytmetyka weryfikatora się nie przepełnia);
//! - wysokość zaufana nigdy nie maleje;
//! - okres zaufania powstaje tylko z okresu odwiązania ([`TrustPeriod`]), a każde odświeżenie,
//!   także do zaufanej wysokości, zaczyna od sprawdzenia, że zaufanie nie wygasło;
//! - zegar cofnięty poniżej czasu zaufanego nagłówka (z dryfem) to odmowa, nie dłuższe zaufanie;
//! - każdy nagłówek ma parametry bloku protokołu ([`CONSENSUS_HASH`], FW-300);
//! - zbiór walidatorów od węzła powstaje tylko przez [`validators`], po sprawdzeniach, a nie
//!   przez `Set::new`, który panikuje przy przepełnionej sumie mocy;
//! - nagłówek z przeszłości jest [`Linked`] tylko przez łańcuch `last_block_id` od zaufanego
//!   ([`Trusted::back`]).

use std::collections::HashSet;
use std::time::Duration;

use buffa::Message as _;
use mirrorboards_chain_sdk::proof::{self, InvalidProof, Proven};
use mirrorboards_chain_sdk::proto::cosmos::staking::v1beta1::Params;
use tendermint::account;
use tendermint::block::signed_header::SignedHeader;
use tendermint::block::{CommitSig, Header};
use tendermint::validator::{Info, Set};
use tendermint::{Hash, Time};
use tendermint_light_client_verifier::errors::VerificationErrorDetail;
use tendermint_light_client_verifier::options::Options;
use tendermint_light_client_verifier::types::{LightBlock, TrustThreshold};
use tendermint_light_client_verifier::{ProdVerifier, Verdict, Verifier};
use tendermint_proto::Protobuf;
use tendermint_proto::v0_38::types::{
    Header as RawHeader, SignedHeader as RawSignedHeader, ValidatorSet as RawValidatorSet,
};

/// Największy blok aury w bajtach: stała protokołu, wspólna dla każdej aury (FW-300).
pub const BLOCK_MAX_BYTES: u64 = 2_097_152;

/// Największy gaz bloku aury: stała protokołu (FW-300).
pub const BLOCK_MAX_GAS: i64 = 100_000_000;

/// Najwięcej transakcji w bloku aury: stała protokołu (FW-303, Go `light.BlockMaxTxs`, wektor
/// `testdata/light/consensus.json`). Walidatorzy nie przyjmują większego bloku; nie jest parametrem
/// konsensusu, więc nie wchodzi do [`CONSENSUS_HASH`].
pub const BLOCK_MAX_TXS: usize = 10_000;

/// Gaz za każdy bajt odpowiedzi wiadomości (FW-323, Go `light.ResponseGasPerByte`): dane wyniku
/// transakcji mają najwyżej `gas_used / RESPONSE_GAS_PER_BYTE` bajtów, a dane wszystkich wyników
/// bloku najwyżej `BLOCK_MAX_GAS / RESPONSE_GAS_PER_BYTE`.
pub const RESPONSE_GAS_PER_BYTE: i64 = 10;

/// Największa odpowiedź `aura.results.v1.Query/Outcomes` uczciwego węzła w bajtach protobufu
/// (Go `light.OutcomesLimit`, wektor `testdata/light/consensus.json`): liście [`BLOCK_MAX_TXS`]
/// wyników z ramkami, tyle pełnych wyników z najdłuższymi ramkami i polami oraz ich dane, które
/// wynikają z gazu bloku. Większej odpowiedzi klient nie czyta.
pub const OUTCOMES_LIMIT: usize = (1 + 10)
    + BLOCK_MAX_TXS * ((1 + 1 + 32) + (1 + 4 + (1 + 5) + (1 + 4) + (1 + 10) + (1 + 10)))
    + (BLOCK_MAX_GAS / RESPONSE_GAS_PER_BYTE) as usize;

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

/// Najwięcej walidatorów w zbiorze: tyle, ile dopuszcza węzeł aury w parametrach stakingu
/// (`light.MaxValidators`, wektor Go `testdata/light/consensus.json`).
pub const MAX_VALIDATORS: usize = 1000;

/// Najwięcej nagłówków wstecz od zaufanego w [`Trusted::back`]: okno `timeout_height` transakcji
/// ([`TIMEOUT_BLOCKS`]) z zapasem na przystanek ([`ANCHOR_SPAN`]).
pub const MAX_BACK: usize = 128;

/// Okno transakcji aury podpisanej przez skarbiec: `timeout_height` to wysokość zaufanego
/// nagłówka przy podpisie plus tyle bloków, więc transakcja wchodzi najwyżej w tylu blokach.
pub const TIMEOUT_BLOCKS: u64 = 100;

/// Przystanek wpisu w toku z `timeout_height` t to nagłówek z [t+1, t+[`ANCHOR_SPAN`]]: od niego
/// łańcuch skrótów w dół sięga każdego bloku okna transakcji w [`MAX_BACK`] nagłówkach.
pub const ANCHOR_SPAN: u64 = MAX_BACK as u64 - TIMEOUT_BLOCKS;

/// Okres zaufania (FW-299): krótszy z [`TRUST_PERIOD_CAP`] i 2/3 okresu odwiązania aury. Powstaje
/// tylko z okresu odwiązania, więc nikt nie poda wprost dłuższego okna.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustPeriod(Duration);

impl TrustPeriod {
    /// Okres zaufania dla okresu odwiązania aury `unbonding`.
    pub fn of_unbonding(unbonding: Duration) -> Self {
        Self(TRUST_PERIOD_CAP.min(unbonding / 3 * 2))
    }

    /// Okres zaufania z parametrów modułu staking aury: wpis `proven` (zapytanie o
    /// [`STAKING_PARAMS_KEY`] magazynu [`STAKING_STORE`] na wysokości h−1), sprawdzony AppHashem
    /// `app_hash` zaufanego nagłówka h. Tylko dowód obecności: brak parametrów to odmowa, nigdy
    /// okres domyślny. Liczy skróty dowodu: wołający spoza wątków asynchronicznych.
    pub fn proven(app_hash: &[u8], proven: &Proven) -> Result<Self, UnbondingError> {
        if proven.value.is_empty() {
            proof::verify_non_membership(
                app_hash,
                STAKING_STORE,
                &proven.ops,
                &STAKING_PARAMS_KEY,
            )?;
            return Err(UnbondingError::Absent);
        }
        proof::verify_membership(
            app_hash,
            STAKING_STORE,
            &proven.ops,
            &STAKING_PARAMS_KEY,
            &proven.value,
        )?;
        let params =
            Params::decode_from_slice(&proven.value).map_err(|_| UnbondingError::Undecodable)?;
        let unbonding = params
            .unbonding_time
            .as_option()
            .ok_or(UnbondingError::Invalid {
                reason: "no unbonding time".to_owned(),
            })?;
        let (seconds, nanos) = (unbonding.seconds, unbonding.nanos);
        let invalid = || UnbondingError::Invalid {
            reason: format!("the unbonding time of {seconds} s and {nanos} ns"),
        };
        let seconds = u64::try_from(seconds)
            .ok()
            .filter(|seconds| *seconds > 0)
            .ok_or_else(invalid)?;
        let nanos = u32::try_from(nanos)
            .ok()
            .filter(|nanos| *nanos < 1_000_000_000)
            .ok_or_else(invalid)?;
        Ok(Self::of_unbonding(Duration::new(seconds, nanos)))
    }

    /// Długość okresu.
    pub fn duration(self) -> Duration {
        self.0
    }
}

/// Magazyn modułu staking w drzewie magazynów aury (`stakingtypes.StoreKey`).
pub const STAKING_STORE: &str = "staking";

/// Klucz parametrów modułu staking (`stakingtypes.ParamsKey`, `collections.Item`).
pub const STAKING_PARAMS_KEY: [u8; 1] = [0x51];

/// Okresu zaufania nie da się wyprowadzić z parametrów staking z dowodem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnbondingError {
    /// Dowód nie dowodzi wpisu (ani jego braku) względem AppHash.
    #[error(transparent)]
    Proof(#[from] InvalidProof),
    /// Dowód dowodzi, że parametrów nie ma.
    #[error("aura has no staking params")]
    Absent,
    /// Udowodnione bajty nie są parametrami staking.
    #[error("proven staking params that do not decode")]
    Undecodable,
    /// Okres odwiązania nie jest dodatnim czasem.
    #[error("proven staking params with {reason}")]
    Invalid {
        /// Co jest nie tak.
        reason: String,
    },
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
#[derive(Debug, Clone)]
pub struct Trusted {
    block: LightBlock,
}

/// Ten sam nagłówek, bez względu na węzeł, od którego przyszedł, i na podpisy, którymi go
/// sprawdzono (węzły mogą mieć różne zestawy podpisów tego samego bloku). Zbiory walidatorów są
/// związane skrótami z nagłówkiem, więc ten sam nagłówek ma te same zbiory.
impl PartialEq for Trusted {
    fn eq(&self, other: &Self) -> bool {
        self.block.signed_header.header == other.block.signed_header.header
    }
}

impl Eq for Trusted {}

impl Trusted {
    /// Sprawdza, że w chwili `now` nagłówek jest w okresie zaufania `period`, a zegar nie jest
    /// cofnięty poniżej jego czasu o więcej niż [`CLOCK_DRIFT`].
    pub fn check(&self, period: TrustPeriod, now: Time) -> Result<(), LightError> {
        let height = self.height();
        let time = self.time();
        let behind = LightError::ClockBehind { height, time, now };
        if (time - CLOCK_DRIFT).is_ok_and(|earliest| now < earliest) {
            return Err(behind);
        }
        let end = (time + period.duration()).map_err(|_| LightError::Expired { height })?;
        if now >= end {
            return Err(LightError::Expired { height });
        }
        Ok(())
    }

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

    /// Nagłówek wysokości o `headers.len()` niższej, związany z tym zaufanym łańcuchem skrótów:
    /// `headers` idą w dół od wysokości o 1 niższej, a skrót każdego to `last_block_id` nagłówka
    /// o 1 wyższego. Od 1 do [`MAX_BACK`] nagłówków.
    pub fn back(&self, headers: &[Header]) -> Result<Linked, LightError> {
        Linked::from(self).back(headers)
    }
}

/// Nagłówek aury na zaufanym łańcuchu: zaufany albo związany z zaufanym skrótami
/// `last_block_id` ([`Trusted::back`]). Powstaje tylko w tym module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Linked {
    header: Header,
}

impl Linked {
    /// Nagłówek.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Wysokość nagłówka.
    pub fn height(&self) -> u64 {
        self.header.height.value()
    }

    /// Skrót nagłówka.
    pub fn hash(&self) -> Hash {
        self.header.hash()
    }

    /// Nagłówek wysokości o `headers.len()` niższej, związany z tym łańcuchem skrótów:
    /// `headers` idą w dół od wysokości o 1 niższej, a skrót każdego to `last_block_id` nagłówka
    /// o 1 wyższego. Od 1 do [`MAX_BACK`] nagłówków.
    pub fn back(&self, headers: &[Header]) -> Result<Linked, LightError> {
        let chain = self.chain(headers)?;
        Ok(chain.into_iter().next_back().expect("at least one header"))
    }

    /// Jak [`Linked::back`], z każdym nagłówkiem łańcucha po kolei w dół, bez tego nagłówka.
    pub fn chain(&self, headers: &[Header]) -> Result<Vec<Linked>, LightError> {
        if headers.is_empty() || headers.len() > MAX_BACK {
            return Err(LightError::Unlinked {
                height: self.height(),
                reason: format!(
                    "{} headers back, not between 1 and {MAX_BACK}",
                    headers.len()
                ),
            });
        }
        let mut above = &self.header;
        for header in headers {
            // Skrót obejmuje chain-id i wysokość, więc nagłówek z tym skrótem to prawdziwy
            // poprzednik: ten sam łańcuch i wysokość o 1 niższa.
            if above.last_block_id.map(|id| id.hash) != Some(header.hash()) {
                return Err(LightError::Unlinked {
                    height: header.height.value(),
                    reason: format!(
                        "its hash {} is not the last block of the header of height {}",
                        header.hash(),
                        above.height
                    ),
                });
            }
            above = header;
        }
        Ok(headers
            .iter()
            .map(|header| Linked {
                header: header.clone(),
            })
            .collect())
    }

    /// Nagłówek przystanku `anchor`, gdy `header` jest dokładnie nim: ten sam chain-id, wysokość
    /// i skrót.
    pub fn anchored(anchor: &Anchor, header: Header) -> Result<Linked, LightError> {
        let height = header.height.value();
        if header.chain_id.as_str() != anchor.chain_id {
            return Err(LightError::OtherChain {
                chain_id: header.chain_id.to_string(),
            });
        }
        if height != anchor.height || header.hash().as_bytes() != anchor.hash {
            return Err(LightError::Unlinked {
                height,
                reason: format!(
                    "its hash {} is not the anchor {} of height {}",
                    header.hash(),
                    hex::encode_upper(anchor.hash),
                    anchor.height
                ),
            });
        }
        Ok(Linked { header })
    }
}

/// Przystanek: nagłówek na zaufanym łańcuchu zapamiętany dla wpisu w toku, od którego później
/// dowodzi się bloków okna transakcji ([`ANCHOR_SPAN`]). Powstaje z nagłówka [`Linked`] albo
/// [`Trusted`], a z zapisu tylko przez [`Anchor::restore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    chain_id: String,
    height: u64,
    hash: [u8; 32],
}

impl Anchor {
    /// Przystanek, któremu wołający już ufał i który przechował (jak [`restore`] przy zaufanym
    /// nagłówku): sam chain-id, wysokość i skrót.
    pub fn restore(chain_id: String, height: u64, hash: [u8; 32]) -> Self {
        Self {
            chain_id,
            height,
            hash,
        }
    }

    /// Chain-id aury.
    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    /// Wysokość nagłówka.
    pub fn height(&self) -> u64 {
        self.height
    }

    /// Skrót nagłówka.
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }
}

impl From<&Linked> for Anchor {
    fn from(linked: &Linked) -> Self {
        Self {
            chain_id: linked.header.chain_id.to_string(),
            height: linked.height(),
            hash: hash_bytes(linked.hash()),
        }
    }
}

impl From<&Trusted> for Anchor {
    fn from(trusted: &Trusted) -> Self {
        Self::from(&Linked::from(trusted))
    }
}

/// 32 bajty skrótu SHA-256 nagłówka.
fn hash_bytes(hash: Hash) -> [u8; 32] {
    hash.as_bytes()
        .try_into()
        .expect("a header hash is SHA-256")
}

/// Wysokość, do której odświeżenie zaufania z wysokości `trusted` może iść, gdy chce `wanted`,
/// a wpisy w toku bez przystanku mają `timeout_height` z `timeouts`: najwyżej t+1 najmniejszego t,
/// którego blok t+1 jest jeszcze przed nim. Wołający po każdym odświeżeniu zapisuje przystanek
/// wpisom, dla których [`anchors`] jest prawdą, zanim pójdzie dalej.
pub fn target(trusted: u64, wanted: u64, timeouts: impl IntoIterator<Item = u64>) -> u64 {
    timeouts
        .into_iter()
        .filter(|timeout| *timeout >= trusted)
        .map(|timeout| timeout.saturating_add(1))
        .fold(wanted, u64::min)
}

/// Czy nagłówek wysokości `height` jest przystankiem wpisu z `timeout_height` `timeout`.
pub fn anchors(height: u64, timeout: u64) -> bool {
    height > timeout && height - timeout <= ANCHOR_SPAN
}

impl From<&Trusted> for Linked {
    fn from(trusted: &Trusted) -> Self {
        Self {
            header: trusted.block.signed_header.header.clone(),
        }
    }
}

/// Zbiór walidatorów wysokości `height` z walidatorów od węzła: zdrowy (jak w [`healthy`]) albo
/// odmowa, bez paniki `Set::new` przy przepełnionej sumie mocy. Proponujący nie wchodzi do skrótu
/// zbioru, więc go nie ma.
pub fn validators(height: u64, validators: Vec<Info>) -> Result<Set, LightError> {
    healthy(&validators).map_err(|reason| LightError::Validators { height, reason })?;
    Ok(Set::new(validators, None))
}

/// Dlaczego nagłówek albo blok nie wszedł do zaufania.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LightError {
    /// Blok nie jest blokiem punktu kontrolnego.
    #[error("the block is not the checkpoint: {0}")]
    NotTheCheckpoint(String),
    /// Zapisany blok jest innego łańcucha niż instalacja.
    #[error("the block is of the chain {chain_id}, not of this installation")]
    OtherChain {
        /// Chain-id bloku.
        chain_id: String,
    },
    /// Zbiór walidatorów jest zły sam w sobie (pusty, za duży, adres nie z klucza albo
    /// powtórzony, moc zerowa albo za duża).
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
    /// Zegar jest cofnięty: chwila `now` jest wcześniejsza niż czas `time` nagłówka, który
    /// podpisali jego walidatorzy, o więcej niż [`CLOCK_DRIFT`]. Winny jest zegar, nie węzeł:
    /// nagłówek z przyszłości, którego podpisy się nie zgadzają, to [`LightError::Invalid`].
    #[error(
        "the clock ({now}) is more than {} s behind the time {time} of the aura header of height {height}, which its validators signed: set the clock of this computer",
        CLOCK_DRIFT.as_secs()
    )]
    ClockBehind {
        /// Wysokość nagłówka.
        height: u64,
        /// Czas nagłówka.
        time: Time,
        /// Chwila zegara.
        now: Time,
    },
    /// Nagłówek jest dalej niż [`CLOCK_DRIFT`] przed zegarem `now`, a nic nie dowodzi, że
    /// podpisali go zaufani walidatorzy (podpisy się nie zgadzają albo brak 1/3 zaufanej mocy):
    /// węzeł może kłamać albo zegar jest cofnięty.
    #[error(
        "the aura header of height {height} has the time {time}, more than {} s after the clock ({now}), and it is not proven signed by trusted validators: the node may lie, or the clock of this computer is behind",
        CLOCK_DRIFT.as_secs()
    )]
    FromTheFuture {
        /// Wysokość nagłówka.
        height: u64,
        /// Czas nagłówka.
        time: Time,
        /// Chwila zegara.
        now: Time,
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
    /// Bisekcja potrzebowałaby więcej bloków niż [`MAX_BLOCKS`]. Postęp do tej chwili zostaje w
    /// [`Update::trusted`].
    #[error("the update needed more than {MAX_BLOCKS} blocks")]
    TooManyBlocks,
    /// Bajty nie są postacią kanoniczną protobuf `SignedHeader`, `ValidatorSet` albo `Header`
    /// ([`BlockBytes::block`], [`header_of_bytes`]).
    #[error("the {what} of the block is not in its canonical protobuf form")]
    Bytes {
        /// Która część: `signed header`, `validators`, `next validators` albo `header`.
        what: &'static str,
    },
    /// Nagłówek nie jest związany z zaufanym łańcuchem skrótów ([`Trusted::back`]).
    #[error("the header of height {height} is not linked to the trusted header: {reason}")]
    Unlinked {
        /// Wysokość nagłówka.
        height: u64,
        /// Opis.
        reason: String,
    },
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
    period: TrustPeriod,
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
    trusted.check(period, now)?;

    Ok(trusted)
}

/// Wraca do zaufania z bloku, któremu wołający już ufał i który przechował uwierzytelniony
/// (FW-302: plik stanu strażnika z tagiem HMAC): te same sprawdzenia co [`enter`] bez skrótu
/// punktu, który zastępuje tag pliku. `block` ma chain-id `chain_id`, zdrowe zbiory walidatorów
/// zgodne z nagłówkiem, parametry protokołu, podpisy +2/3 mocy swojego zbioru i czas w okresie
/// zaufania `period` w chwili `now`.
pub fn restore(
    chain_id: &str,
    block: LightBlock,
    period: TrustPeriod,
    now: Time,
) -> Result<Trusted, LightError> {
    let header = &block.signed_header.header;
    let height = header.height.value();
    if header.chain_id.as_str() != chain_id {
        return Err(LightError::OtherChain {
            chain_id: header.chain_id.to_string(),
        });
    }
    sound(&block)?;
    parameters(&block)?;

    let verifier = ProdVerifier::default();
    let untrusted = block.as_untrusted_state();
    verdict(height, verifier.verify_validator_sets(&untrusted))?;
    verdict(height, verifier.verify_commit(&untrusted))?;

    let trusted = Trusted { block };
    trusted.check(period, now)?;

    Ok(trusted)
}

/// Nagłówek zapisanego bloku `block`, któremu ktoś już kiedyś zaufał, jako początek łańcucha
/// skrótów w dół: te same sprawdzenia co [`restore`] (chain-id, budowa bloku, parametry bloku,
/// podpisy walidatorów) bez okresu zaufania i bez zegara. Fakty o blokach pod takim nagłówkiem
/// zostają prawdą także po wygaśnięciu zaufania (L4 planu 5b); [`Linked`] nie prowadzi w górę,
/// więc taki nagłówek nie przesunie zaufania.
pub fn restore_linked(chain_id: &str, block: LightBlock) -> Result<Linked, LightError> {
    let header = &block.signed_header.header;
    let height = header.height.value();
    if header.chain_id.as_str() != chain_id {
        return Err(LightError::OtherChain {
            chain_id: header.chain_id.to_string(),
        });
    }
    sound(&block)?;
    parameters(&block)?;
    let verifier = ProdVerifier::default();
    let untrusted = block.as_untrusted_state();
    verdict(height, verifier.verify_validator_sets(&untrusted))?;
    verdict(height, verifier.verify_commit(&untrusted))?;
    Ok(Linked {
        header: block.signed_header.header,
    })
}

/// Lekki blok w bajtach protobuf: `tendermint.types.SignedHeader` i oba
/// `tendermint.types.ValidatorSet`. Tak blok przechodzi przez ramkę demona skarbca i tak leży w
/// rekordzie zaufania skarbca; jedna postać ma jedne bajty, więc czytelnik odrzuca każdą inną.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockBytes {
    /// `SignedHeader`.
    pub signed_header: Vec<u8>,
    /// `ValidatorSet` nagłówka.
    pub validators: Vec<u8>,
    /// `ValidatorSet` następny.
    pub next_validators: Vec<u8>,
}

impl BlockBytes {
    /// Bajty bloku `block`.
    pub fn of(block: &LightBlock) -> Self {
        Self {
            signed_header: Protobuf::<RawSignedHeader>::encode_vec(block.signed_header.clone()),
            validators: Protobuf::<RawValidatorSet>::encode_vec(block.validators.clone()),
            next_validators: Protobuf::<RawValidatorSet>::encode_vec(block.next_validators.clone()),
        }
    }

    /// Blok z bajtów, gdy każda część jest postacią kanoniczną: dekodowana i zakodowana z powrotem
    /// daje te same bajty. Niczego nie sprawdza poza kodowaniem: blok wchodzi do zaufania dopiero
    /// przez [`enter`], [`restore`], [`restore_linked`] albo [`Update::feed`].
    pub fn block(&self) -> Result<LightBlock, LightError> {
        let signed_header = Protobuf::<RawSignedHeader>::decode_vec(&self.signed_header)
            .ok()
            .filter(|value: &SignedHeader| {
                Protobuf::<RawSignedHeader>::encode_vec(value.clone()) == self.signed_header
            })
            .ok_or(LightError::Bytes {
                what: "signed header",
            })?;
        let set = |bytes: &[u8], what| {
            Protobuf::<RawValidatorSet>::decode_vec(bytes)
                .ok()
                .filter(|value: &Set| {
                    Protobuf::<RawValidatorSet>::encode_vec(value.clone()) == bytes
                })
                .ok_or(LightError::Bytes { what })
        };
        Ok(LightBlock::new(
            signed_header,
            set(&self.validators, "validators")?,
            set(&self.next_validators, "next validators")?,
            tendermint::node::Id::new([0; 20]),
        ))
    }
}

/// Bajty protobuf `tendermint.types.Header` nagłówka `header`.
pub fn header_bytes(header: &Header) -> Vec<u8> {
    Protobuf::<RawHeader>::encode_vec(header.clone())
}

/// Nagłówek z bajtów protobuf, gdy są jego postacią kanoniczną. Niczego nie sprawdza poza
/// kodowaniem: nagłówek staje się [`Linked`] dopiero w łańcuchu skrótów.
pub fn header_of_bytes(bytes: &[u8]) -> Result<Header, LightError> {
    Protobuf::<RawHeader>::decode_vec(bytes)
        .ok()
        .filter(|header: &Header| header_bytes(header) == bytes)
        .ok_or(LightError::Bytes { what: "header" })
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
    /// Bloki, którym odświeżenie po kolei zaufało, każdy od poprzedniego.
    path: Vec<Trusted>,
    /// Pobrane bloki, którym jeszcze nie ufamy; cel na dnie, ostatnio pobrany na wierzchu.
    pending: Vec<LightBlock>,
    wanted: Option<u64>,
    fetched: usize,
    period: TrustPeriod,
    options: Options,
}

impl Update {
    /// Zaczyna w chwili `now` odświeżenie `trusted` do wysokości `target` z okresem zaufania
    /// `period`. Zaufanie, które wygasło, nie odświeża się (także do zaufanej wysokości: węzeł,
    /// który stoi, nie przedłuża zaufania); gdy cel jest zaufaną wysokością, odświeżenie od razu
    /// się kończy.
    pub fn new(
        trusted: Trusted,
        target: u64,
        period: TrustPeriod,
        now: Time,
    ) -> Result<(Self, Step), LightError> {
        trusted.check(period, now)?;
        let options = Options {
            trust_threshold: TrustThreshold::ONE_THIRD,
            trusting_period: period.duration(),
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
            path: Vec::new(),
            pending: Vec::new(),
            wanted,
            fetched: 0,
            period,
            options,
        };
        Ok((update, step))
    }

    /// Najwyższy nagłówek, któremu odświeżenie dotąd zaufało. Po odmowie wołający zapisuje go,
    /// żeby następne odświeżenie nie zaczynało od początku.
    pub fn trusted(&self) -> &Trusted {
        &self.trusted
    }

    /// Droga odświeżenia: bloki, którym dotąd zaufało, po kolei, każdy od poprzedniego (pierwszy
    /// od zaufanego na starcie). Kto ufa temu samemu nagłówkowi startu, sprawdzi każdy z nich od
    /// poprzedniego bez bisekcji.
    pub fn path(&self) -> &[Trusted] {
        &self.path
    }

    /// Przyjmuje blok wysokości z ostatniego [`Step::Fetch`] w chwili `now` i mówi, co dalej.
    pub fn feed(&mut self, block: LightBlock, now: Time) -> Result<Step, LightError> {
        let wanted = self.wanted.take().ok_or(LightError::Over)?;
        let got = block.signed_header.header.height.value();
        if got != wanted {
            return Err(LightError::WrongHeight { wanted, got });
        }
        self.fetched += 1;
        sound(&block)?;
        self.trusted.check(self.period, now)?;
        self.pending.push(block);

        let verifier = ProdVerifier::default();
        while let Some(untrusted) = self.pending.last() {
            let height = untrusted.signed_header.header.height.value();
            // Przy pominięciu wysokości bez szans na 1/3 zaufanego zbioru: od razu bisekcja. Tanie
            // sprawdzenia weryfikatora (bez podpisów) idą przed skrótem, żeby nagłówek, który i tak
            // jest zły, dostał odmowę teraz, a nie dopiero po bisekcji.
            let state = untrusted.as_untrusted_state();
            let trusted = self.trusted.block.as_trusted_state();
            let passes = |verdict: Verdict| matches!(verdict, Verdict::Success);
            let hopeless = height > self.trusted.height() + 1
                && passes(verifier.verify_validator_sets(&state))
                && passes(verifier.validate_against_trusted(&state, &trusted, &self.options, now))
                && passes(verifier.check_header_is_from_past(&state, &self.options, now))
                && !trust_possible(untrusted, &self.trusted);
            let verdict = if hopeless {
                None
            } else {
                Some(verifier.verify_update_header(
                    untrusted.as_untrusted_state(),
                    self.trusted.block.as_trusted_state(),
                    &self.options,
                    now,
                ))
            };
            // Weryfikator sprawdza czas przed podpisami: nagłówek z przyszłości, który przechodzi
            // w chwili swojego czasu, podpisali zaufani walidatorzy, więc winny jest zegar. Każdy
            // inny to odmowa od razu, także bez trzeciej części zaufanej mocy (bez bisekcji).
            // Pominięcie bez szans na 1/3 zaufanej mocy zostaje odmową bez sprawdzania podpisów.
            if let Some(Verdict::Invalid(VerificationErrorDetail::HeaderFromTheFuture(_))) = verdict
            {
                let time = untrusted.signed_header.header.time;
                let signed = (height == self.trusted.height() + 1
                    || trust_possible(untrusted, &self.trusted))
                    && matches!(
                        verifier.verify_update_header(
                            untrusted.as_untrusted_state(),
                            self.trusted.block.as_trusted_state(),
                            &self.options,
                            time,
                        ),
                        Verdict::Success
                    );
                if signed {
                    // Parametry bloku jak przy przyjęciu: FW-300 przed zegarem.
                    parameters(untrusted)?;
                    return Err(LightError::ClockBehind { height, time, now });
                }
                return Err(LightError::FromTheFuture { height, time, now });
            }
            match verdict {
                Some(Verdict::Success) => {
                    // Parametry bloku po podpisach: odmowa FW-300 mówi wtedy o nagłówku, który
                    // podpisali walidatorzy, a nie o tym, co podał dowolny węzeł.
                    parameters(untrusted)?;
                    let block = self.pending.pop().expect("the loop holds a pending block");
                    self.trusted = Trusted { block };
                    self.path.push(self.trusted.clone());
                }
                None | Some(Verdict::NotEnoughTrust(_)) => {
                    if self.fetched == MAX_BLOCKS {
                        return Err(LightError::TooManyBlocks);
                    }
                    // Sąsiednie wysokości sprawdza się kolejno, bez progu 1/3, więc tu cel jest
                    // co najmniej dwa bloki dalej i środek leży między nimi.
                    let pivot = self.trusted.height() + (height - self.trusted.height()) / 2;
                    self.wanted = Some(pivot);
                    return Ok(Step::Fetch(pivot));
                }
                Some(Verdict::Invalid(detail)) => {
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

/// Czy podpisy bloku mogą mieć więcej niż 1/3 mocy zaufanego zbioru następnego: górna granica
/// bez sprawdzania podpisów, czyli moc walidatorów tego zbioru, których adresy stoją w podpisach
/// za blokiem (`Commit`; głosy na nil i nieobecne weryfikator też pomija). Weryfikator liczy tę
/// samą moc tylko z ważnych podpisów, więc gdy granica nie przekracza 1/3, jego werdykt to brak
/// zaufania albo odmowa, nigdy przyjęcie. Oszczędza tysiące weryfikacji podpisów przy zbiorze,
/// który węzeł zmyślił (M2 planu kroku 3).
fn trust_possible(untrusted: &LightBlock, trusted: &Trusted) -> bool {
    let signed: HashSet<account::Id> = untrusted
        .signed_header
        .commit
        .signatures
        .iter()
        .filter_map(|signature| match signature {
            CommitSig::BlockIdFlagCommit {
                validator_address, ..
            } => Some(*validator_address),
            _ => None,
        })
        .collect();
    let set = &trusted.block.next_validators;
    let power: u128 = set
        .validators()
        .iter()
        .filter(|validator| signed.contains(&validator.address))
        .map(|validator| u128::from(validator.power.value()))
        .sum();
    let total: u128 = set
        .validators()
        .iter()
        .map(|validator| u128::from(validator.power.value()))
        .sum();
    // Próg weryfikatora: moc / suma > 1/3.
    3 * power > total
}

/// Oba zbiory walidatorów bloku są zdrowe ([`healthy`]).
fn sound(block: &LightBlock) -> Result<(), LightError> {
    let height = block.signed_header.header.height.value();
    for set in [&block.validators, &block.next_validators] {
        healthy(set.validators()).map_err(|reason| LightError::Validators { height, reason })?;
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

/// Walidatorów jest od 1 do [`MAX_VALIDATORS`], adresy wyprowadzone z kluczy i bez powtórzeń
/// (adres jest skrótem klucza, więc różne adresy to też różne klucze), moc każdego większą od
/// zera, a sumę mocy w granicy [`Set::MAX_TOTAL_VOTING_POWER`]. Zbiór z węzła mógł powstać bez
/// sprawdzeń konstruktora (`Set` ma pole publiczne), a weryfikator dodaje i mnoży moce bez
/// sprawdzania przepełnienia.
fn healthy(validators: &[Info]) -> Result<(), String> {
    let count = validators.len();
    if count == 0 || count > MAX_VALIDATORS {
        return Err(format!(
            "{count} validators, not between 1 and {MAX_VALIDATORS}"
        ));
    }
    let mut addresses = HashSet::new();
    let mut total: u64 = 0;
    for validator in validators {
        let power = validator.power.value();
        if power == 0 {
            return Err(format!("the validator {} has no power", validator.address));
        }
        total = total
            .checked_add(power)
            .filter(|total| *total <= Set::MAX_TOTAL_VOTING_POWER)
            .ok_or_else(|| format!("the voting power is above {}", Set::MAX_TOTAL_VOTING_POWER))?;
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
