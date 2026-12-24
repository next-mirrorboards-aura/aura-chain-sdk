//! Dostawca bloków lekkiego klienta z CometBFT RPC (krok 3 planu FW-296): z odpowiedzi węzła
//! robi to, co sprawdza rdzeń ([`crate::light`], [`crate::outcome`]), z limitami ze stałych,
//! nie z pól odpowiedzi.
//!
//! Nic, co węzeł podał, nie wychodzi stąd niesprawdzone: publiczne wyjścia [`Source`] to
//! [`Trusted`] (przez rdzeń), [`Linked`] (łańcuchem skrótów od nagłówka na zaufanym łańcuchu),
//! [`InBlock`] (przez `outcome::prove` z nagłówkiem [`Linked`]) i sama wysokość najnowszego
//! nagłówka ([`Source::latest`]), która tylko wskazuje cel odświeżenia.
//! Parsowanie jest prywatne.
//!
//! Wejście-wyjście podaje wołający przez [`Fetch`] (strażnik i `x` przez HTTP, przeglądarka
//! przez `fetch`); ten moduł nie ma sieci ani zegara, więc buduje się do przeglądarki (FW-293).
//! Węzeł bez danych (przycięty, bez wyników, za nisko) daje [`CometError::Unavailable`]: to zawsze
//! „nieznany, spróbuj innego węzła”, nigdy dowód porażki ani stan trwały.

use std::fmt;
use std::marker::PhantomData;

use base64::Engine as _;
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use sha2::{Digest, Sha256};
use tendermint::Time;
use tendermint::block::Header;
use tendermint::block::signed_header::SignedHeader;
use tendermint::validator::{Info, Set};
use tendermint_light_client_verifier::types::LightBlock;

use crate::light::{
    self, Anchor, BLOCK_MAX_BYTES, BLOCK_MAX_TXS, Checkpoint, LightError, Linked, MAX_BACK,
    MAX_VALIDATORS, Step, TrustPeriod, Trusted, Update,
};
use crate::outcome::{self, Compact, Evidence, InBlock, Outcome, OutcomeError};
use crate::proto::aura::results::v1::QueryOutcomesResponse;

#[cfg(feature = "rpc")]
mod http;
#[cfg(feature = "rpc")]
pub use http::HttpFetch;

/// Najwięcej bajtów odpowiedzi `/commit`: [`MAX_VALIDATORS`] podpisów po około 250 bajtów JSON
/// i nagłówek.
pub const COMMIT_LIMIT: usize = 512 * 1024;

/// Najwięcej walidatorów na stronę `/validators` (`maxPerPage` CometBFT).
pub const PER_PAGE: usize = 100;

/// Najwięcej stron `/validators` jednego zbioru.
pub const MAX_PAGES: usize = MAX_VALIDATORS.div_ceil(PER_PAGE);

/// Najwięcej bajtów strony `/validators`: [`PER_PAGE`] walidatorów po około 300 bajtów JSON.
pub const VALIDATORS_LIMIT: usize = 64 * 1024;

/// Najwięcej bajtów odpowiedzi `/header`.
pub const HEADER_LIMIT: usize = 8 * 1024;

/// Najwięcej bajtów odpowiedzi `/block`. Blok ma w protobufie najwyżej [`BLOCK_MAX_BYTES`]
/// (transakcje i dowody nadużyć razem); transakcje w base64 to 4/3 bajtów, dowody nadużyć
/// w JSON do około 4 razy, a `last_commit` to podpisy jak w `/commit`.
pub const BLOCK_LIMIT: usize = 4 * BLOCK_MAX_BYTES as usize + COMMIT_LIMIT;

/// Najwięcej bajtów wszystkich odpowiedzi jednego [`Source::update`] u wołającego, który nie
/// potrzebuje mniejszego budżetu (`x`), i jednego [`Source::enter`] albo [`Source::prove`]:
/// bisekcja [`light::MAX_BLOCKS`]
/// bloków ze zbiorami do [`MAX_VALIDATORS`] walidatorów (około 0,7 MB na blok ze zmianą zbioru).
/// Więcej to węzeł, który karmi klienta zmyślonymi blokami (M2 planu kroku 3); postęp zostaje
/// w [`Stopped`], więc następne odświeżenie idzie dalej.
pub const UPDATE_BUDGET: usize = 64 * 1024 * 1024;

/// Najwięcej znaków tekstu od węzła w błędzie.
const REASON_LENGTH: usize = 200;

/// Odpowiedź HTTP węzła: status i ciało.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Status HTTP.
    pub status: u16,
    /// Ciało.
    pub body: Vec<u8>,
}

/// Pobranie nie dało odpowiedzi.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// Ciało jest dłuższe niż limit.
    #[error("the answer is longer than {limit} bytes")]
    TooLarge {
        /// Limit.
        limit: usize,
    },
    /// Połączenie, termin, przekierowanie, kodowanie albo inna porażka transportu.
    #[error("{0}")]
    Failed(String),
}

/// Pobieranie odpowiedzi węzła CometBFT RPC metodą GET.
///
/// Kontrakt (M6 planu kroku 3):
/// - ciało dłuższe niż `limit` bajtów to [`FetchError::TooLarge`] po odczytaniu `limit + 1`
///   bajtów, bez czytania reszty i bez obcinania; bajty liczy się po rozpakowaniu, a najlepiej bez
///   kompresji w ogóle;
/// - jeden termin na całe żądanie (połączenie, nagłówki i ciało), nie na pojedynczy odczyt;
/// - bez przekierowań i bez ciasteczek;
/// - odpowiedź z dowolnym statusem wraca jako [`Answer`]: błędy JSON-RPC węzeł wysyła z HTTP 404
///   i 500, a czyta je ten moduł.
// Przyszłe wołające (strażnik, `x`) mają konkretny typ, więc `Send` przyszłości wynika z niego.
#[allow(async_fn_in_trait)]
pub trait Fetch {
    /// Odpowiedź na `GET path`, gdzie `path` to ścieżka z zapytaniem, np. `/header?height=5`.
    async fn get(&self, path: &str, limit: usize) -> Result<Answer, FetchError>;
}

/// Odmowa albo porażka pytania węzła o wyniki bloku ([`Outcomes`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OutcomesError {
    /// Węzeł nie ma usługi wyników (inna implementacja albo inne wydanie węzła).
    #[error("{0}")]
    Unimplemented(String),
    /// Węzeł nie ma wyników tej wysokości: blok przyszły, przycięty albo wyniki odrzucone.
    #[error("{0}")]
    NotFound(String),
    /// Węzeł czyta już najwięcej bloków naraz („busy”). Odpowiedź dłuższą niż
    /// [`crate::light::OUTCOMES_LIMIT`] bajtów klient gRPC odrzuca przy czytaniu jako porażkę
    /// transportu ([`Self::Failed`]).
    #[error("{0}")]
    Exhausted(String),
    /// Odpowiedź poza granicą swojego odczytu (`crate::chain::OutcomesAnswer`), sprawdzaną przed
    /// dekodowaniem: węzeł, który się myli.
    #[error("an answer over the bound of its read: {0}")]
    Bound(mirrorboards_chain_sdk::wire::Exceeded),
    /// Węzeł odrzucił pytanie jako złe; pytanie [`Source`] jest zawsze dobre (pozycje z bloku),
    /// więc to węzeł, który się myli.
    #[error("{0}")]
    Refused(String),
    /// Połączenie, termin albo inna porażka transportu.
    #[error("{0}")]
    Failed(String),
}

/// Pytanie węzła aury o wyniki bloku `aura.results.v1.Query/Outcomes` (plan A′): skróty liści
/// wszystkich wyników bloku i pełne wyniki na pozycjach `indices`. Odpowiedź od węzła niczego nie
/// dowodzi sama: dowodzą jej `data_hash` i `last_results_hash` zaufanych nagłówków
/// ([`outcome::verify`]).
///
/// Kontrakt: odpowiedź dłuższa niż [`crate::light::OUTCOMES_LIMIT`] bajtów to odmowa bez czytania reszty
/// ([`OutcomesError::Failed`]), a węzeł zajęty dostaje kilka prób, zanim zostanie
/// [`OutcomesError::Exhausted`]; kody odmów węzła jak w [`OutcomesError`].
// Wołający (`x`, testy) mają konkretny typ, więc `Send` przyszłości wynika z niego.
#[allow(async_fn_in_trait)]
pub trait Outcomes {
    /// Wyniki bloku `height` na pozycjach `indices` (ściśle rosnąco).
    async fn outcomes(
        &self,
        height: u64,
        indices: &[u32],
    ) -> Result<QueryOutcomesResponse, OutcomesError>;
}

impl<O: Outcomes> Outcomes for &O {
    async fn outcomes(
        &self,
        height: u64,
        indices: &[u32],
    ) -> Result<QueryOutcomesResponse, OutcomesError> {
        O::outcomes(self, height, indices).await
    }
}

/// Dlaczego dostawca nie dał zaufanego nagłówka albo dowodu.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CometError {
    /// Rdzeń odmówił bloku.
    #[error(transparent)]
    Light(#[from] LightError),
    /// Dowód wyniku się nie zgadza.
    #[error(transparent)]
    Outcome(#[from] OutcomeError),
    /// Węzeł nie ma danych (przycięty, za nisko, bez wyników) albo zwrócił błąd: nieznane,
    /// spróbuj innego węzła. Tekst pochodzi od węzła, więc nic nie dowodzi.
    #[error("the aura node has no answer for {path}: {reason}")]
    Unavailable {
        /// Żądanie.
        path: String,
        /// Tekst węzła, oczyszczony.
        reason: String,
    },
    /// Odpowiedź jest dłuższa niż limit: jak [`CometError::Unavailable`].
    #[error("the answer of the aura node for {path} is longer than {limit} bytes")]
    TooLarge {
        /// Żądanie.
        path: String,
        /// Limit.
        limit: usize,
    },
    /// Odpowiedź nie jest tym, o co pytano.
    #[error("the answer of the aura node for {path} is invalid: {reason}")]
    Invalid {
        /// Żądanie.
        path: String,
        /// Opis.
        reason: String,
    },
    /// Transport zawiódł.
    #[error("the aura node did not answer {path}: {reason}")]
    Fetch {
        /// Żądanie.
        path: String,
        /// Opis.
        reason: String,
    },
    /// Odświeżenie pobrałoby więcej bajtów niż jego budżet.
    #[error("the update would fetch more than {limit} bytes")]
    Budget {
        /// Budżet w bajtach.
        limit: usize,
    },
    /// Termin odświeżenia minął przed następnym żądaniem do węzła.
    #[error("the update ran out of its time")]
    Deadline,
    /// Nagłówek h+1 dowodu wyniku jest wyżej niż zaufany: najpierw odświeżenie.
    #[error("the header of height {height} is above the trusted height {trusted}")]
    NotTrusted {
        /// Wysokość nagłówka h+1.
        height: u64,
        /// Zaufana wysokość.
        trusted: u64,
    },
}

/// Odświeżenie przerwane: błąd i najwyższy nagłówek, któremu dotąd zaufało (wołający go zapisuje).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    /// Błąd.
    pub error: CometError,
    /// Postęp.
    pub trusted: Trusted,
    /// Front bisekcji: wysokość bloku, po który odświeżenie szło, gdy minął termin albo skończył
    /// się budżet ([`CometError::Deadline`], [`CometError::Budget`]). Następne odświeżenie
    /// z tym celem nie zaczyna od pierwotnego celu, który już się nie zmieścił.
    pub frontier: Option<u64>,
}

/// Dostawca bloków z węzła CometBFT RPC.
#[derive(Debug)]
pub struct Source<F> {
    fetch: F,
}

impl<F: Fetch> Source<F> {
    /// Dostawca pobierający przez `fetch`.
    pub fn new(fetch: F) -> Self {
        Self { fetch }
    }

    /// Wysokość najnowszego nagłówka węzła: tylko cel odświeżenia, nic więcej.
    pub async fn latest(&self) -> Result<u64, CometError> {
        let header = self
            .header("/header".to_owned(), &mut Meter::new(UPDATE_BUDGET))
            .await?;
        Ok(header.height.value())
    }

    /// Skrót nagłówka pierwszego bloku, tak jak podaje go węzeł, bez dowodu: rozróżnia dwa łańcuchy
    /// o tym samym chain-id, z których drugi zaczął od nowa, i do niczego więcej się nie nadaje.
    pub async fn first(&self) -> Result<[u8; 32], CometError> {
        const PATH: &str = "/header?height=1";
        let header = self
            .header(PATH.to_owned(), &mut Meter::new(UPDATE_BUDGET))
            .await?;
        if header.height.value() != 1 {
            return Err(invalid(PATH, format!("the height {}", header.height)));
        }
        let hash = header.hash();
        <[u8; 32]>::try_from(hash.as_bytes()).map_err(|_| invalid(PATH, "a header without a hash"))
    }

    /// Wchodzi do zaufania z punktu kontrolnego ([`light::enter`]).
    pub async fn enter(
        &self,
        checkpoint: &Checkpoint,
        period: TrustPeriod,
        now: Time,
    ) -> Result<Trusted, CometError> {
        let block = self
            .light_block(checkpoint.height, &mut Meter::new(UPDATE_BUDGET))
            .await?;
        Ok(light::enter(checkpoint, block, period, now)?)
    }

    /// Odświeża zaufanie do wysokości `target` ([`Update`]) najwyżej `budget` bajtami odpowiedzi;
    /// `now` podaje chwilę przy każdym bloku, bo pobieranie trwa, a `expired` mówi przed każdym
    /// żądaniem do węzła po pierwszym bloku, także między stronami zbioru walidatorów jednego bloku,
    /// czy minął termin wołającego (bez zegara w rdzeniu, więc także w wasm32). Pierwszy blok idzie
    /// bez terminu, więc każda aktualizacja posuwa się choćby o blok. Po błędzie,
    /// także po terminie, zwraca postęp: każdy przyjęty blok zostaje. Bloki bisekcji, którym
    /// jeszcze nie ufamy, przepadają, więc termin musi mieścić log₂ odstępu pobrań, zanim zaufanie
    /// pójdzie dalej (przy zbiorze, który ma 1/3 mocy zaufanego, wystarcza jedno), albo wołający
    /// celuje następnym razem we front bisekcji ([`Stopped::frontier`]).
    pub async fn update(
        &self,
        trusted: Trusted,
        target: u64,
        period: TrustPeriod,
        budget: usize,
        now: impl Fn() -> Time,
        expired: impl Fn() -> bool,
    ) -> Result<Trusted, Box<Stopped>> {
        let start = trusted.clone();
        let mut path = self
            .update_path(trusted, target, period, budget, now, expired)
            .await?;
        Ok(path.pop().unwrap_or(start))
    }

    /// Jak [`Self::update`], ale zwraca drogę: kolejne bloki, którym odświeżenie zaufało, każdy
    /// od poprzedniego (pierwszy od `trusted`), ostatni na wysokości `target`; pusta, gdy cel to
    /// zaufana wysokość. Kto ufa temu samemu `trusted`, sprawdzi każdy blok drogi od poprzedniego
    /// bez bisekcji (np. demon skarbca, który nie pyta węzła).
    pub async fn update_path(
        &self,
        trusted: Trusted,
        target: u64,
        period: TrustPeriod,
        budget: usize,
        now: impl Fn() -> Time,
        expired: impl Fn() -> bool,
    ) -> Result<Vec<Trusted>, Box<Stopped>> {
        let stopped = |error: CometError, trusted: &Trusted| {
            Box::new(Stopped {
                error,
                trusted: trusted.clone(),
                frontier: None,
            })
        };
        let start = trusted.clone();
        let (mut update, mut step) = Update::new(trusted, target, period, now())
            .map_err(|error| stopped(error.into(), &start))?;
        // Pierwszy blok idzie zawsze w całości, bez terminu: każda aktualizacja posuwa bisekcję
        // (front) choćby o jeden blok, a termin przekracza najwyżej o jeden blok.
        let first = std::cell::Cell::new(true);
        let after_first = || !first.get() && expired();
        let mut meter = Meter::within(budget, &after_first);
        loop {
            match step {
                Step::Done(_) => return Ok(update.path().to_vec()),
                Step::Fetch(height) => {
                    let block = self
                        .light_block(height, &mut meter)
                        .await
                        .map_err(|error| {
                            let frontier =
                                matches!(error, CometError::Deadline | CometError::Budget { .. })
                                    .then_some(height);
                            Box::new(Stopped {
                                frontier,
                                ..*stopped(error, update.trusted())
                            })
                        })?;
                    first.set(false);
                    step = update
                        .feed(block, now())
                        .map_err(|error| stopped(error.into(), update.trusted()))?;
                }
            }
        }
    }

    /// Nagłówki od wysokości o 1 niższej niż `top` w dół do `lowest` włącznie, każdy związany
    /// z `top` łańcuchem skrótów (najwyżej [`MAX_BACK`]); pusto, gdy `lowest` to wysokość `top`.
    pub async fn chain(&self, top: &Linked, lowest: u64) -> Result<Vec<Linked>, CometError> {
        let height = top.height();
        if lowest > height {
            return Err(CometError::NotTrusted {
                height: lowest,
                trusted: height,
            });
        }
        let back = height - lowest;
        if back == 0 {
            return Ok(Vec::new());
        }
        // Porównanie w u64, przed rzutowaniem (na wasm32 usize ma 32 bity).
        if back > MAX_BACK as u64 {
            return Err(LightError::Unlinked {
                height: lowest,
                reason: format!("{back} headers back, more than {MAX_BACK}"),
            }
            .into());
        }
        let mut headers = Vec::with_capacity(MAX_BACK);
        for below in (lowest..height).rev() {
            headers.push(
                self.header(
                    format!("/header?height={below}"),
                    &mut Meter::new(UPDATE_BUDGET),
                )
                .await?,
            );
        }
        Ok(top.chain(&headers)?)
    }

    /// Nagłówek przystanku `anchor` od węzła, gdy jest dokładnie nim ([`Linked::anchored`]).
    pub async fn anchored(&self, anchor: &Anchor) -> Result<Linked, CometError> {
        let header = self
            .header(
                format!("/header?height={}", anchor.height()),
                &mut Meter::new(UPDATE_BUDGET),
            )
            .await?;
        Ok(Linked::anchored(anchor, header)?)
    }

    /// Co blok wysokości `height` mówi o transakcji o skrócie `tx` (FW-296): blok od węzła RPC,
    /// wyniki od `outcomes`, nagłówek h+1 to `top` albo nagłówek związany z nim (`top` co
    /// najmniej na h+1, najwyżej [`MAX_BACK`] wyżej). Dowód z bajtami transakcji bloku daje
    /// [`Self::in_block`].
    pub async fn prove(
        &self,
        top: &Linked,
        height: u64,
        tx: &[u8; 32],
        outcomes: impl Outcomes,
    ) -> Result<InBlock, CometError> {
        // Wysokość od wołającego (np. z węzła): bez przepełnienia, u64::MAX jest zawsze ponad
        // zaufaną.
        let next = height.saturating_add(1);
        let next = match self.chain(top, next).await?.pop() {
            Some(linked) => linked,
            None => top.clone(),
        };
        Ok(self.in_block(&next, tx, outcomes).await?.found)
    }

    /// Co blok o 1 niższy od `next` mówi o transakcji o skrócie `tx`: blok od węzła RPC i wyniki
    /// od `outcomes` (bez `/block_results`, którego rozmiaru nic nie ogranicza), z dowodem
    /// zwięzłym i bajtami transakcji bloku, które sprawdzający bez węzła (demon skarbca) czyta sam.
    pub async fn in_block(
        &self,
        next: &Linked,
        tx: &[u8; 32],
        outcomes: impl Outcomes,
    ) -> Result<Evidence, CometError> {
        let height = next.height().saturating_sub(1);
        if height == 0 {
            return Err(invalid("/block", "no block below the first header"));
        }
        let path = format!("/block?height={height}");
        let answer = self
            .get(&path, BLOCK_LIMIT, &mut Meter::new(UPDATE_BUDGET))
            .await?;
        let (header, transactions) = parse(&path, &answer, PhantomData::<BlockResult>)?
            .and_then(|result| result.block)
            .map(|block| (block.header, block.transactions))
            .ok_or_else(|| unavailable(&path, "no block"))?;
        // Odpowiedź z blokiem nie jest już potrzebna, zanim przyjdą wyniki.
        drop(answer);
        let tx_hashes: Vec<[u8; 32]> = transactions
            .iter()
            .map(|transaction| Sha256::digest(transaction).into())
            .collect();
        if header.height.value() != height {
            return Err(invalid(&path, format!("the height {}", header.height)));
        }

        let indices: Vec<u32> = tx_hashes
            .iter()
            .enumerate()
            .filter(|(_, hash)| *hash == tx)
            // Blok ma najwyżej BLOCK_MAX_TXS transakcji (sprawdzone przy czytaniu).
            .map(|(index, _)| u32::try_from(index).expect("a position below BLOCK_MAX_TXS"))
            .collect();
        let path = format!("aura.results.v1.Query/Outcomes?height={height}");
        let response = outcomes
            .outcomes(height, &indices)
            .await
            .map_err(|error| outcomes_error(&path, height, error))?;
        let compact = compact(&path, height, tx_hashes, response)?;
        let found = outcome::verify(&header, next, &compact, tx)?;
        Ok(Evidence {
            found,
            compact,
            transactions,
        })
    }

    /// Nagłówek z `/header` (od węzła, bez sprawdzenia).
    async fn header(&self, path: String, meter: &mut Meter<'_>) -> Result<Header, CometError> {
        let answer = self.get(&path, HEADER_LIMIT, meter).await?;
        parse(&path, &answer, PhantomData::<HeaderResult>)?
            .and_then(|result| result.header)
            .ok_or_else(|| unavailable(&path, "no header"))
    }

    /// Lekki blok wysokości `height`: podpisany nagłówek i oba zbiory walidatorów, zbudowane przez
    /// rdzeń ([`light::validators`]). Zbiór następny jest pobierany tylko wtedy, gdy nagłówek
    /// zapowiada inny niż swój.
    async fn light_block(
        &self,
        height: u64,
        meter: &mut Meter<'_>,
    ) -> Result<LightBlock, CometError> {
        let path = format!("/commit?height={height}");
        let answer = self.get(&path, COMMIT_LIMIT, meter).await?;
        let signed_header = parse(&path, &answer, PhantomData::<CommitResult>)?
            .map(|result| result.signed_header)
            .ok_or_else(|| unavailable(&path, "no commit"))?;
        if signed_header.header.height.value() != height {
            return Err(invalid(
                &path,
                format!("the height {}", signed_header.header.height),
            ));
        }
        let validators = self.validators(height, meter).await?;
        let header = &signed_header.header;
        let next_validators = if header.next_validators_hash == header.validators_hash {
            validators.clone()
        } else {
            self.validators(height + 1, meter).await?
        };
        Ok(LightBlock::new(
            signed_header,
            validators,
            next_validators,
            tendermint::node::Id::new([0; 20]),
        ))
    }

    /// Zbiór walidatorów wysokości `height` ze wszystkich stron `/validators`.
    async fn validators(&self, height: u64, meter: &mut Meter<'_>) -> Result<Set, CometError> {
        let mut all: Vec<Info> = Vec::new();
        let mut total = None;
        for page in 1..=MAX_PAGES {
            let path = format!("/validators?height={height}&page={page}&per_page={PER_PAGE}");
            let answer = self.get(&path, VALIDATORS_LIMIT, meter).await?;
            let result = parse(&path, &answer, PhantomData::<ValidatorsResult>)?
                .ok_or_else(|| unavailable(&path, "no validators"))?;
            let count = result.validators.len();
            if result.block_height != height {
                return Err(invalid(
                    &path,
                    format!("the height {}", result.block_height),
                ));
            }
            if result.count != count || count > PER_PAGE {
                return Err(invalid(
                    &path,
                    format!("{count} validators, count {}", result.count),
                ));
            }
            let expected = *total.get_or_insert(result.total);
            if result.total != expected || expected == 0 || expected > MAX_VALIDATORS {
                return Err(invalid(&path, format!("the total {}", result.total)));
            }
            all.extend(result.validators);
            if all.len() == expected {
                return Ok(light::validators(height, all)?);
            }
            // Każda strona poza ostatnią jest pełna.
            if count != PER_PAGE || all.len() > expected {
                return Err(invalid(
                    &path,
                    format!("{count} validators on a page before the last one"),
                ));
            }
        }
        Err(invalid(
            &format!("/validators?height={height}"),
            format!("more than {MAX_PAGES} pages"),
        ))
    }

    /// Odpowiedź na `path` najwyżej `limit` bajtów, licząca bajty do budżetu odświeżenia, o ile
    /// termin odświeżenia jeszcze nie minął.
    async fn get(
        &self,
        path: &str,
        limit: usize,
        meter: &mut Meter<'_>,
    ) -> Result<Answer, CometError> {
        if (meter.expired)() {
            return Err(CometError::Deadline);
        }
        let answer = self
            .fetch
            .get(path, limit)
            .await
            .map_err(|error| match error {
                FetchError::TooLarge { limit } => CometError::TooLarge {
                    path: path.to_owned(),
                    limit,
                },
                FetchError::Failed(reason) => CometError::Fetch {
                    path: path.to_owned(),
                    reason: clean(&reason),
                },
            })?;
        if answer.body.len() > limit {
            return Err(CometError::TooLarge {
                path: path.to_owned(),
                limit,
            });
        }
        meter.spent += answer.body.len();
        if meter.spent > meter.budget {
            return Err(CometError::Budget {
                limit: meter.budget,
            });
        }
        Ok(answer)
    }
}

/// Odmowa albo porażka pytania o wyniki bloku `height` jako błąd dostawcy: węzeł bez usługi, bez
/// wyników albo zajęty to „nieznany, spróbuj innego węzła” ([`CometError::Unavailable`]), węzeł,
/// który odrzuca dobre pytanie, to odpowiedź nie do przyjęcia ([`CometError::Invalid`]).
fn outcomes_error(path: &str, height: u64, error: OutcomesError) -> CometError {
    let unavailable = |reason: String| CometError::Unavailable {
        path: path.to_owned(),
        reason,
    };
    match error {
        OutcomesError::Unimplemented(_) => unavailable(
            "the node does not serve the results of blocks (aura.results.v1)".to_owned(),
        ),
        OutcomesError::NotFound(reason) => unavailable(format!(
            "the node has no results of block {height}: {}",
            clean(&reason)
        )),
        OutcomesError::Exhausted(reason) => {
            unavailable(format!("the node is busy: {}", clean(&reason)))
        }
        OutcomesError::Bound(exceeded) => invalid(
            path,
            format!("the node gave results over the bound of their read: {exceeded}"),
        ),
        OutcomesError::Refused(reason) => invalid(
            path,
            format!(
                "the node refused a question about the block: {}",
                clean(&reason)
            ),
        ),
        OutcomesError::Failed(reason) => CometError::Fetch {
            path: path.to_owned(),
            reason: clean(&reason),
        },
    }
}

/// Zwięzły dowód z list skrótów transakcji bloku `height` i odpowiedzi węzła o jego wyniki, jeszcze
/// niesprawdzony: liczby i skróty sprawdza [`outcome::verify`].
fn compact(
    path: &str,
    height: u64,
    tx_hashes: Vec<[u8; 32]>,
    response: QueryOutcomesResponse,
) -> Result<Compact, CometError> {
    if response.height != height {
        return Err(invalid(path, format!("the height {}", response.height)));
    }
    if response.result_leaves.len() > BLOCK_MAX_TXS {
        return Err(invalid(
            path,
            format!(
                "{} result leaves, more than {BLOCK_MAX_TXS}",
                response.result_leaves.len()
            ),
        ));
    }
    let result_leaves = response
        .result_leaves
        .iter()
        .map(|leaf| <[u8; 32]>::try_from(&leaf[..]))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid(path, "a result leaf that is not 32 bytes"))?;
    let outcomes = response
        .outcomes
        .into_iter()
        .map(|outcome| Outcome {
            code: outcome.code,
            data: outcome.data,
            gas_wanted: outcome.gas_wanted,
            gas_used: outcome.gas_used,
        })
        .collect();
    Ok(Compact {
        tx_hashes,
        result_leaves,
        outcomes,
    })
}

/// Bajty odpowiedzi jednego wywołania [`Source`] wobec jego budżetu.
struct Meter<'a> {
    spent: usize,
    budget: usize,
    /// Czy minął termin wołającego: sprawdzane przed każdym żądaniem.
    expired: &'a dyn Fn() -> bool,
}

impl Meter<'static> {
    fn new(budget: usize) -> Self {
        Self {
            spent: 0,
            budget,
            expired: &|| false,
        }
    }
}

impl<'a> Meter<'a> {
    fn within(budget: usize, expired: &'a dyn Fn() -> bool) -> Self {
        Self {
            spent: 0,
            budget,
            expired,
        }
    }
}

fn unavailable(path: &str, reason: &str) -> CometError {
    CometError::Unavailable {
        path: path.to_owned(),
        reason: reason.to_owned(),
    }
}

fn invalid(path: &str, reason: impl Into<String>) -> CometError {
    CometError::Invalid {
        path: path.to_owned(),
        reason: reason.into(),
    }
}

/// Tekst od węzła z samymi drukowalnymi znakami ASCII (bez sekwencji terminala, znaków kierunku
/// pisma i znaków zerowej szerokości; inne znaki to `?`) i najwyżej [`REASON_LENGTH`] znaków.
fn clean(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_ascii_control())
        .map(|character| match character {
            ' '..='~' => character,
            _ => '?',
        })
        .take(REASON_LENGTH)
        .collect()
}

/// Wynik koperty JSON-RPC 2.0 z odpowiedzi `answer` na `path`: `None`, gdy wynik to `null`.
/// Błąd JSON-RPC (węzeł wysyła go z HTTP 404 i 500) to [`CometError::Unavailable`].
fn parse<'a, S: DeserializeSeed<'a>>(
    path: &str,
    answer: &'a Answer,
    seed: S,
) -> Result<Option<S::Value>, CometError> {
    let mut deserializer = serde_json::Deserializer::from_slice(&answer.body);
    let envelope = EnvelopeSeed(seed)
        .deserialize(&mut deserializer)
        .and_then(|envelope| deserializer.end().map(|()| envelope))
        .map_err(|error| invalid(path, clean(&error.to_string())))?;
    match (answer.status, envelope) {
        (200, Envelope::Result(result)) => Ok(result),
        (200 | 404 | 500, Envelope::Error(error)) => Err(CometError::Unavailable {
            path: path.to_owned(),
            reason: clean(&format!("{} {}", error.message, error.data)),
        }),
        (status, _) => Err(invalid(path, format!("the status {status}"))),
    }
}

/// Koperta JSON-RPC 2.0: dokładnie jedno z `result` i `error`.
enum Envelope<T> {
    Result(Option<T>),
    Error(RpcError),
}

#[derive(Deserialize)]
struct RpcError {
    #[serde(default)]
    message: String,
    #[serde(default)]
    data: String,
}

struct EnvelopeSeed<S>(S);

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for EnvelopeSeed<S> {
    type Value = Envelope<S::Value>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de, S: DeserializeSeed<'de>> Visitor<'de> for EnvelopeSeed<S> {
    type Value = Envelope<S::Value>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON-RPC 2.0 answer")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut seed = Some(self.0);
        let mut version = None;
        let mut envelope = None;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "jsonrpc" => {
                    if version.replace(map.next_value::<String>()?).is_some() {
                        return Err(de::Error::duplicate_field("jsonrpc"));
                    }
                }
                "result" => {
                    let seed = seed
                        .take()
                        .ok_or_else(|| de::Error::duplicate_field("result"))?;
                    if envelope.is_some() {
                        return Err(de::Error::custom("both a result and an error"));
                    }
                    envelope = Some(Envelope::Result(map.next_value_seed(Nullable(seed))?));
                }
                "error" => {
                    if envelope.is_some() {
                        return Err(de::Error::custom(
                            "both a result and an error, or two errors",
                        ));
                    }
                    envelope = Some(Envelope::Error(map.next_value()?));
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        if version.as_deref() != Some("2.0") {
            return Err(de::Error::custom("not JSON-RPC 2.0"));
        }
        envelope.ok_or_else(|| de::Error::custom("neither a result nor an error"))
    }
}

/// `null` albo wartość nasienia.
struct Nullable<S>(S);

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Nullable<S> {
    type Value = Option<S::Value>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_option(self)
    }
}

impl<'de, S: DeserializeSeed<'de>> Visitor<'de> for Nullable<S> {
    type Value = Option<S::Value>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a value or null")
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.0.deserialize(deserializer).map(Some)
    }
}

/// Liczba całkowita CometBFT w JSON: tekst dziesiętny.
fn integer<'de, D: Deserializer<'de>, T: std::str::FromStr>(
    deserializer: D,
) -> Result<T, D::Error> {
    let text = String::deserialize(deserializer)?;
    text.parse()
        .map_err(|_| de::Error::custom(format!("not an integer: {}", clean(&text))))
}

#[derive(Deserialize)]
struct CommitResult {
    signed_header: SignedHeader,
}

#[derive(Deserialize)]
struct HeaderResult {
    header: Option<Header>,
}

#[derive(Deserialize)]
struct ValidatorsResult {
    #[serde(deserialize_with = "integer")]
    block_height: u64,
    validators: Vec<Info>,
    #[serde(deserialize_with = "integer")]
    count: usize,
    #[serde(deserialize_with = "integer")]
    total: usize,
}

/// `/block` bez tego, czego dowód nie używa: nagłówek i bajty transakcji, bez dowodów nadużyć
/// i `last_commit` (M1 planu kroku 3). Bajty transakcji czytanie ogranicza do
/// [`BLOCK_MAX_BYTES`].
#[derive(Deserialize)]
struct BlockResult {
    block: Option<Block>,
}

#[derive(Deserialize)]
struct Block {
    header: Header,
    #[serde(rename = "data", deserialize_with = "transactions")]
    transactions: Vec<Vec<u8>>,
}

/// Bajty transakcji z `data.txs` (base64).
fn transactions<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Vec<u8>>, D::Error> {
    #[derive(Deserialize)]
    struct Data {
        #[serde(default, deserialize_with = "txs")]
        txs: Vec<Vec<u8>>,
    }
    Ok(Data::deserialize(deserializer)?.txs)
}

fn txs<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Vec<u8>>, D::Error> {
    struct Txs;

    impl<'de> Visitor<'de> for Txs {
        type Value = Vec<Vec<u8>>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("transactions in base64 or null")
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_some<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_seq(self)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut transactions = Vec::new();
            // Bajty, które transakcje zajmują w protobufie bloku: tag, długość i treść.
            let mut encoded: u64 = 0;
            while let Some(tx) = seq.next_element::<std::borrow::Cow<'de, str>>()? {
                let mut bytes = Vec::new();
                base64::engine::general_purpose::STANDARD
                    .decode_vec(tx.as_bytes(), &mut bytes)
                    .map_err(|_| de::Error::custom("a transaction is not base64"))?;
                if transactions.len() == BLOCK_MAX_TXS {
                    return Err(de::Error::custom(format!(
                        "the block has more than the {BLOCK_MAX_TXS} transactions of a block"
                    )));
                }
                encoded += encoded_length(bytes.len());
                if encoded > BLOCK_MAX_BYTES {
                    return Err(de::Error::custom(format!(
                        "the transactions take more than the {BLOCK_MAX_BYTES} bytes of a block"
                    )));
                }
                transactions.push(bytes);
            }
            Ok(transactions)
        }
    }

    deserializer.deserialize_option(Txs)
}

/// Bajty transakcji o długości `length` w polu `txs` protobufu `Data`: tag, długość jako varint
/// i treść. Liczbę transakcji przy czytaniu ogranicza [`BLOCK_MAX_TXS`] (FW-303), a bajty
/// [`BLOCK_MAX_BYTES`]: to ogranicza listę skrótów i wyników przy czytaniu, a nie dopiero przy
/// porównaniu skrótów (M-1 przeglądu kroku 3).
fn encoded_length(length: usize) -> u64 {
    let length = length as u64;
    let varint = u64::from(length.max(1).ilog2() / 7 + 1);
    1 + varint + length
}
