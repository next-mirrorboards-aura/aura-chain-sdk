//! Rozmowa z węzłem aura chaina przez gRPC Cosmos SDK: klienci connectrpc nad dowolnym
//! transportem, w kształcie `Chain` z `mirrorboards-chain-sdk`. Odczyt katalogu i przypięć,
//! kopii nagłówków Mirrorboards (`mirrorlink`) i wpisów magazynów aury z dowodem (konto i wpis
//! katalogu tylko z dowodem: [`crate::account::proven`], [`crate::catalog::proven_entry`]), a także
//! symulacja i wysłanie transakcji ([`Transactions`], wspólne z łańcuchem Mirrorboards).

use std::time::Duration;

use connectrpc::client::{CallOptions, ClientConfig, ClientTransport};
use connectrpc::{ConnectError, ErrorCode};
use mirrorboards_chain_sdk::chain::{Included, Latest, Node, Transactions};
use mirrorboards_chain_sdk::proof::Proven;
use mirrorboards_chain_sdk::wire::{
    self, Bound, Bounded, Exceeded, FLAT, Field, Kind, Refusal, Shape,
};

use buffa::Message as _;
use mirrorboards_chain_sdk::identity::{STORE_KEY as IDENTITY_STORE_KEY, identity_key};
use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::Identity;

use crate::catalog::MAX_BINDINGS_PER_PAGE;
use crate::catalog::ServiceProof;
use crate::comet::{Outcomes, OutcomesError};
use crate::light::{BLOCK_MAX_TXS, OUTCOMES_LIMIT};
use crate::market::Offer;
use crate::policy::MAX_POLICIES_PER_ADMIN;
use crate::proto::akash::deployment::v1beta4::{
    DeploymentFilters, QueryClient as DeploymentClient, QueryDeploymentsRequest,
};
use crate::proto::akash::market::v1beta5::{
    BidFilters, QueryBidsRequest, QueryClient as MarketClient,
};
use crate::proto::aura::catalog::v1::{
    __buffa::view::{QueryBindingsResponseView, QueryPinResponseView},
    Pin, QUERY_BINDINGS_SPEC, QUERY_PIN_SPEC, QueryBindingsRequest, QueryPinRequest,
};
use crate::proto::aura::mirrorlink::v1::{
    __buffa::view::QueryLatestResponseView, Params, QUERY_LATEST_SPEC,
    QueryLatestRequest as QueryLatestRootRequest, Root,
};
use crate::proto::aura::policy::v1::{
    __buffa::view::{
        QueryPoliciesResponseView, QueryPolicyHeadResponseView, QueryPolicyResponseView,
    },
    PolicyHead, QUERY_POLICIES_SPEC, QUERY_POLICY_HEAD_SPEC, QUERY_POLICY_SPEC,
    QueryPoliciesRequest, QueryPolicyHeadRequest, QueryPolicyRequest,
};
use crate::proto::aura::results::v1::{
    __buffa::view::QueryOutcomesResponseView, QUERY_OUTCOMES_SPEC, QueryOutcomesRequest,
    QueryOutcomesResponse,
};
use crate::proto::cosmos::base::query::v1beta1::PageRequest;

impl<T> Outcomes for Chain<T>
where
    T: ClientTransport + Clone,
    <T::ResponseBody as http_body::Body>::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    /// Wyniki bloku z usługi `aura.results.v1` na porcie gRPC węzła (plan A′), z odpowiedzią
    /// najwyżej [`OUTCOMES_LIMIT`] bajtów i z granicą [`OutcomesAnswer`], sprawdzaną przed
    /// dekodowaniem. Węzeł
    /// zajęty dostaje jeszcze jedną próbę po każdej przerwie z [`OUTCOMES_BUSY_PAUSES`] (z losowym
    /// rozrzutem, żeby klienci nie wracali naraz); termin wywołania daje wołający.
    async fn outcomes(
        &self,
        height: u64,
        indices: &[u32],
    ) -> Result<QueryOutcomesResponse, OutcomesError> {
        let mut pauses = OUTCOMES_BUSY_PAUSES.iter();
        loop {
            let request = QueryOutcomesRequest {
                height,
                indices: indices.to_vec(),
                ..Default::default()
            };
            let answer = wire::call::<_, _, QueryOutcomesResponseView<'static>, OutcomesAnswer>(
                &self.transport,
                &self.outcomes_config,
                QUERY_OUTCOMES_SPEC.with_origin(connectrpc::SpecOrigin::Client),
                request,
                CallOptions::default(),
            )
            .await;
            let error = match answer {
                Ok(answer) => return Ok(answer.view.to_owned_message()),
                Err(Refusal::Call(error)) => outcomes_error(error),
                Err(Refusal::Bound(exceeded)) => OutcomesError::Bound(exceeded),
                Err(Refusal::Decode(_)) => {
                    OutcomesError::Failed("an answer that cannot be decoded".to_owned())
                }
            };
            match (&error, pauses.next()) {
                (OutcomesError::Exhausted(_), Some(pause)) => {
                    tokio::time::sleep(spread(*pause)).await;
                }
                _ => return Err(error),
            }
        }
    }
}

/// Przerwy przed kolejnymi próbami pytania węzła zajętego o wyniki bloku: węzeł czyta naraz
/// najwyżej dwa bloki, a odczyt trwa milisekundy, więc „busy” zwykle szybko mija.
pub const OUTCOMES_BUSY_PAUSES: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
];

/// Pola z granicą odpowiedzi `Outcomes`: najwyżej [`BLOCK_MAX_TXS`] liści (pole 2) i tyle samo
/// wyników (pole 3).
const OUTCOMES_ANSWER: Shape = Shape::new(&[
    Field {
        number: 2,
        most: BLOCK_MAX_TXS,
        kind: Kind::Bytes,
    },
    Field {
        number: 3,
        most: BLOCK_MAX_TXS,
        kind: Kind::Message(&FLAT),
    },
]);

/// Najwięcej rekordów odpowiedzi `Outcomes`: wysokość, [`BLOCK_MAX_TXS`] liści i tyle samo wyników
/// po 5 rekordów (wynik i 4 pola); granica to dwa razy tyle.
pub const OUTCOMES_ANSWER_RECORDS: usize = 2 * (1 + BLOCK_MAX_TXS * (1 + 5));

/// Granica odpowiedzi o wyniki bloku ([`Outcomes::outcomes`] klienta [`Chain`]).
#[derive(Debug)]
pub struct OutcomesAnswer;

impl Bounded for OutcomesAnswer {
    const BOUND: Bound = Bound {
        shape: &OUTCOMES_ANSWER,
        records: OUTCOMES_ANSWER_RECORDS,
    };
}

/// Przerwa `pause` z losowym rozrzutem w [½, 1½) `pause`. Rozrzut nie jest tajny: wystarcza
/// losowe ziarno `RandomState`.
fn spread(pause: Duration) -> Duration {
    use std::hash::{BuildHasher as _, Hasher as _};

    let random = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    // Ułamek w [0, 1) z 53 bitów.
    #[allow(clippy::cast_precision_loss)]
    let fraction = (random >> 11) as f64 / (1u64 << 53) as f64;
    pause.mul_f64(0.5 + fraction)
}

/// Błąd wywołania `Outcomes` według kodu gRPC (opis kodów w `aura/results/v1/query.proto`).
fn outcomes_error(error: ConnectError) -> OutcomesError {
    let text = error.message.clone().unwrap_or_default();
    match error.code {
        ErrorCode::Unimplemented => OutcomesError::Unimplemented(text),
        ErrorCode::NotFound => OutcomesError::NotFound(text),
        ErrorCode::ResourceExhausted => OutcomesError::Exhausted(text),
        ErrorCode::InvalidArgument => OutcomesError::Refused(text),
        _ => OutcomesError::Failed(error.to_string()),
    }
}

/// Najwięcej bajtów jednej odpowiedzi gRPC węzła aury bez treści polityki: bieżący korzeń,
/// przypięcie, głowa z dowodem, konto i strona polityk mają kilka kilobajtów; więcej to węzeł,
/// który się myli.
pub const MESSAGE_LIMIT: usize = 64 * 1024;

/// Najwięcej bajtów odpowiedzi węzła aury z treścią polityki. Dowód treści niesie jej bajty drugi
/// raz, więc treść największej polityki (64 KiB, `MAX_POLICY_BYTES`) z dowodem to 64 KiB
/// wartości i 65 825 bajtów operacji dowodu (wektory `testdata/policy/proofs.json`); transakcja
/// zapisu takiej polityki w `GetTx` jest w odpowiedzi dwa razy (`tx` i `tx_response.tx`). Zapas
/// mieści głębsze drzewo, zdarzenia i kodowanie odpowiedzi.
pub const CONTENT_MESSAGE_LIMIT: usize = 160 * 1024;

/// Najwięcej bajtów odpowiedzi węzła aury z wpisem katalogu z dowodem: dowód wpisu niesie jego
/// bajty drugi raz, więc wpis z deskryptorem [`crate::catalog::MAX_DESCRIPTOR_SET_BYTES`] to
/// 262 191 bajtów wartości i 262 577 bajtów operacji dowodu (wektory
/// `testdata/catalog/proofs.json`); zapas mieści głębsze drzewo, klucz i kodowanie odpowiedzi.
/// Największa odpowiedź, o którą pyta `x`.
pub const CATALOG_MESSAGE_LIMIT: usize = 2 * crate::catalog::MAX_DESCRIPTOR_SET_BYTES + 16 * 1024;

/// Najwięcej ofert na jedno zlecenie, o które pyta [`Chain::offers`]. Łańcuch z domyślnym
/// parametrem `order_max_bids` przyjmuje ich 21.
pub const MAX_OFFERS: u64 = 100;

/// Najwięcej wdrożeń w odpowiedzi [`Chain::deployments`].
pub const MAX_DEPLOYMENTS: u64 = 50;

/// Najdłuższy klucz strony wiązań: bajt przedrostka i numer usługi mają 9 bajtów, a reszta to zapas
/// na zmianę kodowania.
pub const MOST_BINDINGS_KEY_BYTES: usize = 64;

/// Strona numerów usług z wiązaniem, bez dowodu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bindings {
    /// Najwyżej [`MAX_BINDINGS_PER_PAGE`] numerów, ściśle rosnąco, od 1.
    pub services: Vec<u64>,
    /// Klucz następnej strony, najwyżej [`MOST_BINDINGS_KEY_BYTES`]; pusty: koniec.
    pub next: Vec<u8>,
}

/// Pola z granicą odpowiedzi o przypięcie: przypięcie (pole 1) raz.
const PIN_ANSWER: Shape = Shape::new(&[Field {
    number: 1,
    most: 1,
    kind: Kind::Message(&FLAT),
}]);

/// Najwięcej rekordów odpowiedzi o przypięcie: odpowiedź ma 1 pole, a przypięcie 6; granica to
/// dwa razy tyle.
pub const PIN_ANSWER_RECORDS: usize = 2 * (1 + 6);

/// Granica odpowiedzi o przypięcie ([`Chain::pin`]).
#[derive(Debug)]
pub struct PinAnswer;

impl Bounded for PinAnswer {
    const BOUND: Bound = Bound {
        shape: &PIN_ANSWER,
        records: PIN_ANSWER_RECORDS,
    };
}

/// Pola z granicą odpowiedzi o głowę polityki: głowa (pole 1) raz.
const POLICY_HEAD_ANSWER: Shape = Shape::new(&[Field {
    number: 1,
    most: 1,
    kind: Kind::Message(&FLAT),
}]);

/// Rekordy głowy polityki: pole w odpowiedzi i 4 pola głowy.
const POLICY_HEAD_RECORDS: usize = 1 + 4;

/// Najwięcej rekordów odpowiedzi o głowę polityki: głowa; granica to dwa razy tyle.
pub const POLICY_HEAD_ANSWER_RECORDS: usize = 2 * POLICY_HEAD_RECORDS;

/// Granica odpowiedzi o głowę polityki ([`Chain::policy_head`]).
#[derive(Debug)]
pub struct PolicyHeadAnswer;

impl Bounded for PolicyHeadAnswer {
    const BOUND: Bound = Bound {
        shape: &POLICY_HEAD_ANSWER,
        records: POLICY_HEAD_ANSWER_RECORDS,
    };
}

/// Najwięcej rekordów odpowiedzi o wpis polityki: głowa, bajty i oferowany admin; granica to dwa
/// razy tyle. Bajty polityki to jeden rekord, a ich rozmiar ogranicza limit wiadomości.
pub const POLICY_ANSWER_RECORDS: usize = 2 * (POLICY_HEAD_RECORDS + 2);

/// Granica odpowiedzi o wpis polityki ([`Chain::policy`]): głowa (pole 1) raz, jak w odpowiedzi
/// o głowę.
#[derive(Debug)]
pub struct PolicyAnswer;

impl Bounded for PolicyAnswer {
    const BOUND: Bound = Bound {
        shape: &POLICY_HEAD_ANSWER,
        records: POLICY_ANSWER_RECORDS,
    };
}

/// Najwięcej wpisów na stronie polityk, o którą pyta [`Chain::policy_count`]: tyle, ile może mieć
/// jeden admin ([`MAX_POLICIES_PER_ADMIN`]). Łańcuch daje krótsze strony, a klient czyta następne.
#[allow(clippy::cast_possible_truncation)]
pub const POLICIES_PER_PAGE: u64 = MAX_POLICIES_PER_ADMIN as u64;

/// Pola z granicą strony polityk: najwyżej [`MAX_POLICIES_PER_ADMIN`] wpisów (pole 1) i raz strona
/// (pole 2).
const PAGE_OF_POLICIES: Shape = Shape::new(&[
    Field {
        number: 1,
        most: MAX_POLICIES_PER_ADMIN,
        kind: Kind::Message(&POLICY_ENTRY),
    },
    Field {
        number: 2,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
]);

/// Pola z granicą wpisu strony polityk: głowa (pole 2) raz.
const POLICY_ENTRY: Shape = Shape::new(&[Field {
    number: 2,
    most: 1,
    kind: Kind::Message(&FLAT),
}]);

/// Najwięcej rekordów strony polityk: po 7 rekordów na każdy z najwyżej
/// [`MAX_POLICIES_PER_ADMIN`] wpisów (wpis, numer i głowa) i 3 rekordy strony; granica to dwa razy
/// tyle.
pub const PAGE_OF_POLICIES_RECORDS: usize =
    2 * (MAX_POLICIES_PER_ADMIN * (2 + POLICY_HEAD_RECORDS) + 3);

/// Granica strony polityk ([`Chain::policy_count`]).
#[derive(Debug)]
pub struct PageOfPolicies;

impl Bounded for PageOfPolicies {
    const BOUND: Bound = Bound {
        shape: &PAGE_OF_POLICIES,
        records: PAGE_OF_POLICIES_RECORDS,
    };
}

/// Pola z granicą odpowiedzi o bieżący korzeń: korzeń (pole 1) i przypięcie (pole 2) raz.
const LATEST_ROOT_ANSWER: Shape = Shape::new(&[
    Field {
        number: 1,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
    Field {
        number: 2,
        most: 1,
        kind: Kind::Message(&MIRRORLINK_PARAMS),
    },
]);

/// Pola z granicą przypięcia mirrorlink: zaufany stan (pole 3) raz.
const MIRRORLINK_PARAMS: Shape = Shape::new(&[Field {
    number: 3,
    most: 1,
    kind: Kind::Message(&FLAT),
}]);

/// Najwięcej rekordów odpowiedzi o bieżący korzeń: korzeń z 4 polami i przypięcie z 4 polami,
/// w tym zaufany stan z 5; granica to dwa razy tyle.
pub const LATEST_ROOT_ANSWER_RECORDS: usize = 2 * ((1 + 4) + (1 + 4 + 5));

/// Granica odpowiedzi o bieżący korzeń ([`Chain::mirrorboards_root`],
/// [`Chain::mirrorboards_root_at`]).
#[derive(Debug)]
pub struct LatestRootAnswer;

impl Bounded for LatestRootAnswer {
    const BOUND: Bound = Bound {
        shape: &LATEST_ROOT_ANSWER,
        records: LATEST_ROOT_ANSWER_RECORDS,
    };
}

/// Pola z granicą strony wiązań: najwyżej [`MAX_BINDINGS_PER_PAGE`] wpisów (pole 1) i raz
/// strona (pole 2).
const PAGE_OF_BINDINGS: Shape = Shape::new(&[
    Field {
        number: 1,
        most: MOST_BINDINGS,
        kind: Kind::Message(&SERVICE_BINDING),
    },
    Field {
        number: 2,
        most: 1,
        kind: Kind::Message(&FLAT),
    },
]);

/// Pola z granicą wpisu strony wiązań: raz wiązanie (pole 2).
const SERVICE_BINDING: Shape = Shape::new(&[Field {
    number: 2,
    most: 1,
    kind: Kind::Message(&FLAT),
}]);

/// [`MAX_BINDINGS_PER_PAGE`] jako `usize`.
#[allow(clippy::cast_possible_truncation)]
const MOST_BINDINGS: usize = MAX_BINDINGS_PER_PAGE as usize;

/// Najwięcej rekordów strony wiązań: strona ma po 14 rekordów na każdy z najwyżej
/// [`MAX_BINDINGS_PER_PAGE`] wpisów (wpis, numer usługi, wiązanie i jego 11 pól) i 3 rekordy
/// strony; granica to dwa razy tyle.
pub const PAGE_OF_BINDINGS_RECORDS: usize = 2 * (MOST_BINDINGS * 14 + 3);

/// Granica strony wiązań ([`Chain::bindings`]).
#[derive(Debug)]
pub struct PageOfBindings;

impl Bounded for PageOfBindings {
    const BOUND: Bound = Bound {
        shape: &PAGE_OF_BINDINGS,
        records: PAGE_OF_BINDINGS_RECORDS,
    };
}

/// Pierwsza strona z najwyżej `limit` wpisami.
fn first(limit: u64) -> PageRequest {
    PageRequest {
        limit,
        ..Default::default()
    }
}

/// Klient węzła aura chaina.
pub struct Chain<T> {
    transport: T,
    config: ClientConfig,
    deployment: DeploymentClient<T>,
    market: MarketClient<T>,
    node: Node<T>,
    outcomes_config: ClientConfig,
    transactions: Transactions<T>,
}

impl<T> std::fmt::Debug for Chain<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chain").finish_non_exhaustive()
    }
}

/// Nagłówek gRPC Cosmos SDK z wysokością stanu: w zapytaniu wybiera stan, w odpowiedzi mówi,
/// z którego stanu ona pochodzi (`baseapp` `GRPCBlockHeightHeader`).
pub const HEIGHT_HEADER: &str = "x-cosmos-block-height";

/// Korzeń najnowszego nagłówka Mirrorboards z przypięciem, z którego pochodzi: oba z jednej
/// odpowiedzi, czyli z tego samego stanu aury.
#[derive(Debug, Clone, PartialEq)]
pub struct PinnedRoot {
    /// Korzeń.
    pub root: Root,
    /// Przypięcie: klient, chain-id Mirrorboards i limit wieku.
    pub params: Params,
}

/// Błąd rozmowy z węzłem.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    /// Wywołanie gRPC nie przeszło.
    #[error("the node call failed: {0}")]
    Call(#[from] ConnectError),
    /// Odpowiedź węzła nie ma oczekiwanego kształtu.
    #[error("the node gave an answer that cannot be read: {0}")]
    Unreadable(&'static str),
    /// Zapytanie ABCI o wpis magazynu albo zapytanie o konto lub transakcję nie przeszło, albo
    /// łańcuch odrzucił transakcję (klienci wspólni z łańcuchem Mirrorboards).
    #[error(transparent)]
    Node(#[from] mirrorboards_chain_sdk::chain::ChainError),
    /// Odpowiedź węzła poza granicą swojego odczytu (`mirrorboards_chain_sdk::wire`).
    #[error("the node gave an answer over the bound of its read: {0}")]
    Bound(Exceeded),
}

impl From<Refusal> for ChainError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Call(error) => Self::Call(error),
            Refusal::Bound(exceeded) => Self::Bound(exceeded),
            Refusal::Decode(_) => Self::Unreadable("an answer that cannot be decoded"),
        }
    }
}

/// Wpis polityki z jednej odpowiedzi węzła, czyli z jednego stanu aury: głowa, bajty bieżącej
/// wersji (ze skrótem z głowy) i oczekująca oferta admina.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredPolicy {
    /// Głowa: admin, właściciel, wersja i skrót bajtów.
    pub head: PolicyHead,
    /// Bajty bieżącej wersji; puste przy wersji 0.
    pub policy: Vec<u8>,
    /// Konto, któremu admin zaoferował wpis; puste, gdy oferty nie ma.
    pub offered_admin: String,
}

/// Błąd jednej próby dowodu tożsamości usługi ([`Chain::service_proof`]).
#[derive(Debug, thiserror::Error)]
pub enum ServiceProofError {
    /// Pytanie węzła aury o najnowszy korzeń nie przeszło.
    #[error(transparent)]
    Aura(#[from] ChainError),
    /// Pytanie węzła Mirrorboards o wpis z dowodem nie przeszło.
    #[error(transparent)]
    Mirrorboards(#[from] mirrorboards_chain_sdk::chain::ChainError),
    /// Najnowszy korzeń ma nagłówek na wysokości, pod którą nie ma stanu do dowodu.
    #[error("the latest root of Mirrorboards in mirrorlink has no state below its header")]
    NoRoot,
    /// Węzeł aury nie ma jeszcze stanu pod najnowszym (wysokość 1 albo mniej).
    #[error("the aura node has no state below its latest yet")]
    NoState,
    /// Węzeł Mirrorboards podał pod kluczem tożsamości wpis innej tożsamości albo nieczytelny.
    #[error("the node of Mirrorboards gave another entry than identity {0}")]
    WrongIdentity(u64),
}

impl<T> Chain<T>
where
    T: ClientTransport + Clone,
    <T::ResponseBody as http_body::Body>::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    /// Klient nad transportem `transport` z konfiguracją `config` (adres i protokół).
    pub fn new(transport: T, config: ClientConfig) -> Self {
        Self {
            deployment: DeploymentClient::new(transport.clone(), config.clone()),
            market: MarketClient::new(transport.clone(), config.clone()),
            node: Node::new(transport.clone(), config.clone()),
            // Jedyna odpowiedź węzła ograniczona protokołem ponad CATALOG_MESSAGE_LIMIT.
            outcomes_config: config.clone().with_default_max_message_size(OUTCOMES_LIMIT),
            transactions: Transactions::new(transport.clone(), config.clone()),
            transport,
            config,
        }
    }

    /// Wpis pod kluczem `key` magazynu aury `store` na wysokości `height`, z dowodem, jeszcze
    /// niesprawdzonym; sprawdza się go AppHashem nagłówka `height + 1` ([`crate::header`]).
    pub async fn proven(&self, store: &str, key: &[u8], height: i64) -> Result<Proven, ChainError> {
        Ok(self.node.proven(store, key, height).await?)
    }

    /// Wpis pod kluczem `key` magazynu aury `store` na najnowszej wysokości węzła, z tą
    /// wysokością, bez dowodu: wysokość mówi, od którego stanu wpis jest widoczny.
    pub async fn latest_stored(&self, store: &str, key: &[u8]) -> Result<Latest, ChainError> {
        Ok(self.node.latest(store, key).await?)
    }

    /// Korzeń najnowszego nagłówka Mirrorboards z przypiętego klienta, z przypięciem. Węzeł
    /// odmawia, gdy przypięcia nie ma, klient nie jest przypiętym klientem Mirrorboards albo
    /// nagłówek jest starszy niż limit wieku względem czasu bloku aury. Odpowiedź ma granicę
    /// [`LatestRootAnswer`], sprawdzaną przed dekodowaniem.
    pub async fn mirrorboards_root(&self) -> Result<PinnedRoot, ChainError> {
        let (_, root) = self.latest_root(CallOptions::default()).await?;
        Ok(root)
    }

    /// Korzeń najnowszego nagłówka Mirrorboards z przypięciem, jak [`Self::mirrorboards_root`],
    /// ale w stanie aury na wysokości `height` (nagłówek [`HEIGHT_HEADER`]). Odpowiedź, która
    /// nie mówi, że pochodzi z tego stanu, to odpowiedź nie do przeczytania.
    pub async fn mirrorboards_root_at(&self, height: i64) -> Result<PinnedRoot, ChainError> {
        let options = CallOptions::default().with_header(HEIGHT_HEADER, height.to_string());
        let (headers, root) = self.latest_root(options).await?;
        let answered = headers
            .get(HEIGHT_HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<i64>().ok());
        if answered != Some(height) {
            return Err(ChainError::Unreadable(
                "a latest root of another state than asked",
            ));
        }
        Ok(root)
    }

    /// Bieżący korzeń z przypięciem i nagłówki odpowiedzi, w granicy [`LatestRootAnswer`].
    async fn latest_root(
        &self,
        options: CallOptions,
    ) -> Result<(connectrpc::http::HeaderMap, PinnedRoot), ChainError> {
        let answer = wire::call::<_, _, QueryLatestResponseView<'static>, LatestRootAnswer>(
            &self.transport,
            &self.config,
            QUERY_LATEST_SPEC.with_origin(connectrpc::SpecOrigin::Client),
            QueryLatestRootRequest::default(),
            options,
        )
        .await?;
        let response = answer.view.to_owned_message();
        let root = response
            .root
            .into_option()
            .ok_or(ChainError::Unreadable("a latest answer without a root"))?;
        let params = response
            .params
            .into_option()
            .ok_or(ChainError::Unreadable("a latest answer without the pin"))?;
        Ok((answer.headers, PinnedRoot { root, params }))
    }

    /// Jedna próba dowodu tożsamości usługi `service` do przypięcia (FW-282): wpis tożsamości
    /// z węzła Mirrorboards `mirrorboards` z dowodem ze stanu, który pokazuje najnowszy korzeń
    /// mirrorlink tej aury w stanie tuż pod najnowszym stanem węzła (H − 1, gdzie H to wysokość
    /// stanu z zapytania ABCI o przypięcie usługi). Symulacja i CheckTx biegną na stanie nie
    /// starszym niż H − 1, nawet zaraz po zapisie bloku H, kiedy zapytania już widzą H, a stan
    /// symulacji jeszcze nie: korzeń ze stanu H − 1 jest więc w każdym z nich najnowszym albo
    /// starszym, w oknie FW-282, a nigdy „ponad najnowszym”. `None`, gdy ten stan jeszcze nie ma tożsamości albo ma ją z innym
    /// kluczem niż `key`: świeżo zapisana tożsamość albo nowy klucz wchodzi do korzenia
    /// z następnym nagłówkiem, więc wołający próbuje znowu po chwili.
    pub async fn service_proof<U>(
        &self,
        mirrorboards: &mirrorboards_chain_sdk::chain::Chain<U>,
        service: u64,
        key: &[u8],
    ) -> Result<Option<ServiceProof>, ServiceProofError>
    where
        U: ClientTransport + Clone,
        <U::ResponseBody as http_body::Body>::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let latest = self
            .latest_stored(crate::catalog::STORE_KEY, &crate::catalog::pin_key(service))
            .await?
            .height;
        let state = latest
            .checked_sub(1)
            .filter(|state| *state > 0)
            .ok_or(ServiceProofError::NoState)?;
        let root = self.mirrorboards_root_at(state).await?.root.revision_height;
        let identity_height = root.checked_sub(1).ok_or(ServiceProofError::NoRoot)?;
        let height = i64::try_from(identity_height).map_err(|_| ServiceProofError::NoRoot)?;
        let proven = mirrorboards
            .proven(IDENTITY_STORE_KEY, &identity_key(service), height)
            .await?;
        if proven.value.is_empty() {
            return Ok(None);
        }
        let proved = Identity::decode_from_slice(&proven.value)
            .map_err(|_| ServiceProofError::WrongIdentity(service))?;
        if proved.number != service {
            return Err(ServiceProofError::WrongIdentity(service));
        }
        Ok((proved.key == key).then_some(ServiceProof {
            identity_height,
            proven,
        }))
    }

    /// Chain-id, który węzeł aury podaje o sobie; `x` porównuje go z instalacją przed wysyłką.
    pub async fn chain_id(&self) -> Result<String, ChainError> {
        Ok(self.node.chain_id().await?)
    }

    /// Przypięcie usługi o numerze tożsamości `service` albo `None`, gdy go nie ma (licznik 0).
    pub async fn pin(&self, service: u64) -> Result<Option<Pin>, ChainError> {
        let request = QueryPinRequest {
            service,
            ..Default::default()
        };
        let response = wire::call::<_, _, QueryPinResponseView<'static>, PinAnswer>(
            &self.transport,
            &self.config,
            QUERY_PIN_SPEC.with_origin(connectrpc::SpecOrigin::Client),
            request,
            CallOptions::default(),
        )
        .await?
        .view
        .to_owned_message();
        let pin = response
            .pin
            .into_option()
            .ok_or(ChainError::Unreadable("a pin answer without a pin"))?;
        Ok((pin.sequence != 0).then_some(pin))
    }

    /// Strona numerów usług z wiązaniem (także odwołanym) od klucza `after`; pusty `after` to
    /// pierwsza strona. Bez dowodu: węzeł może usługę ukryć, więc brak na liście niczego nie mówi.
    /// Odpowiedź ma granicę [`PageOfBindings`], sprawdzaną przed dekodowaniem.
    /// Strona z więcej niż [`MAX_BINDINGS_PER_PAGE`] numerami, z numerem 0, nie rosnąca albo
    /// z kluczem dłuższym niż [`MOST_BINDINGS_KEY_BYTES`] to odpowiedź nie do przeczytania, nigdy
    /// przycięta lista; tak samo pusta strona z następnym kluczem i następny klucz nie dalej niż
    /// `after`, bo żadna z nich nie kończyłaby czytania.
    pub async fn bindings(&self, after: &[u8]) -> Result<Bindings, ChainError> {
        let request = QueryBindingsRequest {
            pagination: PageRequest {
                key: after.to_vec(),
                limit: MAX_BINDINGS_PER_PAGE,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        };
        let answer = wire::call::<_, _, QueryBindingsResponseView<'static>, PageOfBindings>(
            &self.transport,
            &self.config,
            QUERY_BINDINGS_SPEC.with_origin(connectrpc::SpecOrigin::Client),
            request,
            CallOptions::default(),
        )
        .await?;
        // Numery i klucz z widoku nad bajtami odpowiedzi, bez kopii wiązań.
        let page = answer.view.reborrow();
        let services: Vec<u64> = page
            .bindings
            .iter()
            .map(|binding| binding.service)
            .collect();
        let next = page
            .pagination
            .as_option()
            .map(|page| page.next_key.to_vec())
            .unwrap_or_default();
        let most = usize::try_from(MAX_BINDINGS_PER_PAGE).unwrap_or(usize::MAX);
        let ascending =
            services.first() != Some(&0) && services.windows(2).all(|pair| pair[0] < pair[1]);
        if services.len() > most || !ascending {
            return Err(ChainError::Unreadable(
                "a page of bindings too long, out of order or with service 0",
            ));
        }
        if next.len() > MOST_BINDINGS_KEY_BYTES || (services.is_empty() && !next.is_empty()) {
            return Err(ChainError::Unreadable(
                "a page of bindings with a next key too long or after no binding",
            ));
        }
        // Klucze magazynu rosną, więc każda strona idzie dalej niż poprzednia.
        if !next.is_empty() && next.as_slice() <= after {
            return Err(ChainError::Unreadable(
                "a page of bindings whose next key does not go past its own",
            ));
        }
        Ok(Bindings { services, next })
    }

    /// Głowa wpisu polityki `id` albo `None`, gdy wpisu nie ma. Odpowiedź ma granicę
    /// [`PolicyHeadAnswer`], sprawdzaną przed dekodowaniem.
    pub async fn policy_head(&self, id: u64) -> Result<Option<PolicyHead>, ChainError> {
        let request = QueryPolicyHeadRequest {
            id,
            ..Default::default()
        };
        let answer = wire::call::<_, _, QueryPolicyHeadResponseView<'static>, PolicyHeadAnswer>(
            &self.transport,
            &self.config,
            QUERY_POLICY_HEAD_SPEC.with_origin(connectrpc::SpecOrigin::Client),
            request,
            CallOptions::default(),
        )
        .await;
        let response = match answer {
            Ok(answer) => answer.view.to_owned_message(),
            Err(Refusal::Call(error)) if error.code == ErrorCode::NotFound => return Ok(None),
            Err(refusal) => return Err(refusal.into()),
        };
        response
            .head
            .into_option()
            .map(Some)
            .ok_or(ChainError::Unreadable(
                "a policy head answer without a head",
            ))
    }

    /// Otwarte oferty na zlecenie wdrożenia `dseq` konta `owner`, najwyżej [`MAX_OFFERS`], bez dowodu:
    /// węzeł może ofertę ukryć. Druga liczba mówi, ile ofert pominięto, bo nie są na to zlecenie albo nie
    /// dają się przeczytać: treść oferty pisze provider, więc jedna taka nie zabiera pozostałych.
    pub async fn offers(&self, owner: &str, dseq: u64) -> Result<(Vec<Offer>, usize), ChainError> {
        let request = QueryBidsRequest {
            filters: BidFilters {
                owner: owner.to_owned(),
                dseq,
                state: "open".to_owned(),
                ..Default::default()
            }
            .into(),
            pagination: first(MAX_OFFERS).into(),
            ..Default::default()
        };
        let bids = self.market.bids(request).await?.into_owned().bids;
        let offers: Vec<Offer> = bids
            .iter()
            .filter_map(|answer| Offer::of(answer.bid.as_option()?, owner, dseq))
            .collect();
        let skipped = bids.len() - offers.len();
        Ok((offers, skipped))
    }

    /// Numery otwartych wdrożeń konta `owner`, rosnąco, i czy węzeł ma ich więcej niż
    /// [`MAX_DEPLOYMENTS`]. Bez dowodu: węzeł może wdrożenie ukryć.
    pub async fn deployments(&self, owner: &str) -> Result<(Vec<u64>, bool), ChainError> {
        const WRONG: ChainError = ChainError::Unreadable("a deployment of another account");
        let request = QueryDeploymentsRequest {
            filters: DeploymentFilters {
                owner: owner.to_owned(),
                state: "active".to_owned(),
                ..Default::default()
            }
            .into(),
            pagination: first(MAX_DEPLOYMENTS).into(),
            ..Default::default()
        };
        let response = self.deployment.deployments(request).await?.into_owned();
        let mut numbers = Vec::with_capacity(response.deployments.len());
        for answer in &response.deployments {
            let id = answer
                .deployment
                .as_option()
                .and_then(|one| one.id.as_option());
            let id = id
                .filter(|id| id.owner == owner && id.dseq != 0)
                .ok_or(WRONG)?;
            numbers.push(id.dseq);
        }
        numbers.sort_unstable();
        numbers.dedup();
        let more = response
            .pagination
            .as_option()
            .is_some_and(|page| !page.next_key.is_empty());
        Ok((numbers, more))
    }

    /// Liczba wpisów, których adminem jest `admin`, najwyżej `most`: strony `Query/Policies`
    /// po kolei, aż do ostatniej albo do `most` wpisów. Węzeł podaje co najmniej jeden wpis na
    /// stronie z następnym kluczem, inaczej to odpowiedź nie do przeczytania (pusta strona
    /// z kluczem nie kończyłaby pętli); tak samo wpis innego admina albo numer nie większy niż
    /// poprzedni (strona powtórzona liczyłaby wpisy kilka razy). Strona ma najwyżej
    /// [`POLICIES_PER_PAGE`] wpisów i granicę [`PageOfPolicies`], sprawdzaną przed dekodowaniem.
    pub async fn policy_count(&self, admin: &str, most: usize) -> Result<usize, ChainError> {
        let mut count = 0;
        let mut last = 0;
        let mut key = Vec::new();
        while count < most {
            let request = QueryPoliciesRequest {
                admin: admin.to_owned(),
                pagination: PageRequest {
                    key: key.clone(),
                    limit: POLICIES_PER_PAGE,
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            };
            let response = wire::call::<_, _, QueryPoliciesResponseView<'static>, PageOfPolicies>(
                &self.transport,
                &self.config,
                QUERY_POLICIES_SPEC.with_origin(connectrpc::SpecOrigin::Client),
                request,
                CallOptions::default(),
            )
            .await?
            .view
            .to_owned_message();
            // Strona, która powtarza wpisy albo podaje cudze, liczyłaby je kilka razy.
            for entry in &response.policies {
                let admin_of = entry.head.as_option().map(|head| head.admin.as_str());
                if entry.id <= last || admin_of != Some(admin) {
                    return Err(ChainError::Unreadable(
                        "a page of policies out of order or of another admin",
                    ));
                }
                last = entry.id;
            }
            let next = response
                .pagination
                .into_option()
                .map(|page| page.next_key)
                .unwrap_or_default();
            if next.is_empty() {
                return Ok((count + response.policies.len()).min(most));
            }
            if response.policies.is_empty() {
                return Err(ChainError::Unreadable(
                    "an empty page of policies with a next key",
                ));
            }
            count += response.policies.len();
            key = next;
        }
        Ok(most)
    }

    /// Wpis polityki `id` albo `None`, gdy wpisu nie ma. Bajty, których SHA-256 nie jest skrótem
    /// z głowy, to odpowiedź nie do przeczytania: węzeł podaje treść innej wersji. Odpowiedź ma
    /// granicę [`PolicyAnswer`], sprawdzaną przed dekodowaniem.
    pub async fn policy(&self, id: u64) -> Result<Option<StoredPolicy>, ChainError> {
        use sha2::Digest as _;

        let request = QueryPolicyRequest {
            id,
            ..Default::default()
        };
        let answer = wire::call::<_, _, QueryPolicyResponseView<'static>, PolicyAnswer>(
            &self.transport,
            &self.config,
            QUERY_POLICY_SPEC.with_origin(connectrpc::SpecOrigin::Client),
            request,
            CallOptions::default(),
        )
        .await;
        let response = match answer {
            Ok(answer) => answer.view.to_owned_message(),
            Err(Refusal::Call(error)) if error.code == ErrorCode::NotFound => return Ok(None),
            Err(refusal) => return Err(refusal.into()),
        };
        let head = response
            .head
            .into_option()
            .ok_or(ChainError::Unreadable("a policy answer without a head"))?;
        // Wersja 0 to wpis bez treści i z pustym skrótem (keeper), także bez skrótu pustych bajtów.
        let hashed = if head.version == 0 {
            response.policy.is_empty() && head.hash.is_empty()
        } else {
            sha2::Sha256::digest(&response.policy)[..] == head.hash[..]
        };
        if !hashed {
            return Err(ChainError::Unreadable(
                "a policy whose bytes do not have the hash of its head",
            ));
        }
        Ok(Some(StoredPolicy {
            head,
            policy: response.policy,
            offered_admin: response.offered_admin,
        }))
    }

    /// Gaz, który transakcja `tx` zużyła w symulacji na najnowszym stanie aury.
    pub async fn simulate(&self, tx: Vec<u8>) -> Result<u64, ChainError> {
        Ok(self.transactions.simulate(tx).await?)
    }

    /// Wysyła bajty transakcji i zwraca jej skrót, gdy przeszła sprawdzenie (CheckTx).
    pub async fn broadcast(&self, tx: Vec<u8>) -> Result<String, ChainError> {
        Ok(self.transactions.broadcast(tx).await?)
    }

    /// Transakcja o skrócie `hash`, gdy jest już w bloku; odmowa w bloku to błąd.
    pub async fn included(&self, hash: &str) -> Result<Option<Included>, ChainError> {
        Ok(self.transactions.included(hash).await?)
    }
}
