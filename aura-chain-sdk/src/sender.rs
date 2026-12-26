//! Żądanie nadawcy sekretów do bramy providera (FW-316), strona nadawcy: kształt żądania, cel
//! i podpis. Te same reguły ma Go (`aura/cell/v1alpha1`, `SenderRequest`), a strona bramy jest tylko
//! tam. Obie implementacje czytają `testdata/cell/sender-request.json`. Wiadomości strumienia komórek
//! ma [`cells`].
//!
//! Klucz nadawcy z koperty strażnika usługi podpisuje znacznik [`SENDER_REQUEST_TAG`] ‖
//! deterministyczny CBOR tablicy [łańcuch, najem, usługa, trasa, pod, przebieg, SHA-256 ciała,
//! termin]. Ten sam klucz podpisuje pakiety ([`PACKAGE_TAG`](crate::secrets::PACKAGE_TAG)); żaden
//! znacznik nie jest początkiem drugiego. Nagłówek `Authorization` to `Aura-Sender ` i base64 terminu
//! (u64 BE, sekundy Unixa) z podpisem. Termin to chwila podpisu plus [`REQUEST_AHEAD`], a brama
//! dopuszcza [`CLOCK_SKEW`] różnicy zegarów w obie strony.
//!
//! Brama przyjmuje powtórkę żądania do jego terminu. Podpisu nie wolno używać jako znacznika
//! przeciw powtórkom: ZIP-215 dopuszcza inne kodowania tego samego podpisu.

pub mod cells;

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_consensus::SigningKey;
use mirrorboards_chain_sdk::envelope::cbor;
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::secrets::MOST_PACKAGE_BYTES;

/// Znacznik podpisu żądania.
pub const SENDER_REQUEST_TAG: &[u8] = b"aura-cell/v1/sender-request";

/// Schemat nagłówka `Authorization` żądania.
pub const SENDER_SCHEME: &str = "Aura-Sender";

/// Najdalszy termin, który nadawca wpisuje.
pub const REQUEST_AHEAD: Duration = Duration::from_secs(60);

/// Różnica zegarów, którą brama dopuszcza w obie strony.
pub const CLOCK_SKEW: Duration = Duration::from_secs(30);

/// Największa odpowiedź trasy [`Route::Guard`].
pub const MOST_GUARD_ANSWER_BYTES: usize = 64 << 10;

/// Największa wiadomość strumienia [`Route::Cells`].
pub const MOST_CELLS_MESSAGE_BYTES: usize = 4 << 10;

/// Największa odpowiedź komórki na trasach [`Route::Quote`] i [`Route::Secrets`]: raport
/// w domenie sekretów albo odpowiedź na pakiet.
pub const MOST_CELL_ANSWER_BYTES: usize = 64 << 10;

/// Najdłuższy czas strumienia [`Route::Cells`]; brama skraca go losowo o najwyżej jedną dziesiątą.
pub const CELLS_LONGEST: Duration = Duration::from_secs(300);

/// Kod zamknięcia WebSocket strumienia [`Route::Cells`] przy każdym [`CellsEnd`].
pub const CELLS_CLOSE_CODE: u16 = 1000;

/// Parametr zapytania z podem tras z celem.
pub const POD_QUERY: &str = "pod";

/// Parametr zapytania z przebiegiem tras z celem.
pub const RUN_QUERY: &str = "run";

/// Nagłówek odpowiedzi bramy z nazwą poda, którego aura-cell odpowiedziała.
pub const CELL_POD_HEADER: &str = "aura-cell-pod";

/// Nagłówek odpowiedzi bramy z przebiegiem aura-cell, która odpowiedziała.
pub const CELL_RUN_HEADER: &str = "aura-cell-run";

/// Nagłówek z własną odmową bramy ([`GatewayRefusal`]); bez niego status i ciało są komórki, bez zmian.
pub const GATEWAY_HEADER: &str = "aura-gateway";

/// Najdłuższa usługa: etykieta DNS-1123.
const MOST_SERVICE_BYTES: usize = 63;

/// Najdłuższy pod: poddomena DNS-1123.
const MOST_POD_BYTES: usize = 253;

/// Długość przebiegu aura-cell: małe cyfry szesnastkowe.
const RUN_BYTES: usize = 32;

/// Trasa bramy dla nadawcy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Koperta strażnika usługi.
    Guard,
    /// Strumień stanu podów usługi przez WebSocket.
    Cells,
    /// Raport przebiegu aura-cell w domenie sekretów, z celem.
    Quote,
    /// Pakiet dla przebiegu aura-cell, z celem.
    Secrets,
}

impl Route {
    /// Nazwa trasy w ścieżce i w podpisie.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Guard => "guard",
            Self::Cells => "cells",
            Self::Quote => "quote",
            Self::Secrets => "secrets",
        }
    }

    /// Metoda HTTP trasy.
    pub fn method(self) -> Method {
        match self {
            Self::Guard | Self::Cells => Method::Get,
            Self::Quote | Self::Secrets => Method::Post,
        }
    }
}

/// Metoda HTTP żądania nadawcy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// Trasy bez ciała.
    Get,
    /// Trasy z celem i ciałem.
    Post,
}

impl Method {
    /// Nazwa metody.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// Odmowa bramy na trasach nadawcy, w nagłówku [`GATEWAY_HEADER`]. Każda jest przejściowa: nadawca ponawia z odstępem, a żadna nie
/// kończy pracy nad usługą.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayRefusal {
    /// Najem nie ma poda z tym przebiegiem aura-cell, który wystartował (404).
    NoCell,
    /// aura-cell tego poda to już inny przebieg niż ten, o który pytano (503).
    CellRestarted,
    /// Nie ma takiego najmu, usługi albo strażnika, albo podpis nie jest od klucza z jego koperty
    /// (401). Jedna odpowiedź na wszystkie przypadki.
    Sender,
    /// Termin żądania minął albo jest za daleko (401).
    Expired,
    /// Za dużo żądań (429).
    Rate,
}

impl GatewayRefusal {
    /// Każda odmowa: najpierw te o przebiegu, potem te o nadawcy.
    pub const ALL: [Self; 5] = [
        Self::NoCell,
        Self::CellRestarted,
        Self::Sender,
        Self::Expired,
        Self::Rate,
    ];

    /// Nazwa odmowy w odpowiedzi bramy.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoCell => "no_cell",
            Self::CellRestarted => "cell_restarted",
            Self::Sender => "sender",
            Self::Expired => "expired",
            Self::Rate => "rate",
        }
    }
}

/// Powód, z którym brama kończy strumień [`Route::Cells`] kodem [`CELLS_CLOSE_CODE`]. Nadawca otwiera
/// go od nowa, z nowym podpisem; żaden nie jest porażką.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellsEnd {
    /// Minął czas strumienia ([`CELLS_LONGEST`]) albo zajął jego miejsce nowszy.
    Renew,
    /// Koperta strażnika usługi się zmieniła albo komórka zniknęła.
    GuardChanged,
}

impl CellsEnd {
    /// Powód zamknięcia WebSocket.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Renew => "renew",
            Self::GuardChanged => "guard_changed",
        }
    }
}

/// Trasa żądania z tym, co ona bierze: cel i ciało mają tylko [`Call::Quote`] i [`Call::Secrets`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Call<'a> {
    /// [`Route::Guard`].
    Guard,
    /// [`Route::Cells`].
    Cells,
    /// [`Route::Quote`] z celem i ciałem.
    Quote(Aimed<'a>),
    /// [`Route::Secrets`] z celem i pakietem.
    Secrets(Aimed<'a>),
}

impl<'a> Call<'a> {
    /// Trasa.
    pub fn route(&self) -> Route {
        match self {
            Self::Guard => Route::Guard,
            Self::Cells => Route::Cells,
            Self::Quote(_) => Route::Quote,
            Self::Secrets(_) => Route::Secrets,
        }
    }

    fn aimed(&self) -> Option<Aimed<'a>> {
        match *self {
            Self::Guard | Self::Cells => None,
            Self::Quote(aimed) | Self::Secrets(aimed) => Some(aimed),
        }
    }
}

/// Cel i ciało trasy z celem.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Aimed<'a> {
    /// Pod usługi: poddomena DNS-1123.
    pub pod: &'a str,
    /// Przebieg aura-cell w podzie: 32 małe cyfry szesnastkowe.
    pub run: &'a str,
    /// Ciało żądania: od 1 do [`MOST_PACKAGE_BYTES`] bajtów.
    pub body: &'a [u8],
}

/// Żądanie, którego nadawca nie podpisuje, a brama nie przyjmuje.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RequestError {
    /// Pusty łańcuch.
    #[error("a request of a sender names no chain")]
    NoChain,
    /// Najem nie ma jedynej formy `owner/dseq/gseq/oseq/provider`.
    #[error("not a lease")]
    NotALease,
    /// Usługa nie jest etykietą DNS-1123.
    #[error("not a service of a manifest")]
    NotAService,
    /// Pod nie jest poddomeną DNS-1123.
    #[error("not a pod")]
    NotAPod,
    /// Przebieg nie jest 32 małymi cyframi szesnastkowymi.
    #[error("not a run of aura-cell")]
    NotARun,
    /// Ciało puste albo dłuższe niż [`MOST_PACKAGE_BYTES`].
    #[error("a body of a request of a sender is empty or over {MOST_PACKAGE_BYTES} bytes")]
    Body,
}

/// Zegar przed 1970: z niego nie ma terminu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the clock is before 1970")]
pub struct BeforeEpoch;

/// Żądanie nadawcy bez terminu, w kształcie, który brama przyjmuje.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    chain_id: &'a str,
    lease: &'a str,
    service: &'a str,
    call: Call<'a>,
}

impl<'a> Request<'a> {
    /// Żądanie do usługi `service` najmu `lease` (`owner/dseq/gseq/oseq/provider`) na łańcuchu aury
    /// `chain_id`. Wołający podaje tylko chain-id aury, które sam przechowuje jako znacznik sieci
    /// w swoim magazynie, nigdy wartość z koperty ani od bramy: podpis wiąże żądanie z tym łańcuchem.
    pub fn new(
        chain_id: &'a str,
        lease: &'a str,
        service: &'a str,
        call: Call<'a>,
    ) -> Result<Self, RequestError> {
        if chain_id.is_empty() {
            return Err(RequestError::NoChain);
        }
        if !is_lease(lease) {
            return Err(RequestError::NotALease);
        }
        if !is_service(service) {
            return Err(RequestError::NotAService);
        }
        if let Some(aimed) = call.aimed() {
            if !is_pod(aimed.pod) {
                return Err(RequestError::NotAPod);
            }
            if !is_run(aimed.run) {
                return Err(RequestError::NotARun);
            }
            if aimed.body.is_empty() || aimed.body.len() > MOST_PACKAGE_BYTES {
                return Err(RequestError::Body);
            }
        }
        Ok(Self {
            chain_id,
            lease,
            service,
            call,
        })
    }

    /// Trasa.
    pub fn route(&self) -> Route {
        self.call.route()
    }

    /// Metoda HTTP.
    pub fn method(&self) -> Method {
        self.route().method()
    }

    /// Ciało żądania; puste na trasach bez celu.
    pub fn body(&self) -> &'a [u8] {
        self.call.aimed().map_or(&[], |aimed| aimed.body)
    }

    /// Ścieżka z zapytaniem, pod którą idzie żądanie, z tych samych pól co podpis:
    /// `/sender/lease/{owner}/{dseq}/{gseq}/{oseq}/{service}/{trasa}`, a przy celu
    /// `?pod=…&run=…`. Providera w niej nie ma: jest nim brama, a podpis obejmuje go w najmie.
    pub fn target(&self) -> String {
        let (order, _provider) = self
            .lease
            .rsplit_once('/')
            .expect("a lease has its provider after a slash");
        let mut target = format!(
            "/sender/lease/{order}/{}/{}",
            self.service,
            self.route().as_str()
        );
        // Pod i przebieg mają tylko znaki, których zapytanie nie koduje.
        if let Some(aimed) = self.call.aimed() {
            target.push_str(&format!(
                "?{POD_QUERY}={}&{RUN_QUERY}={}",
                aimed.pod, aimed.run
            ));
        }
        target
    }

    /// Wartość nagłówka `Authorization`: żądanie podpisane kluczem `key` z terminem
    /// [`REQUEST_AHEAD`] od `now`.
    pub fn authorize(&self, key: &SigningKey, now: SystemTime) -> Result<String, BeforeEpoch> {
        let expires = now
            .checked_add(REQUEST_AHEAD)
            .and_then(|expires| expires.duration_since(UNIX_EPOCH).ok())
            .ok_or(BeforeEpoch)?
            .as_secs();
        let mut authorization = expires.to_be_bytes().to_vec();
        authorization.extend_from_slice(&key.sign(&self.signed(expires)).to_bytes());
        Ok(format!(
            "{SENDER_SCHEME} {}",
            STANDARD.encode(authorization)
        ))
    }

    /// Bajty podpisu z terminem `expires`.
    fn signed(&self, expires: u64) -> Vec<u8> {
        let (pod, run) = self
            .call
            .aimed()
            .map_or(("", ""), |aimed| (aimed.pod, aimed.run));
        let fields = [
            self.chain_id,
            self.lease,
            self.service,
            self.route().as_str(),
            pod,
            run,
        ];
        let mut items: Vec<_> = fields.into_iter().map(cbor::text).collect();
        items.push(cbor::bytes(&Sha256::digest(self.body())));
        items.push(cbor::uint(expires));
        [
            SENDER_REQUEST_TAG,
            &cbor::encode(&cbor::Value::Array(items)),
        ]
        .concat()
    }
}

/// Bez ciała: pakiet jest zaszyfrowany, ale dziennik nie ma go powtarzać.
impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (pod, run) = self
            .call
            .aimed()
            .map_or(("", ""), |aimed| (aimed.pod, aimed.run));
        f.debug_struct("Request")
            .field("chain_id", &self.chain_id)
            .field("lease", &self.lease)
            .field("service", &self.service)
            .field("route", &self.route())
            .field("pod", &pod)
            .field("run", &run)
            .field("body_bytes", &self.body().len())
            .finish()
    }
}

/// Bez ciała, jak [`Request`].
impl fmt::Debug for Call<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.aimed() {
            None => f.debug_tuple(self.route().as_str()).finish(),
            Some(aimed) => f.debug_tuple(self.route().as_str()).field(&aimed).finish(),
        }
    }
}

/// Bez ciała, jak [`Request`].
impl fmt::Debug for Aimed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aimed")
            .field("pod", &self.pod)
            .field("run", &self.run)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// Kształt najmu, jak `leaseShape` w Go: `[a-z0-9]+/[1-9][0-9]{0,19}/[1-9][0-9]{0,9}/[1-9][0-9]{0,9}/[a-z0-9]+`.
/// Czy adresy są adresami, sprawdza dopiero brama.
fn is_lease(lease: &str) -> bool {
    let parts: Vec<_> = lease.split('/').collect();
    let account = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    };
    let number = |part: &str, most: usize| {
        (1..=most).contains(&part.len())
            && part.bytes().all(|c| c.is_ascii_digit())
            && !part.starts_with('0')
    };
    matches!(parts.as_slice(), [owner, dseq, gseq, oseq, provider]
        if account(owner) && number(dseq, 20) && number(gseq, 10) && number(oseq, 10) && account(provider))
}

/// Usługa manifestu: etykieta DNS-1123.
fn is_service(service: &str) -> bool {
    service.len() <= MOST_SERVICE_BYTES && is_label(service)
}

/// Nazwa poda: poddomena DNS-1123.
fn is_pod(pod: &str) -> bool {
    pod.len() <= MOST_POD_BYTES && pod.split('.').all(is_label)
}

/// Etykieta DNS-1123 bez granicy długości: małe litery, cyfry i `-`, bez `-` na brzegach.
fn is_label(label: &str) -> bool {
    let inner = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    match label.as_bytes() {
        [] => false,
        [only] => inner(*only),
        [first, middle @ .., last] => {
            inner(*first) && inner(*last) && middle.iter().all(|c| inner(*c) || *c == b'-')
        }
    }
}

/// Przebieg aura-cell: 32 małe cyfry szesnastkowe.
fn is_run(run: &str) -> bool {
    run.len() == RUN_BYTES
        && run
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
