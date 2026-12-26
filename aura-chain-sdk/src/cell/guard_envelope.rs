//! Koperta strażnika komórki poufnej (FW-306): zmienne `AURA_GUARD_*`, które `x` wpisuje w środowisko
//! usługi w manifeście, i skrót całej jawnej konfiguracji strażnika, który stoi w wiązaniu usługi
//! z najmem (FW-316).
//!
//! Manifest ma skrót na łańcuchu, zanim ktokolwiek złoży ofertę, więc trzech adresów łańcuchów,
//! które zna dopiero wybrany provider, w nim nie ma: provider wpisuje je ze swoich atrybutów,
//! poświadczonych przez audytora ([`Endpoints`]). Resztę ustawiają stałe operatora i sama komórka.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use super::connections::{CONNECTOR_LIST, Connections, MOST_LIST_BYTES};
use super::guard_config::{GuardConfig, GuardConfigError, GuardOf};
use super::places::{CONNECTOR_PLACES, MOST_PLACES_BYTES, Places};
use crate::address;
use crate::sender_key::SenderKey;

/// Atrybut providera z adresem gRPC węzła aury.
pub const AURA_ATTRIBUTE: &str = "aura-guard/aura";

/// Atrybut providera z adresem CometBFT RPC tego samego węzła aury.
pub const AURA_RPC_ATTRIBUTE: &str = "aura-guard/aura-rpc";

/// Atrybut providera z adresem gRPC węzła łańcucha Mirrorboards.
pub const CHAIN_ATTRIBUTE: &str = "aura-guard/chain";

/// Zmienna koperty z wersją wpisu katalogu, którą obsługuje strażnik.
pub const CATALOG_VERSION: &str = "AURA_GUARD_CATALOG_VERSION";

/// Przedrostek zmiennych koperty strażnika: w env usługi komórki poufnej należą do strażnika.
pub const PREFIX: &str = "AURA_GUARD_";

/// Przedrostek zmiennych łącznika w kopercie.
pub const CONNECTOR_PREFIX: &str = "AURA_CONNECTOR_";

/// Czy zmienna `name` z env usługi komórki poufnej należy do koperty strażnika i łącznika, a nie do
/// programu: wtedy obejmuje ją skrót konfiguracji, a nie skrót programu. Koperta może nieść tylko te
/// z [`is_tenant_name`].
pub fn is_envelope_name(name: &str) -> bool {
    name.starts_with(PREFIX) || name.starts_with(CONNECTOR_PREFIX)
}

/// Zmienne koperty strażnika i łącznika, rosnąco: tylko te przyjmuje strażnik, operator i provider. Trzy
/// punkty łańcuchów ([`ENDPOINTS`]) wpisuje provider, pozostałe najemca.
pub const NAMES: [&str; 25] = [
    CONNECTOR_LIST,
    CONNECTOR_PLACES,
    "AURA_GUARD_AURA",
    "AURA_GUARD_AURA_RPC",
    "AURA_GUARD_BODY_TIMEOUT",
    "AURA_GUARD_CALLS_PER_IDENTITY",
    "AURA_GUARD_CATALOG_VERSION",
    "AURA_GUARD_CHAIN",
    "AURA_GUARD_CHAIN_ID",
    "AURA_GUARD_CHAIN_TIMEOUT",
    "AURA_GUARD_CHECKPOINT_HASH",
    "AURA_GUARD_CHECKPOINT_HEIGHT",
    "AURA_GUARD_EPOCH",
    "AURA_GUARD_INSTALLATION",
    "AURA_GUARD_LIGHT_TIMEOUT",
    "AURA_GUARD_MAX_CALLS",
    "AURA_GUARD_OPERATOR",
    "AURA_GUARD_ROOT_REFRESH",
    "AURA_GUARD_SENDER",
    "AURA_GUARD_SERVICE_IDENTITY",
    "AURA_GUARD_SERVICE_TYPE",
    "AURA_GUARD_STREAM_TIMEOUT",
    "AURA_GUARD_UNARY_TIMEOUT",
    "AURA_GUARD_UPSTREAM",
    "AURA_GUARD_WORKLOAD_DIGEST",
];

/// Czy koperta strażnika najemcy może nieść zmienną `name`: jest wśród [`NAMES`] i nie jest
/// punktem łańcucha, który wpisuje provider.
pub fn is_tenant_name(name: &str) -> bool {
    NAMES.binary_search(&name).is_ok() && !ENDPOINTS.iter().any(|(endpoint, _)| *endpoint == name)
}

/// Zmienne koperty, które najemca podaje zawsze, rosnąco: [`NAMES`] wymagane przez strażnika bez
/// punktów łańcuchów, które wpisuje provider.
pub const TENANT_REQUIRED: [&str; 11] = [
    "AURA_GUARD_CATALOG_VERSION",
    "AURA_GUARD_CHAIN_ID",
    "AURA_GUARD_CHECKPOINT_HASH",
    "AURA_GUARD_CHECKPOINT_HEIGHT",
    "AURA_GUARD_EPOCH",
    "AURA_GUARD_INSTALLATION",
    "AURA_GUARD_SENDER",
    "AURA_GUARD_SERVICE_IDENTITY",
    "AURA_GUARD_SERVICE_TYPE",
    "AURA_GUARD_UPSTREAM",
    "AURA_GUARD_WORKLOAD_DIGEST",
];

/// Najdłuższa wartość zmiennej koperty (`GuardValueLength`) poza listami łącznika.
pub const MOST_VALUE_BYTES: usize = 512;

/// Najdłuższa wartość zmiennej koperty `name`: listy łącznika mają własne limity, [`MOST_LIST_BYTES`]
/// i [`MOST_PLACES_BYTES`].
fn most_value_bytes(name: &str) -> usize {
    match name {
        CONNECTOR_LIST => MOST_LIST_BYTES,
        CONNECTOR_PLACES => MOST_PLACES_BYTES,
        _ => MOST_VALUE_BYTES,
    }
}

/// Czy usługa o zmiennych `environment` ma łącznik: zmienna z listą połączeń jest dokładnie wtedy, gdy
/// jest łącznik (AF-Q335). Z tego samego pytania `x` bierze [`crate::manifest::Order::connector`].
pub fn has_connector(environment: &[(String, String)]) -> bool {
    environment.iter().any(|(name, _)| name == CONNECTOR_LIST)
}

/// Najwyższy limit wywołań w locie strażnika (`AURA_GUARD_MAX_CALLS`, `GuardMostCalls`): okna
/// HTTP/2 wszystkich wywołań mieszczą się w jednym połączeniu z usługą (8191 × 256 KiB ≤ 2³¹ − 1,
/// `service_connection_window` strażnika).
pub const MOST_CALLS: u64 = 8191;

/// Limit wywołań strażnika, gdy koperta go nie podaje.
pub const DEFAULT_MAX_CALLS: u64 = 128;

/// Przydział wywołań jednej tożsamości, gdy koperta go nie podaje.
pub const DEFAULT_CALLS_PER_IDENTITY: u64 = 32;

/// Najwięcej wywołań na jednym połączeniu HTTP/2 ze strażnikiem (`GuardCallsPerConnection`). Brama
/// przed nim zna tę liczbę z góry i dalsze wywołania wysyła następnym połączeniem.
pub const CALLS_PER_CONNECTION: u32 = 16;

/// Usługa samego strażnika: usługa za strażnikiem nie może nią być, bo jej metody strażnik
/// obsługuje sam.
pub const GUARD_SERVICE: &str = "aura.guard.v1.Guard";

/// Zmienna koperty z chain-id aury instalacji.
const INSTALLATION: &str = "AURA_GUARD_INSTALLATION";

const MAX_CALLS: &str = "AURA_GUARD_MAX_CALLS";
const CALLS_PER_IDENTITY: &str = "AURA_GUARD_CALLS_PER_IDENTITY";

/// Wartość koperty strażnika spoza jej jedynego zapisu.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{name} is {value:?}, not {form}")]
pub struct NotItsForm {
    /// Zmienna, której wartość nie ma swojego zapisu.
    pub name: String,
    /// Wartość, jak przyszła.
    pub value: String,
    /// Zapis, który zmienna przyjmuje.
    pub form: String,
}

/// Zmienne koperty, które są czasem.
const DURATIONS: [&str; 6] = [
    "AURA_GUARD_BODY_TIMEOUT",
    "AURA_GUARD_CHAIN_TIMEOUT",
    "AURA_GUARD_LIGHT_TIMEOUT",
    "AURA_GUARD_ROOT_REFRESH",
    "AURA_GUARD_STREAM_TIMEOUT",
    "AURA_GUARD_UNARY_TIMEOUT",
];

fn is_duration_name(name: &str) -> bool {
    DURATIONS.contains(&name)
}

/// Jedyny zapis wartości zmiennej koperty `name` (`GuardForm` w Go): opis i sprawdzenie.
fn form(name: &str) -> (String, fn(&str) -> bool) {
    fn integer(least: u64, most: u64) -> String {
        format!("a decimal number from {least} to {most} without a sign or a leading zero")
    }
    match name {
        CONNECTOR_LIST => (
            "the one form of a list of at least one connection".to_owned(),
            |value| Connections::decode(value).is_ok(),
        ),
        // Aury z koperty tu nie widać, więc reguła adresów jest najszersza; zawęża ją [`check_values`].
        CONNECTOR_PLACES => (
            "the one form of a list of at least one place".to_owned(),
            |value| Places::decode(value, address::LOCALNET).is_ok(),
        ),
        "AURA_GUARD_AURA" | "AURA_GUARD_AURA_RPC" | "AURA_GUARD_CHAIN" | UPSTREAM => (
            "an address IP:port in its canonical form".to_owned(),
            |value| address::socket(value).is_some(),
        ),
        "AURA_GUARD_CHECKPOINT_HASH" | WORKLOAD_DIGEST => {
            ("64 lowercase hex digits".to_owned(), is_digest)
        }
        "AURA_GUARD_OPERATOR" | "AURA_GUARD_SENDER" => (
            "64 lowercase hex digits of a point of edwards25519 in its one encoding, outside its small subgroup"
                .to_owned(),
            is_sender_key,
        ),
        CATALOG_VERSION => (integer(1, u64::MAX), |value| {
            decimal(value).is_some_and(|number| number >= 1)
        }),
        "AURA_GUARD_EPOCH" => (integer(0, u64::MAX), |value| decimal(value).is_some()),
        "AURA_GUARD_CHECKPOINT_HEIGHT" => (integer(3, i64::MAX as u64), |value| {
            decimal(value).is_some_and(|number| (3..=i64::MAX as u64).contains(&number))
        }),
        MAX_CALLS | CALLS_PER_IDENTITY => (integer(1, MOST_CALLS), |value| {
            decimal(value).is_some_and(|number| (1..=MOST_CALLS).contains(&number))
        }),
        name if is_duration_name(name) => (
            "a number from 1 without a leading zero and the unit ms, s or m, at most a day, in the largest unit that divides it"
                .to_owned(),
            is_duration,
        ),
        "AURA_GUARD_SERVICE_TYPE" => (
            format!("text without white space at its ends, other than {GUARD_SERVICE}"),
            |value| is_text(value) && value != GUARD_SERVICE,
        ),
        _ => ("text without white space at its ends".to_owned(), is_text),
    }
}

/// Liczba w zapisie `0` albo od cyfry 1, bez znaku, mieszcząca się w 64 bitach. Po pierwszej
/// cyfrze `u64::from_str` przyjmuje już tylko cyfry (znak `+` przyjąłby tylko na początku).
fn decimal(value: &str) -> Option<u64> {
    let canonical = value == "0" || value.starts_with(|first: char| ('1'..='9').contains(&first));
    canonical.then(|| value.parse().ok()).flatten()
}

/// Najdłuższy czas koperty (`GuardMostDuration` w Go): żaden limit ani okres strażnika nie jest
/// dłuższy, a każda chwila strażnika go mieści.
pub const MOST_DURATION: Duration = Duration::from_secs(24 * 60 * 60);

/// Jedyny zapis czasu strażnika `value`: liczba od 1 bez zera wiodącego i jednostka `ms`, `s` albo
/// `m`, najwyżej [`MOST_DURATION`], przepisana na największą jednostkę, która ją dzieli.
fn one_duration(value: &str) -> Option<String> {
    let digits = value.trim_end_matches(|character: char| !character.is_ascii_digit());
    let number = decimal(digits).filter(|number| *number > 0)?;
    let unit: u64 = match &value[digits.len()..] {
        "ms" => 1,
        "s" => 1000,
        "m" => 60_000,
        _ => return None,
    };
    let most = u64::try_from(MOST_DURATION.as_millis()).ok()?;
    if number > most / unit {
        return None;
    }
    let millis = number * unit;
    Some(if millis.is_multiple_of(60_000) {
        format!("{}m", millis / 60_000)
    } else if millis.is_multiple_of(1000) {
        format!("{}s", millis / 1000)
    } else {
        format!("{millis}ms")
    })
}

/// Czas w jedynym zapisie strażnika ([`one_duration`]).
fn is_duration(value: &str) -> bool {
    one_duration(value).is_some_and(|one| one == value)
}

/// Klucz nadawcy w jedynym zapisie: 64 małe cyfry hex punktu edwards25519, którego zapis po
/// ponownym zakodowaniu jest ten sam (bez y ≥ p i bez -0), spoza małej podgrupy ([`SenderKey::from_bytes`]).
fn is_sender_key(value: &str) -> bool {
    let mut bytes = [0u8; 32];
    is_digest(value)
        && hex::decode_to_slice(value, &mut bytes).is_ok()
        && SenderKey::from_bytes(bytes).is_ok()
}

/// Tekst bez białych znaków Unicode na brzegach.
fn is_text(value: &str) -> bool {
    !value.starts_with(char::is_whitespace) && !value.ends_with(char::is_whitespace)
}

/// 32 bajty zapisane 64 małymi cyframi hex.
fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Wartości koperty strażnika `pairs` (nazwa, wartość surowa, bez przycinania) mają swój jedyny
/// zapis, lista miejsc stoi obok listy połączeń i pasuje do aury z `AURA_GUARD_INSTALLATION` (bez niej: jak
/// poza `aura-localnet`), a przydział wywołań tożsamości nie przekracza limitu strażnika: te same reguły co
/// `CheckGuard` w Go (provider, operator), wspólne wektory testdata/cell/guard-values.json. Każda
/// wartość niepusta, nie dłuższa niż [`MOST_VALUE_BYTES`] (listy łącznika: [`MOST_LIST_BYTES`]
/// i [`MOST_PLACES_BYTES`]), bez NUL i `$`. Zmiennych spoza koperty ([`is_envelope_name`]) nie czyta;
/// nazwy, powtórzenia i komplet sprawdza wołający.
///
/// Woła ją `x` przed transakcją (przez [`check_tenant`]) i strażnik przy starcie, zanim odczyta
/// kopertę: jedna wartość ma jeden zapis, więc jeden skrót konfiguracji.
///
/// # Errors
///
/// [`NotItsForm`] pierwszej zmiennej, której wartość nie ma swojego zapisu.
pub fn check_values<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<(), NotItsForm> {
    let mut connections = false;
    let mut places = None;
    let mut installation = "";
    let mut max_calls = DEFAULT_MAX_CALLS;
    let mut calls_per_identity = DEFAULT_CALLS_PER_IDENTITY;
    for (name, value) in pairs {
        if !is_envelope_name(name) {
            continue;
        }
        let (what, takes) = form(name);
        let fits = !value.is_empty()
            && value.len() <= most_value_bytes(name)
            && !value.contains(['\0', '$']);
        if !fits || !takes(value) {
            let form =
                if let Some(one) = one_duration(value).filter(|_| fits && is_duration_name(name)) {
                    format!("in the largest unit that divides it: write {one}")
                } else if fits {
                    what
                } else {
                    format!(
                        "a value of 1 to {} bytes without NUL or $, {what}",
                        most_value_bytes(name)
                    )
                };
            return Err(NotItsForm {
                name: name.to_owned(),
                value: value.to_owned(),
                form,
            });
        }
        match name {
            CONNECTOR_LIST => connections = true,
            CONNECTOR_PLACES => places = Some(value),
            INSTALLATION => installation = value,
            MAX_CALLS => max_calls = decimal(value).unwrap_or_default(),
            CALLS_PER_IDENTITY => calls_per_identity = decimal(value).unwrap_or_default(),
            _ => {}
        }
    }
    if let Some(value) = places {
        let form = if !connections {
            Some(format!("beside {CONNECTOR_LIST}"))
        } else {
            Places::decode(value, installation)
                .err()
                .map(|why| format!("a list of places of the aura {installation:?}: {why}"))
        };
        if let Some(form) = form {
            return Err(NotItsForm {
                name: CONNECTOR_PLACES.to_owned(),
                value: value.to_owned(),
                form,
            });
        }
    }
    if calls_per_identity > max_calls {
        return Err(NotItsForm {
            name: CALLS_PER_IDENTITY.to_owned(),
            value: calls_per_identity.to_string(),
            form: format!("at most AURA_GUARD_MAX_CALLS ({max_calls})"),
        });
    }
    Ok(())
}

/// Koperta strażnika w `environment` usługi, która wystawia port `port`, przejdzie u providera
/// (`CheckTenantGuard` w Go): wartości w swoim zapisie ([`check_values`]), każda zmienna
/// z [`TENANT_REQUIRED`] i [`UPSTREAM`] równe `127.0.0.1:port`. Usługa bez żadnej zmiennej koperty
/// nie ma strażnika i przechodzi. Nazwy sprawdza [`is_tenant_name`], a powtórzenia manifest.
///
/// # Errors
///
/// Nazwa pierwszej zmiennej koperty z wartością, której provider nie przyjmie, albo brakującej.
pub fn check_tenant(environment: &[(String, String)], port: u16) -> Result<(), String> {
    let envelope: Vec<_> = environment
        .iter()
        .filter(|(name, _)| is_envelope_name(name))
        .collect();
    if envelope.is_empty() {
        return Ok(());
    }
    check_values(
        envelope
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    )
    .map_err(|refusal| refusal.name)?;
    let upstream = format!("127.0.0.1:{port}");
    if let Some((name, _)) = envelope
        .iter()
        .find(|(name, value)| name == UPSTREAM && *value != upstream)
    {
        return Err(name.clone());
    }
    match TENANT_REQUIRED
        .iter()
        .find(|required| !envelope.iter().any(|(name, _)| name == *required))
    {
        Some(missing) => Err((*missing).to_owned()),
        None => Ok(()),
    }
}

/// Zmienna koperty ze skrótem programu i jego ustawień
/// ([`crate::manifest::Service::workload_digest`]), małymi literami hex: skrót konfiguracji
/// strażnika obejmuje wtedy wszystko, co w manifeście może się zmienić, a provider liczy go sam
/// i odrzuca manifest z innym.
pub const WORKLOAD_DIGEST: &str = "AURA_GUARD_WORKLOAD_DIGEST";

/// Zmienna koperty z adresem programu za strażnikiem.
pub const UPSTREAM: &str = "AURA_GUARD_UPSTREAM";

/// Zmienne, które ustawiają strażnikowi operator i komórka, takie same w każdej komórce.
const CONSTANTS: [(&str, &str); 3] = [
    ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
    (
        "KOREA_CALLER_GUARD_TOKEN_FILE",
        "/run/aura-guard/guard/token",
    ),
    ("KOREA_SERVER_LISTEN", "[::]:791"),
];

/// Zmienne z adresami łańcuchów i atrybuty providera, z których są.
const ENDPOINTS: [(&str, &str); 3] = [
    ("AURA_GUARD_AURA", AURA_ATTRIBUTE),
    ("AURA_GUARD_AURA_RPC", AURA_RPC_ATTRIBUTE),
    ("AURA_GUARD_CHAIN", CHAIN_ATTRIBUTE),
];

/// Co strażnik wie o usłudze i instalacji. Zmienne z wartością domyślną w strażniku zostają przy
/// niej: wiąże ją pomiar jego kodu.
#[derive(Debug, Clone, Copy)]
pub struct Envelope<'a> {
    /// Pełna nazwa tożsamości usługi, np. `mania/echo`.
    pub service_identity: &'a str,
    /// Typ usługi z katalogu.
    pub service_type: &'a str,
    /// Wersja wpisu katalogu tego typu, którą obsługuje obraz usługi (FW-311), od 1.
    pub catalog_version: u64,
    /// Skrót programu i jego ustawień ([`crate::manifest::Service::workload_digest`]).
    pub workload_digest: [u8; 32],
    /// Port usługi w komórce.
    pub port: u16,
    /// Chain-id aury instalacji.
    pub installation: &'a str,
    /// Chain-id łańcucha Mirrorboards.
    pub mirrorboards_chain_id: &'a str,
    /// Wysokość i skrót nagłówka aury, od którego strażnik ufa łańcuchowi (FW-302).
    pub checkpoint: (u64, [u8; 32]),
    /// Klucz publiczny Ed25519 jedynego nadawcy sekretów.
    pub sender: [u8; 32],
    /// Epoka klucza pakietów sekretów.
    pub epoch: u64,
}

impl Envelope<'_> {
    /// Zmienne środowiska usługi w manifeście, rosnąco po nazwie.
    pub fn environment(&self) -> Vec<(String, String)> {
        let (height, hash) = self.checkpoint;
        [
            (CATALOG_VERSION, self.catalog_version.to_string()),
            ("AURA_GUARD_CHAIN_ID", self.mirrorboards_chain_id.to_owned()),
            ("AURA_GUARD_CHECKPOINT_HASH", hex::encode(hash)),
            ("AURA_GUARD_CHECKPOINT_HEIGHT", height.to_string()),
            ("AURA_GUARD_EPOCH", self.epoch.to_string()),
            (INSTALLATION, self.installation.to_owned()),
            ("AURA_GUARD_SENDER", hex::encode(self.sender)),
            (
                "AURA_GUARD_SERVICE_IDENTITY",
                self.service_identity.to_owned(),
            ),
            ("AURA_GUARD_SERVICE_TYPE", self.service_type.to_owned()),
            (UPSTREAM, format!("127.0.0.1:{}", self.port)),
            (WORKLOAD_DIGEST, hex::encode(self.workload_digest)),
        ]
        .map(|(name, value)| (name.to_owned(), value))
        .to_vec()
    }
}

/// Provider nie ma atrybutu z adresem łańcucha, z którego strażnik mógłby korzystać.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the attribute {0} of the provider is not an address of a node, such as 192.0.2.7:9090")]
pub struct NotAnEndpoint(pub &'static str);

/// Adresy węzłów, z których czyta strażnik u jednego providera.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoints {
    aura: SocketAddr,
    aura_rpc: SocketAddr,
    chain: SocketAddr,
}

impl Endpoints {
    /// Adresy z atrybutów providera, które poświadczył audytor.
    ///
    /// # Errors
    ///
    /// [`NotAnEndpoint`] z pierwszym atrybutem, którego brakuje, który nie jest adresem w jedynym
    /// zapisie albo pod którym pod nie znajdzie węzła: provider odmówiłby takiej komórki dopiero po
    /// najmie.
    pub fn of(attributes: &BTreeMap<String, String>) -> Result<Self, NotAnEndpoint> {
        let read = |name| {
            attributes
                .get(name)
                .and_then(|text| address::socket(text))
                .filter(|address| is_a_node(&address.ip()))
                .ok_or(NotAnEndpoint(name))
        };
        Ok(Self {
            aura: read(AURA_ATTRIBUTE)?,
            aura_rpc: read(AURA_RPC_ATTRIBUTE)?,
            chain: read(CHAIN_ATTRIBUTE)?,
        })
    }

    /// Te same adresy atrybutami providera: [`Endpoints::of`] czyta je z powrotem.
    pub fn attributes(&self) -> BTreeMap<String, String> {
        [
            (AURA_ATTRIBUTE, self.aura),
            (AURA_RPC_ATTRIBUTE, self.aura_rpc),
            (CHAIN_ATTRIBUTE, self.chain),
        ]
        .map(|(name, address)| (name.to_owned(), address.to_string()))
        .into()
    }

    /// Skrót jawnej konfiguracji strażnika usługi, która w manifeście ma środowisko `environment`,
    /// u providera z tymi adresami.
    ///
    /// # Errors
    ///
    /// [`GuardConfigError::Repeated`], gdy środowisko podaje zmienną koperty dwa razy albo podaje taką,
    /// którą dostaje strażnik poza nim: adres węzła albo katalog stanu. Środowisko, które przyjął
    /// [`crate::manifest::Service::manifest`], tego nie robi.
    pub fn config_hash(
        &self,
        environment: &[(String, String)],
    ) -> Result<[u8; 32], GuardConfigError> {
        let addresses = self.attributes();
        let endpoints =
            ENDPOINTS.map(|(name, attribute)| (name.to_owned(), addresses[attribute].clone()));
        let constants = CONSTANTS.map(|(name, value)| (name.to_owned(), value.to_owned()));
        // Usługa ma tylko swoją kopertę: inne przedrostki z jej środowiska czyta program, a obejmuje je
        // skrót programu.
        let envelope = environment
            .iter()
            .filter(|(name, _)| is_envelope_name(name))
            .cloned();
        GuardConfig::from_pairs(GuardOf::Cell, envelope.chain(endpoints).chain(constants))
            .map(|config| config.hash())
    }
}

/// Czy pod adresem `ip` może stać węzeł, do którego sięga pod: te same wykluczenia ma provider
/// (`NewCellGuard` w `aura-provider`).
fn is_a_node(ip: &IpAddr) -> bool {
    let link_local = match ip {
        IpAddr::V4(four) => four.is_link_local(),
        IpAddr::V6(six) => six.is_unicast_link_local(),
    };
    !(ip.is_loopback() || link_local || ip.is_unspecified() || ip.is_multicast())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// A list of one connection.
    const LIST: &str = r#"[{"methods":["/aura.xs3.v1.Bucket/GetObject"],"name":"files","service":12,"target":"aura/xs3"}]"#;

    fn envelope() -> Envelope<'static> {
        Envelope {
            service_identity: "mania/echo",
            service_type: "xboards.echo.v1.Echo",
            catalog_version: 3,
            workload_digest: [0x5e; 32],
            port: 8080,
            installation: "aura-localnet",
            mirrorboards_chain_id: "mirrorboards-localnet",
            checkpoint: (7, [0xab; 32]),
            sender: [0xcd; 32],
            epoch: 1,
        }
    }

    fn attributes() -> BTreeMap<String, String> {
        [
            (AURA_ATTRIBUTE, "198.51.100.7:9090"),
            (AURA_RPC_ATTRIBUTE, "198.51.100.7:26657"),
            (CHAIN_ATTRIBUTE, "[2001:db8::8]:9190"),
            ("region", "eu"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .into()
    }

    /// The hash covers what the guard is given: the envelope, the endpoints of the provider and
    /// the constants, and nothing the service has for itself.
    #[test]
    fn the_hash_is_of_the_whole_configuration_of_the_guard() {
        let expected = GuardConfig::from_pairs(
            GuardOf::Cell,
            [
                ("AURA_GUARD_AURA", "198.51.100.7:9090"),
                ("AURA_GUARD_AURA_RPC", "198.51.100.7:26657"),
                ("AURA_GUARD_CATALOG_VERSION", "3"),
                ("AURA_GUARD_CHAIN", "[2001:db8::8]:9190"),
                ("AURA_GUARD_CHAIN_ID", "mirrorboards-localnet"),
                ("AURA_GUARD_CHECKPOINT_HASH", &"ab".repeat(32)),
                ("AURA_GUARD_CHECKPOINT_HEIGHT", "7"),
                ("AURA_GUARD_EPOCH", "1"),
                ("AURA_GUARD_INSTALLATION", "aura-localnet"),
                ("AURA_GUARD_SENDER", &"cd".repeat(32)),
                ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
                ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
                ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
                ("AURA_GUARD_UPSTREAM", "127.0.0.1:8080"),
                ("AURA_GUARD_WORKLOAD_DIGEST", &"5e".repeat(32)),
                (
                    "KOREA_CALLER_GUARD_TOKEN_FILE",
                    "/run/aura-guard/guard/token",
                ),
                ("KOREA_SERVER_LISTEN", "[::]:791"),
            ],
        )
        .unwrap()
        .hash();
        let endpoints = Endpoints::of(&attributes()).unwrap();
        assert_eq!(Endpoints::of(&endpoints.attributes()), Ok(endpoints));
        let mut environment = envelope().environment();
        assert!(environment.is_sorted());
        let hash = |environment: &[(String, String)]| endpoints.config_hash(environment).unwrap();
        assert_eq!(hash(&environment), expected);

        environment.push(("KOREA_SERVER_LISTEN".into(), "127.0.0.1:8080".into()));
        assert_eq!(hash(&environment), expected);

        let connected = |list: &str| {
            let mut environment = environment.clone();
            environment.push(("AURA_CONNECTOR_LIST".into(), list.into()));
            hash(&environment)
        };
        assert_ne!(connected("[]"), expected);
        assert_ne!(connected("[1]"), connected("[]"));

        let placed = |list: &str| {
            let mut environment = environment.clone();
            environment.push((CONNECTOR_PLACES.into(), list.into()));
            hash(&environment)
        };
        assert_ne!(placed("a=10.0.0.7:1"), expected);
        assert_ne!(placed("a=10.0.0.8:1"), placed("a=10.0.0.7:1"));

        environment[3].1 = "8".into();
        assert_ne!(hash(&environment), expected);
    }

    /// An environment that no manifest takes has no hash: a variable of the envelope twice, also
    /// with the same value, and one that the guard gets from the provider or the operator.
    #[test]
    fn an_environment_with_a_variable_twice_has_no_hash() {
        let endpoints = Endpoints::of(&attributes()).unwrap();
        for (name, value) in [
            ("AURA_GUARD_EPOCH", "1"),
            ("AURA_GUARD_EPOCH", "2"),
            ("AURA_GUARD_AURA", "198.51.100.7:9090"),
            ("AURA_GUARD_AURA_RPC", "198.51.100.7:26657"),
            ("AURA_GUARD_CHAIN", "[2001:db8::8]:9190"),
            ("AURA_GUARD_STATE", "/var/lib/aura-guard"),
        ] {
            let mut environment = envelope().environment();
            environment.push((name.into(), value.into()));
            assert_eq!(
                endpoints.config_hash(&environment),
                Err(GuardConfigError::Repeated(name.into())),
                "{name}={value}"
            );
        }
    }

    /// Every change of the environment of a service is seen by the digest of the workload or by
    /// the configuration hash, or the manifest is refused before any transaction, as the provider
    /// refuses it: an unknown variable of the envelope, an endpoint, a variable of the operator and
    /// a variable twice are refused, a variable of the envelope goes into the configuration hash,
    /// and a name in another case stays in the workload.
    #[test]
    fn no_change_of_the_environment_slips_between_the_two_digests() {
        let class = crate::class::parse("c-2vcpu-4gb").unwrap();
        let endpoints = Endpoints::of(&attributes()).unwrap();
        let seen = |environment: &[(String, String)]| {
            let service = crate::manifest::Service {
                image: "ghcr.io/mania/echo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                class,
                port: 8080,
                environment,
            };
            service.manifest().map(|_| {
                (
                    service.workload_digest().unwrap(),
                    endpoints.config_hash(environment).unwrap(),
                )
            })
        };
        let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        let mut base = envelope().environment();
        base.push(pair("GREETING", "hi"));
        let both = seen(&base).unwrap();

        for (name, added) in [
            (
                "an optional variable of the envelope",
                pair("AURA_GUARD_MAX_CALLS", "64"),
            ),
            ("a list of connections", pair(CONNECTOR_LIST, LIST)),
            ("the envelope in lower case", pair("aura_guard_epoch", "2")),
            ("the envelope in mixed case", pair("Aura_Guard_Epoch", "2")),
            (
                "a tenant variable like the guard",
                pair("AURA_GUARDIAN", "1"),
            ),
        ] {
            let mut environment = base.clone();
            environment.push(added);
            let got = seen(&environment).unwrap();
            assert!(got.0 != both.0 || got.1 != both.1, "{name}");
        }
        let mut environment = base.clone();
        environment.push(pair("AURA_GUARD_MAX_CALLS", "64"));
        assert_eq!(
            seen(&environment).unwrap().0,
            both.0,
            "the workload leaves the envelope out"
        );

        environment.push(pair(CONNECTOR_LIST, LIST));
        let connected = seen(&environment).unwrap();
        environment.push(pair(CONNECTOR_PLACES, "a=10.0.0.7:1"));
        let placed = seen(&environment).unwrap();
        assert_eq!(placed.0, connected.0);
        assert_ne!(placed.1, connected.1);

        for name in [
            "AURA_GUARD_FOO",
            "AURA_GUARD_",
            "AURA_GUARD_STATE",
            "AURA_GUARD_AURA",
            "AURA_CELL_LEASE",
            "AURA_CELL_",
            "AURA_CONNECTOR_",
            "AURA_CONNECTOR_OTHER",
            "KOREA_CALLER_GUARD_TOKEN_FILE",
        ] {
            let mut environment = base.clone();
            environment.push(pair(name, "192.0.2.7:9090"));
            assert_eq!(
                seen(&environment),
                Err(crate::manifest::ManifestError::NotTheTenants(name.into())),
                "{name}"
            );
        }

        for added in [pair("AURA_GUARD_EPOCH", "2"), pair("AURA_GUARD_EPOCH", "1")] {
            let mut environment = base.clone();
            environment.push(added);
            assert_eq!(
                seen(&environment),
                Err(crate::manifest::ManifestError::Repeated(
                    "AURA_GUARD_EPOCH".into()
                ))
            );
        }
    }

    #[derive(serde::Deserialize)]
    struct Values {
        most_calls: u64,
        default_max_calls: u64,
        default_calls_per_identity: u64,
        calls_per_connection: u32,
        envelope: Vec<(String, String)>,
        cases: Vec<ValuesCase>,
    }

    #[derive(serde::Deserialize)]
    struct ValuesCase {
        name: String,
        set: BTreeMap<String, Option<String>>,
        refused: Option<String>,
        #[serde(default)]
        write: Option<String>,
    }

    /// x and the guard take exactly the envelopes whose values are in their one form, the same
    /// the provider and the operator take in Go.
    #[test]
    fn the_values_of_the_envelope_have_one_form() {
        let file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/cell/guard-values.json"
        );
        let vectors: Values =
            serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
        assert_eq!(
            (
                vectors.most_calls,
                vectors.default_max_calls,
                vectors.default_calls_per_identity
            ),
            (MOST_CALLS, DEFAULT_MAX_CALLS, DEFAULT_CALLS_PER_IDENTITY)
        );
        assert_eq!(vectors.calls_per_connection, CALLS_PER_CONNECTION);
        assert!(vectors.cases.len() >= 200);
        for case in &vectors.cases {
            let mut envelope: Vec<(String, String)> = vectors
                .envelope
                .iter()
                .filter(|(name, _)| !case.set.contains_key(name))
                .cloned()
                .collect();
            envelope.extend(
                case.set
                    .iter()
                    .filter_map(|(name, value)| Some((name.clone(), value.clone()?))),
            );
            let got = check_values(
                envelope
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str())),
            );
            assert_eq!(
                got.as_ref().err().map(|refusal| refusal.name.as_str()),
                case.refused.as_deref(),
                "{}: {got:?}",
                case.name
            );
            if let Some(write) = &case.write {
                let form = &got.as_ref().unwrap_err().form;
                assert_eq!(
                    form,
                    &format!("in the largest unit that divides it: write {write}"),
                    "{}",
                    case.name
                );
            } else if let Err(refusal) = &got {
                assert!(!refusal.form.contains("write"), "{}: {refusal}", case.name);
            }
        }
    }

    /// A refusal of the list of places says which of its rules the envelope breaks.
    #[test]
    fn a_refusal_of_the_places_says_why() {
        let refused = |pairs: &[(&str, &str)]| check_values(pairs.iter().copied()).unwrap_err();
        let place = "a=10.0.0.7:1";
        let beside = refused(&[(CONNECTOR_PLACES, place), (INSTALLATION, "aura-localnet")]);
        assert_eq!(beside.form, "beside AURA_CONNECTOR_LIST");
        // The form of the list comes before the list of connections it stands beside.
        let broken = refused(&[(CONNECTOR_PLACES, "b=10.0.0.7:1,a=10.0.0.7:2")]);
        assert_eq!(
            (broken.name.as_str(), broken.form.as_str()),
            (
                CONNECTOR_PLACES,
                "the one form of a list of at least one place"
            )
        );
        let elsewhere = refused(&[
            (CONNECTOR_PLACES, place),
            (INSTALLATION, "akashnet-2"),
            (CONNECTOR_LIST, LIST),
        ]);
        assert_eq!(
            elsewhere.to_string(),
            "AURA_CONNECTOR_PLACES is \"a=10.0.0.7:1\", not a list of places of the aura \"akashnet-2\": \"a=10.0.0.7:1\" names an address where no place of this aura stands"
        );
        for (size, long) in [(MOST_PLACES_BYTES, false), (MOST_PLACES_BYTES + 1, true)] {
            let form = refused(&[(CONNECTOR_PLACES, &"a".repeat(size))]).form;
            let limit = "a value of 1 to 4096 bytes without NUL or $, ";
            assert_eq!(form.starts_with(limit), long, "{size}: {form}");
            assert!(form.ends_with("the one form of a list of at least one place"));
        }
    }

    /// The envelope x writes has every value in its one form, and the service of the guard is the
    /// one of its proto.
    #[test]
    fn the_envelope_of_x_is_in_its_one_form() {
        let mut envelope = envelope().environment();
        let addresses = attributes();
        envelope.extend(
            ENDPOINTS.map(|(name, attribute)| (name.to_owned(), addresses[attribute].clone())),
        );
        envelope.extend(CONSTANTS.map(|(name, value)| (name.to_owned(), value.to_owned())));
        assert_eq!(
            check_values(
                envelope
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str()))
            ),
            Ok(())
        );
        assert_eq!(
            GUARD_SERVICE,
            crate::proto::aura::guard::v1::GUARD_SERVICE_NAME
        );
        let refusal = check_values([("AURA_GUARD_MAX_CALLS", "+5")]).unwrap_err();
        assert_eq!(
            refusal.to_string(),
            "AURA_GUARD_MAX_CALLS is \"+5\", not a decimal number from 1 to 8191 without a sign or a leading zero"
        );
    }

    /// The names the guard, the operator and the provider agree on: x writes every one the guard
    /// needs into the manifest or takes it from the provider, and writes no other.
    #[test]
    fn the_names_are_the_ones_of_the_guard() {
        let file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/cell/guard-environment.json"
        );
        let agreed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
        let names = |field: &str| -> BTreeSet<String> {
            let names = agreed[field].as_array().unwrap().iter();
            names
                .map(|name| name.as_str().unwrap().to_owned())
                .collect()
        };

        let written: BTreeSet<String> = envelope()
            .environment()
            .into_iter()
            .map(|(name, _)| name)
            .chain(ENDPOINTS.map(|(name, _)| name.to_owned()))
            .collect();
        assert!(written.is_subset(&names("envelope")), "{written:?}");
        assert_eq!(written, names("required"));

        let endpoints = ENDPOINTS
            .map(|(name, attribute)| serde_json::json!({ "name": name, "attribute": attribute }));
        assert_eq!(agreed["endpoints"], serde_json::json!(endpoints));
        assert_eq!(agreed["workload"], WORKLOAD_DIGEST);
        assert_eq!(names("envelope"), NAMES.map(str::to_owned).into());
        assert!(NAMES.is_sorted());
        assert!(!is_tenant_name(AURA_ATTRIBUTE) && !is_tenant_name("AURA_GUARD_AURA"));
        assert!(is_tenant_name(WORKLOAD_DIGEST) && is_tenant_name("AURA_GUARD_MAX_CALLS"));
        let endpoints: BTreeSet<String> = ENDPOINTS
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect();
        let tenant: BTreeSet<String> = TENANT_REQUIRED.map(str::to_owned).into();
        assert_eq!(tenant, &names("required") - &endpoints);
        assert!(TENANT_REQUIRED.is_sorted());
        assert!(names("envelope").iter().all(|name| is_envelope_name(name)));
        assert!(names("addresses").contains(UPSTREAM));

        let set: BTreeMap<&str, &str> = ["operator", "cell"]
            .iter()
            .flat_map(|who| agreed[who].as_object().unwrap())
            .map(|(name, value)| (name.as_str(), value.as_str().unwrap()))
            .collect();
        assert_eq!(set, BTreeMap::from(CONSTANTS));
    }

    #[test]
    fn a_provider_without_an_endpoint_is_refused() {
        for name in [AURA_ATTRIBUTE, AURA_RPC_ATTRIBUTE, CHAIN_ATTRIBUTE] {
            let mut missing = attributes();
            missing.remove(name);
            assert_eq!(Endpoints::of(&missing), Err(NotAnEndpoint(name)));
            missing.insert(name.to_owned(), "node:9090".to_owned());
            assert_eq!(Endpoints::of(&missing), Err(NotAnEndpoint(name)));
        }
    }

    /// A pod reaches no node at an address of its own host or of its link, and the provider refuses
    /// such a cell after the lease.
    #[test]
    fn an_address_no_pod_finds_a_node_at_is_refused() {
        let at = |name: &str, address: &str| {
            let mut attributes = attributes();
            attributes.insert(name.to_owned(), address.to_owned());
            Endpoints::of(&attributes)
        };
        for good in ["10.0.0.1:1", "192.168.65.2:9090", "[fd00::1]:9090"] {
            assert!(at(AURA_ATTRIBUTE, good).is_ok(), "{good}");
        }
        for bad in [
            "127.0.0.1:9090",
            "127.9.9.9:9090",
            "169.254.0.1:9090",
            "0.0.0.0:9090",
            "224.0.0.1:9090",
            "[::1]:9090",
            "[fe80::1]:9090",
            "[::]:9090",
            "[ff02::1]:9090",
        ] {
            assert!(address::socket(bad).is_some(), "{bad}");
            for name in [AURA_ATTRIBUTE, AURA_RPC_ATTRIBUTE, CHAIN_ATTRIBUTE] {
                assert_eq!(at(name, bad), Err(NotAnEndpoint(name)), "{bad}");
            }
        }
    }
}
