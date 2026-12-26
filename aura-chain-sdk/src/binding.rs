//! Wiązanie usługi z miejscem, które ją obsługuje, najmem albo miejscem u providera poza najmem
//! (FW-316): treść i podpis dla tego, kto wiąże,
//! i sprawdzone wiązanie dla tego, kto dzwoni, wysyła sekrety albo jest strażnikiem. Te same
//! reguły ma Go (`catalogv1`), a obie strony czytają wektory `testdata/catalog/binding.json`.
//!
//! Adres, najem, klucz pieczętowania i skrót konfiguracji strażnika wychodzą z tego modułu tylko jako [`Serving`],
//! którego nie da się zbudować bez bieżącego klucza tożsamości usługi i bez dowodu wpisu; jedyny
//! wyjątek to [`unproven`], wpis od węzła, któremu czytający ufa, tylko na localnecie (K18.6 §5).
//! Łańcuch aury nie sprawdza, czy najem jest aktywny: robi to każdy, kto czyta wiązanie.

use buffa::Message as _;
use buffa_types::google::protobuf::Any;
use curve25519_dalek::montgomery::MontgomeryPoint;
use curve25519_dalek::scalar::Scalar;
use mirrorboards_chain_sdk::proof::{self, InvalidProof, Proven};
use mirrorboards_chain_sdk::tx;

use crate::address::Endpoint;
use crate::catalog::{self, NotAPrivateKey, ServiceProof};
use crate::cell::lease::{Lease, check_address};
use crate::proto::aura::catalog::v1 as proto;

/// Przedrostek wiązań: numer usługi (u64 BE) → `Binding` (`catalogv1.BindingsPrefix`).
pub const PREFIX: u8 = 5;

/// Domena podpisu wiązania: klucz tożsamości usługi podpisuje SHA-256(domena ‖ bajty
/// `BindingContent`) (`catalogv1.BindingDomain`).
pub const DOMAIN: &str = "aura/catalog/binding/v2";

/// Kod odmowy wiązania, którego najem albo miejsce należy do innego konta niż wysyłające
/// (`catalogv1.ErrBindingAccount`).
pub const BINDING_ACCOUNT: u32 = 17;

/// Najdłuższa nazwa usługi manifestu: etykieta DNS (`catalogv1.MaxManifestServiceBytes`).
pub const MAX_MANIFEST_SERVICE_BYTES: usize = 63;

/// Najdłuższa nazwa miejsca: etykieta DNS krótsza niż etykieta hosta najmu, więc host miejsca nigdy
/// nie jest hostem najmu i mieści się przed każdą domeną wejścia (`catalogv1.MaxPlaceNameBytes`).
pub const MAX_PLACE_NAME_BYTES: usize = 51;

/// Długość klucza publicznego tożsamości: secp256k1 w postaci skompresowanej.
const KEY_BYTES: usize = 33;

/// Nazwa usługi w manifeście najmu: litera a–z, potem a–z, 0–9 i `-`, bez `-` na końcu. Provider
/// wylicza z niej host wejścia, więc inny tekst nie przechodzi ani do podpisu, ani z łańcucha.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestService(String);

/// Tekst, który nie jest nazwą usługi manifestu.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a name of a manifest service")]
pub struct NotAManifestService(String);

impl ManifestService {
    /// Nazwa z tekstu `text` (`catalogv1.CheckBinding`).
    pub fn parse(text: &str) -> Result<Self, NotAManifestService> {
        if !is_label(text, MAX_MANIFEST_SERVICE_BYTES) {
            return Err(NotAManifestService(text.to_owned()));
        }
        Ok(Self(text.to_owned()))
    }

    /// Tekst nazwy.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Czy `text` to etykieta DNS, która zaczyna się od litery, najwyżej `most` bajtów.
fn is_label(text: &str, most: usize) -> bool {
    let bytes = text.as_bytes();
    bytes.len() <= most
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes.last() != Some(&b'-')
        && bytes
            .iter()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// Czy `text` to nazwa miejsca u providera ([`Place::name`]).
pub(crate) fn is_place_name(text: &str) -> bool {
    is_label(text, MAX_PLACE_NAME_BYTES)
}

/// Miejsce, w którym provider prowadzi wspólną usługę poza najmem: jego konto i nazwa, którą sam
/// nadał (`catalogv1.Place`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    provider: String,
    name: String,
}

/// Tekst, który nie jest miejscem wspólnej usługi.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a place of a shared service: provider/name")]
pub struct NotAPlace(String);

impl Place {
    /// Miejsce z tekstu `provider/nazwa`, tylko w jedynej formie (`catalogv1.ParsePlace`): kanoniczny
    /// adres konta aury i etykieta DNS, która zaczyna się od litery.
    pub fn parse(text: &str) -> Result<Self, NotAPlace> {
        text.split_once('/')
            .filter(|(provider, name)| check_address(provider).is_ok() && is_place_name(name))
            .map(|(provider, name)| Self {
                provider: provider.to_owned(),
                name: name.to_owned(),
            })
            .ok_or_else(|| NotAPlace(text.to_owned()))
    }

    /// Konto providera.
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// Nazwa miejsca u tego providera.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Miejsce w jedynej formie, którą czyta [`Place::parse`].
impl std::fmt::Display for Place {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}/{}", self.provider, self.name)
    }
}

/// Klucz publiczny X25519, do którego pieczętuje się koperty dla usługi kluczy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealingKey([u8; 32]);

/// Bajty, które nie są kluczem pieczętowania.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not an X25519 key to seal to")]
pub struct NotASealingKey;

impl SealingKey {
    /// Klucz z 32 bajtów współrzędnej u (`catalogv1.CheckSealingKey`): w jedynym zapisie, czyli
    /// mniejszej od 2^255 − 19 i bez najwyższego bitu, i nie punkt małego rzędu, z którym wspólny
    /// sekret jest zerem, więc kopertę otworzyłby każdy.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NotASealingKey> {
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| NotASealingKey)?;
        let point = MontgomeryPoint(bytes);
        // Mnożenie przez 8 zeruje dokładnie punkty małego rzędu krzywej i jej skręcenia: ich rzędy to
        // 1, 2, 4 i 8.
        let small = (point * Scalar::from(8u8)).0 == [0; 32];
        if small || !is_reduced(&bytes) {
            return Err(NotASealingKey);
        }
        Ok(Self(bytes))
    }

    /// Bajty klucza.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

/// Czy `bytes` (little-endian) to liczba mniejsza od 2^255 − 19: bajty 0xed, 30 razy 0xff i 0x7f.
fn is_reduced(bytes: &[u8; 32]) -> bool {
    let mut prime = [0xff; 32];
    (prime[0], prime[31]) = (0xed, 0x7f);
    bytes.iter().rev().lt(prime.iter().rev())
}

/// Co wskazuje wiązanie: gdzie działa usługa i jaką jawną konfigurację ma jej strażnik.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Najem albo miejsce poza najmem.
    pub at: At,
    /// Skrót jawnej konfiguracji strażnika ([`crate::cell::guard_config::GuardConfig::hash`]).
    pub guard_config_hash: [u8; 32],
}

/// Gdzie działa usługa. Dwa warianty, a nie dwa pola: nikt nie przeczyta miejsca jako najmu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum At {
    /// Usługa w komórce na najmie.
    Lease(Leased),
    /// Wspólna usługa u providera poza najmem.
    Place(Placed),
}

/// Usługa na najmie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leased {
    /// Najem, który obsługuje usługę.
    pub lease: Lease,
    /// Nazwa usługi w manifeście najmu.
    pub manifest_service: ManifestService,
}

/// Wspólna usługa poza najmem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// Miejsce u providera.
    pub place: Place,
    /// Adres strażnika usługi. Łańcuch nie sprawdza jego zasięgu: dzwoniący bierze host tylko przez
    /// [`crate::address::dial`].
    pub address: Endpoint,
    /// Klucz pieczętowania; ma go tylko usługa kluczy.
    pub sealing_key: Option<SealingKey>,
}

impl At {
    /// Usługa na najmie; `None`, gdy działa w miejscu poza najmem.
    pub fn leased(&self) -> Option<&Leased> {
        match self {
            Self::Lease(leased) => Some(leased),
            Self::Place(_) => None,
        }
    }

    /// Wspólna usługa poza najmem; `None`, gdy działa na najmie.
    pub fn placed(&self) -> Option<&Placed> {
        match self {
            Self::Lease(_) => None,
            Self::Place(placed) => Some(placed),
        }
    }

    /// Konto aury, które wnosi wiązanie z tym miejscem (`catalogv1.At.Account`): właściciel najmu
    /// albo provider miejsca.
    pub fn account(&self) -> &str {
        match self {
            Self::Lease(leased) => leased.lease.owner(),
            Self::Place(placed) => placed.place.provider(),
        }
    }
}

/// Sieć i usługa, dla której podpisuje się wiązanie, z licznikiem i terminem.
#[derive(Debug, Clone, Copy)]
pub struct Scope<'a> {
    /// Chain-id aury.
    pub aura_chain_id: &'a str,
    /// Chain-id Mirrorboards przypiętego w mirrorlink aury.
    pub mirrorboards_chain_id: &'a str,
    /// Numer tożsamości usługi.
    pub service: u64,
    /// Licznik zapisanego wiązania usługi ([`Binding::sequence`]; 0, gdy go nie ma).
    pub accepted: u64,
    /// Czas bloku aury w sekundach od epoki Unix, po którym podpis nie przechodzi.
    pub expires_at: u64,
    /// Konto aury (bech32), które jedynie może wysłać treść: łańcuch przyjmuje ją tylko od niego.
    pub sender: &'a str,
}

/// Zakodowana treść wiązania z `target`, a przy `None` odwołania, którą podpisuje klucz
/// tożsamości usługi ([`sign`]).
pub fn content(scope: Scope<'_>, target: Option<&Target>) -> Vec<u8> {
    let mut content = proto::BindingContent {
        aura_chain_id: scope.aura_chain_id.to_owned(),
        mirrorboards_chain_id: scope.mirrorboards_chain_id.to_owned(),
        service: scope.service,
        sequence: scope.accepted,
        expires_at: scope.expires_at,
        sender: scope.sender.to_owned(),
        ..Default::default()
    };
    if let Some(target) = target {
        content.guard_config_hash = target.guard_config_hash.to_vec();
        match &target.at {
            At::Lease(leased) => {
                content.lease = leased.lease.to_string();
                content.manifest_service = leased.manifest_service.0.clone();
            }
            At::Place(placed) => {
                content.place = placed.place.to_string();
                content.address = placed.address.to_string();
                content.sealing_key = placed
                    .sealing_key
                    .map(|key| key.to_bytes().to_vec())
                    .unwrap_or_default();
            }
        }
    }
    content.encode_to_vec()
}

/// Treść wiązania przeczytana z podpisywanych bajtów.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    /// Chain-id aury, dla której jest wiązanie.
    pub aura_chain_id: String,
    /// Chain-id łańcucha Mirrorboards usługi.
    pub mirrorboards_chain_id: String,
    /// Numer usługi.
    pub service: u64,
    /// Licznik wiązań, na którym stoi treść.
    pub accepted: u64,
    /// Koniec ważności podpisu w sekundach Unix.
    pub expires_at: u64,
    /// Konto aury, które jedynie może wysłać treść.
    pub sender: String,
    /// Gdzie działa usługa; `None` odwołuje wiązanie.
    pub target: Option<Target>,
}

impl Content {
    /// Treść, z której [`content`] robi dokładnie `bytes`; `None` dla każdych innych bajtów.
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let read = proto::BindingContent::decode_from_slice(bytes).ok()?;
        let target = target(Fields {
            lease: &read.lease,
            manifest_service: &read.manifest_service,
            place: &read.place,
            address: &read.address,
            sealing_key: &read.sealing_key,
            guard_config_hash: &read.guard_config_hash,
        })?;
        let read = Self {
            aura_chain_id: read.aura_chain_id,
            mirrorboards_chain_id: read.mirrorboards_chain_id,
            service: read.service,
            accepted: read.sequence,
            expires_at: read.expires_at,
            sender: read.sender,
            target,
        };
        let scope = Scope {
            aura_chain_id: &read.aura_chain_id,
            mirrorboards_chain_id: &read.mirrorboards_chain_id,
            service: read.service,
            accepted: read.accepted,
            expires_at: read.expires_at,
            sender: &read.sender,
        };
        (content(scope, read.target.as_ref()) == bytes).then_some(read)
    }
}

/// Pola wiązania, które mówią, gdzie działa usługa: te same w treści i w stanie.
struct Fields<'a> {
    lease: &'a str,
    manifest_service: &'a str,
    place: &'a str,
    address: &'a str,
    sealing_key: &'a [u8],
    guard_config_hash: &'a [u8],
}

/// Cel wiązania z jego pól (`catalogv1.CheckBinding`): cały najem, całe miejsce albo nic; inne pola to
/// `None` na zewnątrz.
fn target(fields: Fields<'_>) -> Option<Option<Target>> {
    let at = match fields {
        Fields {
            lease: "",
            manifest_service: "",
            place: "",
            address: "",
            sealing_key: [],
            guard_config_hash: [],
        } => return Some(None),
        Fields {
            lease,
            manifest_service,
            place: "",
            address: "",
            sealing_key: [],
            ..
        } => At::Lease(Leased {
            lease: Lease::parse(lease).ok()?,
            manifest_service: ManifestService::parse(manifest_service).ok()?,
        }),
        Fields {
            lease: "",
            manifest_service: "",
            place,
            address,
            sealing_key,
            ..
        } => At::Place(Placed {
            place: Place::parse(place).ok()?,
            address: Endpoint::parse(address).ok()?,
            sealing_key: match sealing_key {
                [] => None,
                key => Some(SealingKey::from_bytes(key).ok()?),
            },
        }),
        _ => return None,
    };
    Some(Some(Target {
        at,
        guard_config_hash: fields.guard_config_hash.try_into().ok()?,
    }))
}

/// Podpisuje bajty treści wiązania kluczem tożsamości usługi, jak [`catalog::sign_pin`], w domenie
/// [`DOMAIN`].
pub fn sign(content: &[u8], private_key: &[u8]) -> Result<[u8; 64], NotAPrivateKey> {
    catalog::sign_content(DOMAIN, content, private_key)
}

/// Wiadomość wiązania z konta aury `signer`, właściciela najmu albo providera miejsca: treść, podpis klucza tożsamości
/// usługi i dowód jej tożsamości.
pub fn message(
    signer: &str,
    service: u64,
    content: &[u8],
    signature: &[u8; 64],
    proof: ServiceProof,
) -> Any {
    tx::message(&proto::MsgBindServiceRequest {
        signer: signer.to_owned(),
        service,
        content: content.to_vec(),
        signature: signature.to_vec(),
        identity: proof.proven.value,
        identity_height: proof.identity_height,
        proof: catalog::proof_ops(proof.proven.ops),
        ..Default::default()
    })
}

/// Surowy klucz wiązania usługi `service` w magazynie [`catalog::STORE_KEY`]: przedrostek i numer
/// u64 BE (`catalogv1.BindingKey`).
pub fn key(service: u64) -> [u8; 9] {
    catalog::service_key(PREFIX, service)
}

/// Wiązania nie da się przeczytać z dowodem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BindingError {
    /// Dowód nie dowodzi wiązania (ani jego braku) względem AppHash.
    #[error(transparent)]
    Proof(#[from] InvalidProof),
    /// Udowodnione bajty nie są wiązaniem, jakie zapisuje łańcuch.
    #[error("a proven binding that does not decode")]
    Undecodable,
}

/// Wiązanie usługi z udowodnionego wpisu. Mówi, co zapisał łańcuch; czy obsługuje usługę teraz,
/// rozstrzyga [`Binding::serving`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    service: u64,
    target: Option<Target>,
    sequence: u64,
    mirrorboards_chain_id: String,
    key: Vec<u8>,
}

/// Dlaczego wiązanie nie mówi, gdzie działa usługa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotServing {
    /// Wiązanie jest odwołane.
    #[error("the binding of the service is revoked")]
    Revoked,
    /// Tożsamość usługi udowodniono na innym łańcuchu Mirrorboards.
    #[error("the binding of the service comes from another Mirrorboards chain")]
    AnotherChain,
    /// Wiązanie podpisał inny klucz niż bieżący klucz tożsamości usługi.
    #[error("the binding of the service is signed by another key than its identity has now")]
    AnotherKey,
}

/// Miejsce, na które wskazuje usługa: z udowodnionego wiązania podpisanego jej bieżącym kluczem. Nie
/// da się go zbudować inaczej niż przez [`Binding::serving`]. Nie mówi, że najem jest aktywny:
/// zanim wołający wyśle tam wywołanie albo sekret, dowodzi też stanu najmu na rynku aury.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Serving {
    service: u64,
    sequence: u64,
    target: Target,
}

impl Serving {
    /// Numer tożsamości usługi.
    pub fn service(&self) -> u64 {
        self.service
    }

    /// Licznik wiązania: czytający, który widział wyższy, ma przed sobą cofnięty stan.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Najem albo miejsce i skrót konfiguracji strażnika.
    pub fn target(&self) -> &Target {
        &self.target
    }
}

impl Binding {
    /// Liczba przyjętych wiązań i odwołań usługi: licznik następnej treści ([`Scope::accepted`]).
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Cel wiązania; `None`, gdy usługa je odwołała. Nie mówi, że usługa tam działa: to mówi
    /// dopiero [`Binding::serving`].
    pub fn target(&self) -> Option<&Target> {
        self.target.as_ref()
    }

    /// Miejsce, w którym działa usługa, gdy wiązanie pochodzi z łańcucha `mirrorboards_chain_id`
    /// i podpisał je `identity_key`, bieżący klucz tożsamości usługi z najnowszego zaufanego stanu
    /// Mirrorboards; świeżość tego stanu to sprawa wołającego. Klienta IBC z wpisu nie trzeba
    /// porównywać (inaczej niż przy przypięciu): klient innego łańcucha mógłby podstawić tylko
    /// klucz i właściciela tożsamości, obcy klucz odpada tutaj, a właściciela wiązanie nie używa.
    /// Łańcuch i klucz przed odwołaniem: odwołanie starym kluczem mówi o innym
    /// kluczu, nie o zwykłym odwołaniu.
    pub fn serving(
        &self,
        mirrorboards_chain_id: &str,
        identity_key: &[u8],
    ) -> Result<Serving, NotServing> {
        if self.mirrorboards_chain_id != mirrorboards_chain_id {
            return Err(NotServing::AnotherChain);
        }
        if self.key != identity_key {
            return Err(NotServing::AnotherKey);
        }
        let target = self.target.clone().ok_or(NotServing::Revoked)?;
        Ok(Serving {
            service: self.service,
            sequence: self.sequence,
            target,
        })
    }
}

/// Wiązanie usługi `service` z wpisu `proven` (zapytanie o [`key`] magazynu
/// [`catalog::STORE_KEY`] na wysokości h−1), sprawdzone AppHashem `app_hash` zaufanego nagłówka h:
/// `None`, gdy dowód dowodzi, że usługi nigdy nie wiązano. Liczy skróty dowodu: wołający spoza
/// wątków asynchronicznych.
pub fn proven(
    app_hash: &[u8],
    service: u64,
    proven: &Proven,
) -> Result<Option<Binding>, BindingError> {
    let key = key(service);
    if proven.value.is_empty() {
        proof::verify_non_membership(app_hash, catalog::STORE_KEY, &proven.ops, &key)?;
        return Ok(None);
    }
    proof::verify_membership(
        app_hash,
        catalog::STORE_KEY,
        &proven.ops,
        &key,
        &proven.value,
    )?;
    decode(service, &proven.value)
        .map(Some)
        .ok_or(BindingError::Undecodable)
}

/// Wiązanie usługi `service` z bajtów jej wpisu `entry` bez dowodu, tak jak podał je węzeł: tylko
/// dla czytającego, który ufa swojemu węzłowi aury, czyli nadawcy sekretów na localnecie (K18.6 §5).
/// Poza localnetem wiązanie przychodzi tylko z dowodem ([`proven`]). `None`, gdy bajty nie są
/// wiązaniem, jakie zapisuje łańcuch.
pub fn unproven(service: u64, entry: &[u8]) -> Option<Binding> {
    decode(service, entry)
}

/// Wiązanie z bajtów wpisu, w kształcie, jaki zapisuje łańcuch: licznik od 1, łańcuch i klucz, które
/// go podpisały, i cel według [`target`].
fn decode(service: u64, bytes: &[u8]) -> Option<Binding> {
    let stored = proto::Binding::decode_from_slice(bytes).ok()?;
    if stored.sequence == 0
        || stored.mirrorboards_chain_id.is_empty()
        || stored.key.len() != KEY_BYTES
    {
        return None;
    }
    let target = target(Fields {
        lease: &stored.lease,
        manifest_service: &stored.manifest_service,
        place: &stored.place,
        address: &stored.address,
        sealing_key: &stored.sealing_key,
        guard_config_hash: &stored.guard_config_hash,
    })?;
    Some(Binding {
        service,
        target,
        sequence: stored.sequence,
        mirrorboards_chain_id: stored.mirrorboards_chain_id,
        key: stored.key,
    })
}
