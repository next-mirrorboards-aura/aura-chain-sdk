//! Wiązanie usługi z najmem, który ją obsługuje (FW-316): treść i podpis dla tego, kto wiąże,
//! i sprawdzone wiązanie dla tego, kto dzwoni, wysyła sekrety albo jest strażnikiem. Te same
//! reguły ma Go (`catalogv1`), a obie strony czytają wektory `testdata/catalog/binding.json`.
//!
//! Adres, najem i skrót konfiguracji strażnika wychodzą z tego modułu tylko jako [`Serving`],
//! którego nie da się zbudować bez bieżącego klucza tożsamości usługi i bez dowodu wpisu; jedyny
//! wyjątek to [`unproven`], wpis od węzła, któremu czytający ufa, tylko na localnecie (K18.6 §5).
//! Łańcuch aury nie sprawdza, czy najem jest aktywny: robi to każdy, kto czyta wiązanie.

use buffa::Message as _;
use buffa_types::google::protobuf::Any;
use mirrorboards_chain_sdk::proof::{self, InvalidProof, Proven};
use mirrorboards_chain_sdk::tx;

use crate::catalog::{self, NotAPrivateKey, ServiceProof};
use crate::cell::lease::Lease;
use crate::proto::aura::catalog::v1 as proto;

/// Przedrostek wiązań: numer usługi (u64 BE) → `Binding` (`catalogv1.BindingsPrefix`).
pub const PREFIX: u8 = 5;

/// Domena podpisu wiązania: klucz tożsamości usługi podpisuje SHA-256(domena ‖ bajty
/// `BindingContent`) (`catalogv1.BindingDomain`).
pub const DOMAIN: &str = "aura/catalog/binding/v1";

/// Kod odmowy wiązania, którego najem należy do innego konta niż wysyłające
/// (`catalogv1.ErrLeaseOwner`).
pub const LEASE_OWNER: u32 = 17;

/// Najdłuższa nazwa usługi manifestu: etykieta DNS (`catalogv1.MaxManifestServiceBytes`).
pub const MAX_MANIFEST_SERVICE_BYTES: usize = 63;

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
        let bytes = text.as_bytes();
        let holds = bytes.len() <= MAX_MANIFEST_SERVICE_BYTES
            && bytes.first().is_some_and(u8::is_ascii_lowercase)
            && bytes.last() != Some(&b'-')
            && bytes
                .iter()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'));
        if !holds {
            return Err(NotAManifestService(text.to_owned()));
        }
        Ok(Self(text.to_owned()))
    }

    /// Tekst nazwy.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Co wskazuje wiązanie: najem, usługa jego manifestu i jawna konfiguracja strażnika.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Najem, który obsługuje usługę.
    pub lease: Lease,
    /// Nazwa usługi w manifeście najmu.
    pub manifest_service: ManifestService,
    /// Skrót jawnej konfiguracji strażnika ([`crate::cell::guard_config::GuardConfig::hash`]).
    pub guard_config_hash: [u8; 32],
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
}

/// Zakodowana treść wiązania z `target`, a przy `None` odwołania, którą podpisuje klucz
/// tożsamości usługi ([`sign`]).
pub fn content(scope: Scope<'_>, target: Option<&Target>) -> Vec<u8> {
    let (lease, manifest_service, guard_config_hash) = target
        .map(|target| {
            (
                target.lease.to_string(),
                target.manifest_service.0.clone(),
                target.guard_config_hash.to_vec(),
            )
        })
        .unwrap_or_default();
    proto::BindingContent {
        aura_chain_id: scope.aura_chain_id.to_owned(),
        mirrorboards_chain_id: scope.mirrorboards_chain_id.to_owned(),
        service: scope.service,
        lease,
        manifest_service,
        guard_config_hash,
        sequence: scope.accepted,
        expires_at: scope.expires_at,
        ..Default::default()
    }
    .encode_to_vec()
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
    /// Najem; `None` odwołuje wiązanie.
    pub target: Option<Target>,
}

impl Content {
    /// Treść, z której [`content`] robi dokładnie `bytes`; `None` dla każdych innych bajtów.
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let read = proto::BindingContent::decode_from_slice(bytes).ok()?;
        let target = target(&read.lease, &read.manifest_service, &read.guard_config_hash)?;
        let read = Self {
            aura_chain_id: read.aura_chain_id,
            mirrorboards_chain_id: read.mirrorboards_chain_id,
            service: read.service,
            accepted: read.sequence,
            expires_at: read.expires_at,
            target,
        };
        let scope = Scope {
            aura_chain_id: &read.aura_chain_id,
            mirrorboards_chain_id: &read.mirrorboards_chain_id,
            service: read.service,
            accepted: read.accepted,
            expires_at: read.expires_at,
        };
        (content(scope, read.target.as_ref()) == bytes).then_some(read)
    }
}

/// Cel wiązania z jego pól: cały najem albo nic; inne pola to `None` na zewnątrz.
fn target(lease: &str, service: &str, guard_config_hash: &[u8]) -> Option<Option<Target>> {
    if lease.is_empty() {
        return (service.is_empty() && guard_config_hash.is_empty()).then_some(None);
    }
    Some(Some(Target {
        lease: Lease::parse(lease).ok()?,
        manifest_service: ManifestService::parse(service).ok()?,
        guard_config_hash: guard_config_hash.try_into().ok()?,
    }))
}

/// Podpisuje bajty treści wiązania kluczem tożsamości usługi, jak [`catalog::sign_pin`], w domenie
/// [`DOMAIN`].
pub fn sign(content: &[u8], private_key: &[u8]) -> Result<[u8; 64], NotAPrivateKey> {
    catalog::sign_content(DOMAIN, content, private_key)
}

/// Wiadomość wiązania z konta aury `signer`, właściciela najmu: treść, podpis klucza tożsamości
/// usługi i dowód jej tożsamości.
pub fn message(
    signer: &str,
    service: u64,
    content: &[u8],
    signature: &[u8; 64],
    proof: ServiceProof,
) -> Any {
    tx::message(&proto::MsgBindLeaseRequest {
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

/// Dlaczego wiązanie nie mówi, który najem obsługuje usługę.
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

/// Najem, na który wskazuje usługa: z udowodnionego wiązania podpisanego jej bieżącym kluczem. Nie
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

    /// Najem, usługa manifestu i skrót konfiguracji strażnika.
    pub fn target(&self) -> &Target {
        &self.target
    }
}

impl Binding {
    /// Liczba przyjętych wiązań i odwołań usługi: licznik następnej treści ([`Scope::accepted`]).
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Najem z wiązania; `None`, gdy usługa je odwołała. Nie mówi, że najem obsługuje usługę: to mówi
    /// dopiero [`Binding::serving`].
    pub fn target(&self) -> Option<&Target> {
        self.target.as_ref()
    }

    /// Najem, który obsługuje usługę, gdy wiązanie pochodzi z łańcucha `mirrorboards_chain_id`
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
/// go podpisały, i cały najem albo nic (`catalogv1.CheckBinding`).
fn decode(service: u64, bytes: &[u8]) -> Option<Binding> {
    let stored = proto::Binding::decode_from_slice(bytes).ok()?;
    if stored.sequence == 0
        || stored.mirrorboards_chain_id.is_empty()
        || stored.key.len() != KEY_BYTES
    {
        return None;
    }
    let target = target(
        &stored.lease,
        &stored.manifest_service,
        &stored.guard_config_hash,
    )?;
    Some(Binding {
        service,
        target,
        sequence: stored.sequence,
        mirrorboards_chain_id: stored.mirrorboards_chain_id,
        key: stored.key,
    })
}
