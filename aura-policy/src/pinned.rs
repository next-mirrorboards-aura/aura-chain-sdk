//! Polityka przypięta usłudze (KP3; FW-249, FW-256, FW-282): droga od udowodnionych bajtów aury
//! do stanu „gotowe” i ocena wywołania na nim. Jedna dla strażnika i dla `x`, który ma nią
//! sprawdzać przed zapisem wpisu zasobu, czy strażnik usługi wpuści właściciela: obie strony
//! oceniają te same fakty tymi samymi krokami, więc nie dochodzą do różnych odpowiedzi.
//!
//! Kroki nie mają wejścia ani wyjścia: wołający daje bajty, które dowiódł z jednej wysokości
//! (`None` to dowiedziony brak wpisu), a dostaje fakt. Fakt udowodniony, który nie daje polityki,
//! to [`Unready`]; błąd węzła albo dowodu nie jest faktem i zostaje u wołającego.
//!
//! Oceniający nie zna ról dzwoniącego w obiektach usługi (do KP6), więc ocenia z rolami
//! nieznanymi, dolnym oszacowaniem. Jedynym miejscem tego trybu jest `caller` w tym module: KP6
//! zmienia je jednym cięciem, a test pilnuje, że jest tu jedno takie użycie.

use std::sync::Arc;

use aura_chain_sdk::proto::aura::catalog::v1::Pin;
use sha2::{Digest, Sha256};

use crate::decide::{Act, Caller, Decision, Identity, Kind, Policies, Roles, decide};

/// Przypięta polityka usługi, przeczytana z dowodem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ready {
    /// Numer tożsamości usługi.
    pub service: u64,
    /// Licznik przypięć usługi z przypięcia.
    pub pin_sequence: u64,
    /// Numer przypiętej polityki.
    pub policy: u64,
    /// Wersja treści z głowy.
    pub version: u64,
    /// SHA-256 treści z głowy.
    pub hash: [u8; 32],
    /// Treść przeczytana silnikiem polityk.
    pub policies: Arc<Policies>,
}

/// Powód, dla którego usługa nie ma ważnej przypiętej polityki. Opisy są stałe: nie niosą
/// numerów ani treści polityki, więc mogą iść do dzwoniącego.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unready {
    /// Łańcuch Mirrorboards nie ma tożsamości usługi.
    #[error("the chain has no identity of the service")]
    ServiceUnknown,
    /// Usługa jest tożsamością najwyższego poziomu: nie ma przestrzeni, do której należałaby
    /// jej polityka (FW-282).
    #[error("the service is a top-level identity, which has no namespace to own its policy")]
    TopLevelService,
    /// Usługa nigdy nie przypięła polityki.
    #[error("the service pins no policy")]
    NotPinned,
    /// Usługa odpięła politykę: wpis przypięcia z `policy` 0 zostaje, a jego licznik przypięć
    /// i odpięć (`sequence`, od 1) to licznik odpięcia.
    #[error("the service unpinned its policy")]
    Unpinned {
        /// `sequence` wpisu przypięcia z odpięciem.
        sequence: u64,
    },
    /// Udowodnione bajty przypięcia nie są przypięciem.
    #[error("aura holds a pin of the service that does not decode")]
    UnreadablePin,
    /// Przypięcie dowiedziono z innego łańcucha Mirrorboards niż łańcuch oceniającego.
    #[error("the pin of the service was proven from another Mirrorboards chain")]
    PinOfAnotherChain,
    /// Przypięcie dowiedziono przez innego klienta mirrorlink niż klient korzenia oceniającego.
    #[error("the pin of the service was proven through another Mirrorboards client of aura")]
    PinOfAnotherClient,
    /// Przypięcie podpisał inny klucz niż bieżący klucz tożsamości usługi.
    #[error("the pin of the service was signed by another key than the key of the service")]
    PinOfAnotherKey,
    /// Aura daje przypięcie starsze niż to, które strażnik już widział (jego zapadka).
    #[error("aura gives an older pin of the service than the guard saw")]
    OlderPin,
    /// Aura daje inne przypięcie o tym samym liczniku niż to, które strażnik już widział.
    #[error("aura gives another pin of the service of the same sequence than the guard saw")]
    ConflictingPin,
    /// Aura nie ma wpisu przypiętej polityki.
    #[error("aura has no entry of the pinned policy")]
    PolicyUnknown,
    /// Udowodnione bajty głowy nie są głową.
    #[error("aura holds a head of the pinned policy that does not decode")]
    UnreadableHead,
    /// Przypięta polityka nie ma jeszcze treści (wersja 0).
    #[error("the pinned policy has no content")]
    NoContent,
    /// Właściciel przypiętej polityki nie jest przestrzenią usługi (FW-282).
    #[error("the pinned policy is not of the namespace of the service")]
    PolicyOfAnotherOwner,
    /// Aura daje wersję polityki starszą niż ta, którą strażnik już widział (FW-256).
    #[error("aura gives an older version of the pinned policy than the guard saw")]
    OlderVersion,
    /// Aura daje inną treść tej samej wersji niż ta, którą strażnik już widział.
    #[error(
        "aura gives another content of the same version of the pinned policy than the guard saw"
    )]
    ConflictingVersion,
    /// Aura dowodzi braku treści polityki, której głowa ma wersję.
    #[error("aura has no content of the pinned policy")]
    ContentMissing,
    /// Skrót treści nie jest skrótem z głowy.
    #[error("the content of the pinned policy does not have the hash of its head")]
    ContentOfAnotherHash,
    /// Treści nie da się przeczytać (FW-256).
    #[error("the content of the pinned policy does not decode")]
    UnreadableContent,
    /// Treść nazywa inny numer, właściciela albo wersję niż jej wpis.
    #[error(
        "the content of the pinned policy names another policy, owner or version than its entry"
    )]
    ContentOfAnotherEntry,
    /// Katalog aury nie ma wpisu typu usługi w wersji, którą strażnik obsługuje (FW-311).
    #[error("the catalog of aura has no entry of the type and version the guard serves")]
    NoCatalogEntry,
    /// Udowodnione bajty spod klucza wpisu katalogu nie są wpisem tego typu i tej wersji.
    #[error(
        "aura holds a catalog entry of the type and version the guard serves that does not decode"
    )]
    UnreadableCatalogEntry,
}

/// Fakty o tożsamości usługi z łańcucha, których potrzebuje ocena.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Service<'a> {
    /// Numer tożsamości.
    pub number: u64,
    /// Numer właściciela; 0 dla tożsamości najwyższego poziomu.
    pub owner: u64,
    /// Bieżący klucz tożsamości.
    pub key: &'a [u8],
}

impl Service<'_> {
    /// Przestrzeń usługi, do której musi należeć jej polityka.
    pub fn namespace(&self) -> Result<u64, Unready> {
        match self.owner {
            0 => Err(Unready::TopLevelService),
            owner => Ok(owner),
        }
    }
}

/// Wpis katalogu typu `type` w wersji `version` z udowodnionych bajtów: `None` to dowiedziony
/// brak wpisu.
pub fn read_entry(bytes: Option<&[u8]>, r#type: &str, version: u64) -> Result<(), Unready> {
    let bytes = bytes.ok_or(Unready::NoCatalogEntry)?;
    aura_chain_sdk::catalog::decode_entry(bytes, r#type, version)
        .map(drop)
        .ok_or(Unready::UnreadableCatalogEntry)
}

/// Przypięcie z udowodnionych bajtów: `None` to dowiedziony brak wpisu.
pub fn read_pin(bytes: Option<&[u8]>) -> Result<Pin, Unready> {
    let bytes = bytes.ok_or(Unready::NotPinned)?;
    let pin = aura_chain_sdk::catalog::decode_pin(bytes).ok_or(Unready::UnreadablePin)?;
    // Każde przyjęte przypięcie i odpięcie ma licznik od 1.
    if pin.sequence == 0 {
        return Err(Unready::UnreadablePin);
    }
    Ok(pin)
}

/// Numer polityki, gdy przypięcie służy usłudze `service` przez klienta `client_id` łańcucha
/// `chain_id`. Łańcuch, klient i klucz przed odpięciem: odpięcie starym kluczem mówi o innym
/// kluczu, nie o zwykłym odpięciu.
pub fn pinned_policy(
    pin: &Pin,
    service: &Service<'_>,
    chain_id: &str,
    client_id: &str,
) -> Result<u64, Unready> {
    if pin.mirrorboards_chain_id != chain_id {
        return Err(Unready::PinOfAnotherChain);
    }
    if pin.client_id != client_id {
        return Err(Unready::PinOfAnotherClient);
    }
    if pin.key != service.key {
        return Err(Unready::PinOfAnotherKey);
    }
    if pin.policy == 0 {
        return Err(Unready::Unpinned {
            sequence: pin.sequence,
        });
    }
    Ok(pin.policy)
}

/// Głowa przypiętej polityki: wersja i skrót treści.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    /// Wersja treści, od 1.
    pub version: u64,
    /// SHA-256 treści.
    pub hash: [u8; 32],
}

/// Głowa z udowodnionych bajtów, gdy polityka należy do przestrzeni `namespace` i ma treść.
pub fn read_head(bytes: Option<&[u8]>, namespace: u64) -> Result<Head, Unready> {
    let bytes = bytes.ok_or(Unready::PolicyUnknown)?;
    let head = aura_chain_sdk::policy::decode_head(bytes).ok_or(Unready::UnreadableHead)?;
    if head.version == 0 {
        return Err(Unready::NoContent);
    }
    let hash = <[u8; 32]>::try_from(head.hash.as_slice()).map_err(|_| Unready::UnreadableHead)?;
    if head.owner != namespace {
        return Err(Unready::PolicyOfAnotherOwner);
    }
    Ok(Head {
        version: head.version,
        hash,
    })
}

/// Treść polityki `policy` przestrzeni `namespace` z udowodnionych bajtów, gdy ma skrót i wersję
/// z głowy `head` i nazywa ten sam wpis.
pub fn read_content(
    bytes: Option<&[u8]>,
    policy: u64,
    namespace: u64,
    head: &Head,
) -> Result<Policies, Unready> {
    let bytes = bytes.ok_or(Unready::ContentMissing)?;
    if <[u8; 32]>::from(Sha256::digest(bytes)) != head.hash {
        return Err(Unready::ContentOfAnotherHash);
    }
    let policies = Policies::decode(&[bytes]).map_err(|_| Unready::UnreadableContent)?;
    // Jedna treść to dokładnie jedna polityka, ta z głowy.
    let named = matches!(
        policies.policies(),
        [read] if read.id() == policy && read.owner() == namespace && read.version() == head.version
    );
    if !named {
        return Err(Unready::ContentOfAnotherEntry);
    }
    Ok(policies)
}

/// Dzwoniący dla oceny: numer i właściciel z rekordu tożsamości łańcucha, rodzaj z delegacji, role
/// nieznane do KP6.
/// Fakty, których silnik nie przyjmuje (zero, sam swój właściciel), to `None`.
fn caller(number: u64, owner: u64, kind: Kind) -> Option<Caller> {
    let identity = match owner {
        0 => Identity::TopLevel(number),
        owner => Identity::Member { id: number, owner },
    };
    Caller::new(identity, Roles::Unknown, kind).ok()
}

/// Odmowa polityki: dlaczego przypięta polityka nie wpuszcza wywołania.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Denied {
    /// Ścieżka nie jest nazwą metody w składni polityk (FW-277).
    #[error("the path is not a method name of a policy")]
    Method,
    /// Łańcuch daje fakty o dzwoniącym, których silnik nie przyjmuje.
    #[error("the chain gives facts of the caller a policy cannot judge")]
    Caller,
    /// Polityka nie wpuszcza dzwoniącego do tej metody.
    #[error("the policy of the service does not let the caller call this method")]
    Policy,
}

/// Ocena wywołania metody `path` przez tożsamość `number` właściciela `owner`, z delegacją rodzaju
/// `kind`, przypiętą polityką `ready`: ścieżka bez żadnej normalizacji, ta sama, którą strażnik
/// przekazuje usłudze. To jedyne miejsce decyzji strażnika: strumień (np. `watch`) też idzie tu
/// jako `call` metody, do osobnego kroku FW-286 (zgoda także na `subscribe` zdarzeń, które metoda
/// strumienia dosyła).
pub fn admits(
    ready: &Ready,
    number: u64,
    owner: u64,
    kind: Kind,
    path: &str,
) -> Result<(), Denied> {
    let act = Act::call(path).map_err(|_| Denied::Method)?;
    let caller = caller(number, owner, kind).ok_or(Denied::Caller)?;
    match decide(&ready.policies, &caller, act) {
        Decision::Allow => Ok(()),
        Decision::Deny => Err(Denied::Policy),
    }
}
