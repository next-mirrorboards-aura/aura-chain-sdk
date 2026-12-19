//! Polityka akcji po sprawdzeniu kształtu: jedyna postać, którą ocenia silnik. Dekoder czyta
//! bajty `aura.policy.v1.ActionPolicy` w granicach z komentarzy proto i odrzuca każdą politykę
//! spoza nich; odrzucona polityka oznacza odmowę (FW-256). Przyjmuje tylko kodowanie kanoniczne,
//! więc jedne bajty mają jedno znaczenie i jedną treść w każdej implementacji.

use std::collections::BTreeSet;

use buffa::{DecodeError, DecodeOptions, EnumValue, Message};

use crate::proto::aura::policy::v1 as pb;
use pb::__buffa::oneof::rule::Who as PbWho;
use pb::__buffa::oneof::what::{Call as PbCall, Subscribe as PbSubscribe};

/// Najdłuższa zakodowana polityka w bajtach; dłuższej dekoder nie czyta.
pub const MAX_POLICY_BYTES: usize = 65536;
/// Najwięcej reguł w polityce.
pub const MAX_RULES: usize = 64;
/// Najwięcej wpisów w jednej liście reguły (tożsamości, przestrzenie, role, metody, zdarzenia).
pub const MAX_ENTRIES: usize = 256;
/// Najdłuższa nazwa metody albo zdarzenia w bajtach.
pub const MAX_NAME_BYTES: usize = 256;
/// Najdłuższa rola.
pub const MAX_ROLE_LENGTH: usize = 32;
/// Rola wbudowana kitu: każdy dzwoniący. W polityce wyraża ją tylko podmiot `Anyone`.
pub const ANYONE_ROLE: &str = "anyone";

/// Głębokość schematu: `ActionPolicy` → `Rule` → `What` → `Methods`. Głębiej schodzą tylko
/// zagnieżdżone grupy w polach nieznanych, a te dekoder odrzuca, zanim w nie zejdzie; wyższa
/// granica niczego by więc nie zmieniła, a niższa odrzuca poprawne polityki.
const RECURSION_LIMIT: u32 = 3;
/// Pamięć elementów list, jaką może zająć dekodowanie. Element zajmuje na wejściu co najmniej
/// 2 bajty (tag i długość), a w pamięci najwyżej 112 (`Rule`; rola, metoda i zdarzenie po 24),
/// więc 65536 bajtów to najwyżej 32768 elementów × 112 B ≈ 3,5 MiB. Granica 4 MiB leży nad tym:
/// żadne wejście w granicy rozmiaru jej nie przekracza, `memory` nie zachodzi, a dekoder Go
/// (który go nie zna) daje na każdym wejściu ten sam kod (FW-71). Zostaje jako zabezpieczenie,
/// gdyby zmieniły się typy. Pól nieznanych dekoder nie przechowuje wcale.
const ELEMENT_MEMORY_LIMIT: usize = 4 << 20;

/// Polityka akcji z kształtem w granicach formatu `v1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    id: u64,
    owner: u64,
    version: u64,
    rules: Vec<Rule>,
}

/// Reguła polityki: skutek, podmiot i czynności (FW-250).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    effect: Effect,
    who: Who,
    what: What,
}

/// Skutek reguły.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Effect {
    /// Zgoda.
    Allow,
    /// Zakaz; wygrywa z każdą zgodą (FW-252).
    Deny,
}

/// Podmiot reguły: dokładnie jeden rodzaj.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Who {
    /// Tożsamości wskazane numerami.
    Identities(BTreeSet<u64>),
    /// Przestrzenie: numery tożsamości najwyższego poziomu (FW-258).
    Namespaces(BTreeSet<u64>),
    /// Uczestnicy obiektów usługi w danych rolach (FW-104).
    Participants(BTreeSet<String>),
    /// Każdy dzwoniący, którego wpuściło sprawdzenie podpisu i delegacji.
    Anyone,
}

/// Czynności reguły; co najmniej jedna.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct What {
    wake: bool,
    call: Option<Scope>,
    subscribe: Option<Scope>,
}

/// Zakres akcji albo zdarzeń.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Wszystkie akcje albo zdarzenia usługi.
    All,
    /// Wybrane, pełnymi nazwami.
    Names(BTreeSet<String>),
}

/// Powód, dla którego polityka jest nieczytelna. Kod (`code`) jest wspólny z wektorami
/// i implementacją Go, poza `memory`, które zna tylko ten dekoder. Komunikat nie niesie treści
/// polityki, która jest zapieczętowana (FW-255): tylko numer reguły.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// Zakodowana polityka ma więcej niż [`MAX_POLICY_BYTES`] bajtów.
    #[error("the policy is larger than {MAX_POLICY_BYTES} bytes")]
    TooLarge,
    /// Listy polityki zajęłyby więcej pamięci niż listy każdego wejścia w granicy rozmiaru: nie
    /// zachodzi, dopóki typy elementów nie urosną (zabezpieczenie, `ELEMENT_MEMORY_LIMIT`).
    #[error("the lists of the policy take more memory than those of any policy within the bounds")]
    Memory,
    /// Bajty nie są wiadomością `ActionPolicy`.
    #[error("the policy is not an aura.policy.v1.ActionPolicy: {0}")]
    Malformed(DecodeError),
    /// Polityka ma pole, którego format `v1` nie zna.
    #[error("the policy has a field unknown to aura.policy.v1")]
    UnknownField,
    /// Bajty nie są kanonicznym kodowaniem polityki: pola poza kolejnością numerów, powtórzone,
    /// wartości domyślne zapisane wprost, liczby w dłuższym zapisie niż trzeba.
    #[error("the policy is not encoded canonically")]
    NonCanonical,
    /// Numer polityki, właściciel albo wersja to zero.
    #[error("the {0} of the policy is zero")]
    Zero(&'static str),
    /// Polityka nie ma reguł albo ma ich więcej niż [`MAX_RULES`].
    #[error("the policy does not have 1 to {MAX_RULES} rules")]
    RuleCount,
    /// Reguła nie ma skutku albo ma skutek spoza formatu.
    #[error("rule {0} has no effect of aura.policy.v1")]
    Effect(usize),
    /// Reguła nie ma podmiotu.
    #[error("rule {0} has no subject")]
    NoSubject(usize),
    /// Lista reguły jest pusta albo ma więcej niż [`MAX_ENTRIES`] wpisów.
    #[error("a list of rule {0} does not have 1 to {MAX_ENTRIES} entries")]
    EntryCount(usize),
    /// Lista tożsamości albo przestrzeni ma numer zero.
    #[error("rule {0} names the identity zero")]
    ZeroIdentity(usize),
    /// Lista reguły ma wpis dwa razy.
    #[error("a list of rule {0} has a duplicate")]
    Duplicate(usize),
    /// Rola nie ma składni roli albo jest rolą wbudowaną `anyone` (FW-277).
    #[error("rule {0} has a role that is not a role of an object")]
    Role(usize),
    /// Nazwa metody nie jest ścieżką gRPC `/pakiet.Usługa/Metoda` (FW-277).
    #[error("rule {0} has a method that is not /package.Service/Method")]
    Method(usize),
    /// Nazwa zdarzenia nie jest pełną nazwą proto `pakiet.Zdarzenie` (FW-277).
    #[error("rule {0} has an event that is not package.Event")]
    Event(usize),
    /// Reguła nie ma żadnej czynności.
    #[error("rule {0} grants or denies nothing")]
    NoAction(usize),
}

impl PolicyError {
    /// Kod błędu, ten sam w wektorach i w implementacji Go.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::Memory => "memory",
            Self::Malformed(_) => "malformed",
            Self::UnknownField => "unknown_field",
            Self::NonCanonical => "non_canonical",
            Self::Zero(_) => "zero",
            Self::RuleCount => "rule_count",
            Self::Effect(_) => "effect",
            Self::NoSubject(_) => "no_subject",
            Self::EntryCount(_) => "entry_count",
            Self::ZeroIdentity(_) => "zero_identity",
            Self::Duplicate(_) => "duplicate",
            Self::Role(_) => "role",
            Self::Method(_) => "method",
            Self::Event(_) => "event",
            Self::NoAction(_) => "no_action",
        }
    }
}

impl Policy {
    /// Czyta politykę z bajtów `aura.policy.v1.ActionPolicy` i sprawdza jej kształt.
    pub fn decode(bytes: &[u8]) -> Result<Self, PolicyError> {
        if bytes.len() > MAX_POLICY_BYTES {
            return Err(PolicyError::TooLarge);
        }

        let message = DecodeOptions::new()
            .with_recursion_limit(RECURSION_LIMIT)
            .with_element_memory_limit(ELEMENT_MEMORY_LIMIT)
            .with_unknown_field_limit(0)
            .decode_from_slice::<pb::ActionPolicy>(bytes)
            .map_err(|error| match error {
                // Pole znane z innym typem zapisu protobuf-go czyta jako pole nieznane; tak samo
                // tutaj, żeby kod błędu był wspólny z Go.
                DecodeError::UnknownFieldLimitExceeded | DecodeError::WireTypeMismatch { .. } => {
                    PolicyError::UnknownField
                }
                DecodeError::ElementMemoryLimitExceeded => PolicyError::Memory,
                error => PolicyError::Malformed(error),
            })?;

        // Kodowanie kanoniczne to zapis pól w kolejności numerów, bez powtórzeń i bez wartości
        // domyślnych, z najkrótszymi liczbami: dokładnie to, co daje zakodowanie wiadomości.
        if message.encode_to_vec() != bytes {
            return Err(PolicyError::NonCanonical);
        }

        Self::from_proto(&message)
    }

    fn from_proto(message: &pb::ActionPolicy) -> Result<Self, PolicyError> {
        if message.id == 0 {
            return Err(PolicyError::Zero("id"));
        }
        if message.owner == 0 {
            return Err(PolicyError::Zero("owner"));
        }
        if message.version == 0 {
            return Err(PolicyError::Zero("version"));
        }
        if message.rules.is_empty() || message.rules.len() > MAX_RULES {
            return Err(PolicyError::RuleCount);
        }

        let rules = message
            .rules
            .iter()
            .enumerate()
            .map(|(index, rule)| Rule::from_proto(index, rule))
            .collect::<Result<_, _>>()?;

        Ok(Self {
            id: message.id,
            owner: message.owner,
            version: message.version,
            rules,
        })
    }

    /// Numer zasobu polityki nadany przez łańcuch.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Numer tożsamości najwyższego poziomu, do której należy polityka.
    pub fn owner(&self) -> u64 {
        self.owner
    }

    /// Wersja polityki.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Reguły polityki.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }
}

impl Rule {
    fn from_proto(index: usize, rule: &pb::Rule) -> Result<Self, PolicyError> {
        let effect = match rule.effect {
            EnumValue::Known(pb::Effect::EFFECT_ALLOW) => Effect::Allow,
            EnumValue::Known(pb::Effect::EFFECT_DENY) => Effect::Deny,
            EnumValue::Known(pb::Effect::EFFECT_UNSPECIFIED) | EnumValue::Unknown(_) => {
                return Err(PolicyError::Effect(index));
            }
        };

        let who = match &rule.who {
            None => return Err(PolicyError::NoSubject(index)),
            Some(PbWho::Identities(list)) => Who::Identities(identities(index, &list.ids)?),
            Some(PbWho::Namespaces(list)) => Who::Namespaces(identities(index, &list.ids)?),
            Some(PbWho::Participants(list)) => {
                Who::Participants(names(index, &list.roles, is_role, PolicyError::Role)?)
            }
            Some(PbWho::Anyone(_)) => Who::Anyone,
        };

        // Brak pola to puste czynności, więc też `NoAction`.
        let what = What::from_proto(index, &rule.what)?;

        Ok(Self { effect, who, what })
    }

    /// Skutek reguły.
    pub fn effect(&self) -> Effect {
        self.effect
    }

    /// Podmiot reguły.
    pub fn who(&self) -> &Who {
        &self.who
    }

    /// Czynności reguły.
    pub fn what(&self) -> &What {
        &self.what
    }
}

impl What {
    fn from_proto(index: usize, what: &pb::What) -> Result<Self, PolicyError> {
        let call = match &what.call {
            None => None,
            Some(PbCall::CallAll(_)) => Some(Scope::All),
            Some(PbCall::CallMethods(methods)) => Some(Scope::Names(names(
                index,
                &methods.names,
                is_method,
                PolicyError::Method,
            )?)),
        };

        let subscribe = match &what.subscribe {
            None => None,
            Some(PbSubscribe::SubscribeAll(_)) => Some(Scope::All),
            Some(PbSubscribe::SubscribeEvents(events)) => Some(Scope::Names(names(
                index,
                &events.names,
                is_event,
                PolicyError::Event,
            )?)),
        };

        if !what.wake && call.is_none() && subscribe.is_none() {
            return Err(PolicyError::NoAction(index));
        }

        Ok(Self {
            wake: what.wake,
            call,
            subscribe,
        })
    }

    /// Czy reguła dotyczy budzenia.
    pub fn wake(&self) -> bool {
        self.wake
    }

    /// Akcje, których dotyczy reguła; `None`, gdy żadnych.
    pub fn call(&self) -> Option<&Scope> {
        self.call.as_ref()
    }

    /// Zdarzenia, których dotyczy reguła; `None`, gdy żadnych.
    pub fn subscribe(&self) -> Option<&Scope> {
        self.subscribe.as_ref()
    }
}

impl Scope {
    /// Czy zakres obejmuje nazwę `name`; porównanie bajt po bajcie.
    pub fn covers(&self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Names(names) => names.contains(name),
        }
    }
}

/// Zbiór numerów tożsamości z listy reguły `index`: od 1 do [`MAX_ENTRIES`], bez zera i bez
/// powtórzeń.
fn identities(index: usize, ids: &[u64]) -> Result<BTreeSet<u64>, PolicyError> {
    entries(index, ids.len())?;

    let mut set = BTreeSet::new();
    for &id in ids {
        if id == 0 {
            return Err(PolicyError::ZeroIdentity(index));
        }
        if !set.insert(id) {
            return Err(PolicyError::Duplicate(index));
        }
    }
    Ok(set)
}

/// Zbiór nazw z listy reguły `index`: od 1 do [`MAX_ENTRIES`], każda przechodzi `syntax` (inaczej
/// błąd `error`), bez powtórzeń.
fn names(
    index: usize,
    list: &[String],
    syntax: fn(&str) -> bool,
    error: fn(usize) -> PolicyError,
) -> Result<BTreeSet<String>, PolicyError> {
    entries(index, list.len())?;

    let mut set = BTreeSet::new();
    for name in list {
        if !syntax(name) {
            return Err(error(index));
        }
        if !set.insert(name.clone()) {
            return Err(PolicyError::Duplicate(index));
        }
    }
    Ok(set)
}

fn entries(index: usize, count: usize) -> Result<(), PolicyError> {
    if count == 0 || count > MAX_ENTRIES {
        return Err(PolicyError::EntryCount(index));
    }
    Ok(())
}

/// Rola w obiekcie (FW-277): od 1 do [`MAX_ROLE_LENGTH`] znaków a-z, 0-9 i '-', zaczyna się
/// literą, nie kończy się '-' i nie ma "--"; nie jest rolą wbudowaną `anyone`.
pub fn is_role(role: &str) -> bool {
    let bytes = role.as_bytes();
    let Some((&first, _)) = bytes.split_first() else {
        return false;
    };

    bytes.len() <= MAX_ROLE_LENGTH
        && first.is_ascii_lowercase()
        && bytes
            .iter()
            .all(|&byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !role.ends_with('-')
        && !role.contains("--")
        && role != ANYONE_ROLE
}

/// Pełna nazwa metody (FW-277): ścieżka gRPC `/pakiet.Usługa/Metoda` najwyżej [`MAX_NAME_BYTES`] bajtów,
/// gdzie usługa ma pakiet (co najmniej dwie części), a każda część to identyfikator proto.
pub fn is_method(name: &str) -> bool {
    let Some(path) = name.strip_prefix('/') else {
        return false;
    };
    let Some((service, method)) = path.split_once('/') else {
        return false;
    };

    name.len() <= MAX_NAME_BYTES && is_full_name(service) && is_identifier(method)
}

/// Pełna nazwa zdarzenia (FW-277): nazwa proto `pakiet.Zdarzenie` najwyżej [`MAX_NAME_BYTES`] bajtów.
pub fn is_event(name: &str) -> bool {
    name.len() <= MAX_NAME_BYTES && is_full_name(name)
}

/// Pełna nazwa proto: co najmniej dwa identyfikatory rozdzielone kropką.
fn is_full_name(name: &str) -> bool {
    let mut parts = 0;
    for part in name.split('.') {
        if !is_identifier(part) {
            return false;
        }
        parts += 1;
    }
    parts >= 2
}

/// Identyfikator proto: litera ASCII albo '_', potem litery, cyfry i '_'.
fn is_identifier(part: &str) -> bool {
    let bytes = part.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };

    (first.is_ascii_alphabetic() || first == b'_')
        && rest
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
