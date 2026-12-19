//! Polityka akcji po sprawdzeniu kształtu: jedyna postać, którą ocenia silnik. Dekoder czyta
//! bajty `aura.policy.v1.ActionPolicy` w granicach z komentarzy proto i odrzuca każdą politykę
//! spoza nich; odrzucona polityka oznacza odmowę (FW-256).

use std::collections::BTreeSet;

use buffa::{DecodeError, DecodeOptions, EnumValue};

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
/// zagnieżdżone grupy w polach nieznanych, a te dekoder odrzuca.
const RECURSION_LIMIT: u32 = 3;
/// Pamięć elementów list, jaką może zająć dekodowanie. Polityka w granicach kształtu zajmuje
/// najwyżej ok. 0,6 MiB (64 KiB samych nazw jednobajtowych); więcej zajmuje tylko polityka,
/// która i tak nie przejdzie granic.
const ELEMENT_MEMORY_LIMIT: usize = 1 << 20;

/// Polityka akcji z kształtem w granicach formatu `v1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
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
/// i implementacją Go.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// Zakodowana polityka ma więcej niż [`MAX_POLICY_BYTES`] bajtów albo jej listy zajęłyby
    /// więcej pamięci niż polityka w granicach.
    #[error("the policy is larger than {MAX_POLICY_BYTES} bytes")]
    TooLarge,
    /// Bajty nie są wiadomością `ActionPolicy`.
    #[error("the policy is not an aura.policy.v1.ActionPolicy: {0}")]
    Malformed(DecodeError),
    /// Polityka ma pole, którego format `v1` nie zna.
    #[error("the policy has a field unknown to aura.policy.v1")]
    UnknownField,
    /// Właściciel albo wersja to zero.
    #[error("the {0} of the policy is zero")]
    Zero(&'static str),
    /// Polityka nie ma reguł albo ma ich więcej niż [`MAX_RULES`].
    #[error("the policy has {0} rules, not 1 to {MAX_RULES}")]
    RuleCount(usize),
    /// Reguła nie ma skutku albo ma skutek spoza formatu.
    #[error("rule {0} has no effect of aura.policy.v1")]
    Effect(usize),
    /// Reguła nie ma podmiotu.
    #[error("rule {0} has no subject")]
    NoSubject(usize),
    /// Lista reguły jest pusta albo ma więcej niż [`MAX_ENTRIES`] wpisów.
    #[error("a list of rule {0} has {1} entries, not 1 to {MAX_ENTRIES}")]
    EntryCount(usize, usize),
    /// Lista tożsamości albo przestrzeni ma numer zero.
    #[error("rule {0} names the identity zero")]
    ZeroIdentity(usize),
    /// Lista reguły ma wpis dwa razy.
    #[error("a list of rule {0} has a duplicate")]
    Duplicate(usize),
    /// Rola nie ma składni roli albo jest rolą wbudowaną `anyone`.
    #[error("rule {0} has the role {1:?}, which is not a role of an object")]
    Role(usize, String),
    /// Nazwa metody nie jest ścieżką gRPC `/pakiet.Usługa/Metoda`.
    #[error("rule {0} has the method {1:?}, which is not /package.Service/Method")]
    Method(usize, String),
    /// Nazwa zdarzenia nie jest pełną nazwą proto `pakiet.Zdarzenie`.
    #[error("rule {0} has the event {1:?}, which is not package.Event")]
    Event(usize, String),
    /// Reguła nie ma żadnej czynności.
    #[error("rule {0} grants or denies nothing")]
    NoAction(usize),
}

impl PolicyError {
    /// Kod błędu, ten sam w wektorach i w implementacji Go.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::Malformed(_) => "malformed",
            Self::UnknownField => "unknown_field",
            Self::Zero(_) => "zero",
            Self::RuleCount(_) => "rule_count",
            Self::Effect(_) => "effect",
            Self::NoSubject(_) => "no_subject",
            Self::EntryCount(..) => "entry_count",
            Self::ZeroIdentity(_) => "zero_identity",
            Self::Duplicate(_) => "duplicate",
            Self::Role(..) => "role",
            Self::Method(..) => "method",
            Self::Event(..) => "event",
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
            .decode_from_slice::<pb::ActionPolicy>(bytes)
            .map_err(|error| match error {
                DecodeError::ElementMemoryLimitExceeded => PolicyError::TooLarge,
                error => PolicyError::Malformed(error),
            })?;

        Self::from_proto(&message)
    }

    /// Sprawdza kształt polityki już zdekodowanej (np. z JSON w `x`). Wiadomość z polami
    /// nieznanymi formatowi jest nieczytelna tak samo jak przy [`Policy::decode`].
    pub fn from_proto(message: &pb::ActionPolicy) -> Result<Self, PolicyError> {
        if !message.__buffa_unknown_fields.is_empty() {
            return Err(PolicyError::UnknownField);
        }
        if message.owner == 0 {
            return Err(PolicyError::Zero("owner"));
        }
        if message.version == 0 {
            return Err(PolicyError::Zero("version"));
        }
        if message.rules.is_empty() || message.rules.len() > MAX_RULES {
            return Err(PolicyError::RuleCount(message.rules.len()));
        }

        let rules = message
            .rules
            .iter()
            .enumerate()
            .map(|(index, rule)| Rule::from_proto(index, rule))
            .collect::<Result<_, _>>()?;

        Ok(Self {
            owner: message.owner,
            version: message.version,
            rules,
        })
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
        if !rule.__buffa_unknown_fields.is_empty() {
            return Err(PolicyError::UnknownField);
        }

        let effect = match rule.effect {
            EnumValue::Known(pb::Effect::EFFECT_ALLOW) => Effect::Allow,
            EnumValue::Known(pb::Effect::EFFECT_DENY) => Effect::Deny,
            EnumValue::Known(pb::Effect::EFFECT_UNSPECIFIED) | EnumValue::Unknown(_) => {
                return Err(PolicyError::Effect(index));
            }
        };

        let who = match &rule.who {
            None => return Err(PolicyError::NoSubject(index)),
            Some(PbWho::Identities(list)) => {
                known(&list.__buffa_unknown_fields)?;
                Who::Identities(identities(index, &list.ids)?)
            }
            Some(PbWho::Namespaces(list)) => {
                known(&list.__buffa_unknown_fields)?;
                Who::Namespaces(identities(index, &list.ids)?)
            }
            Some(PbWho::Participants(list)) => {
                known(&list.__buffa_unknown_fields)?;
                Who::Participants(names(index, &list.roles, |role| {
                    is_role(role).then_some(()).ok_or(PolicyError::Role(index, role.to_owned()))
                })?)
            }
            Some(PbWho::Anyone(anyone)) => {
                known(&anyone.__buffa_unknown_fields)?;
                Who::Anyone
            }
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
        known(&what.__buffa_unknown_fields)?;

        let call = match &what.call {
            None => None,
            Some(PbCall::CallAll(all)) => {
                known(&all.__buffa_unknown_fields)?;
                Some(Scope::All)
            }
            Some(PbCall::CallMethods(methods)) => {
                known(&methods.__buffa_unknown_fields)?;
                Some(Scope::Names(names(index, &methods.names, |name| {
                    is_method(name).then_some(()).ok_or(PolicyError::Method(index, name.to_owned()))
                })?))
            }
        };

        let subscribe = match &what.subscribe {
            None => None,
            Some(PbSubscribe::SubscribeAll(all)) => {
                known(&all.__buffa_unknown_fields)?;
                Some(Scope::All)
            }
            Some(PbSubscribe::SubscribeEvents(events)) => {
                known(&events.__buffa_unknown_fields)?;
                Some(Scope::Names(names(index, &events.names, |name| {
                    is_event(name).then_some(()).ok_or(PolicyError::Event(index, name.to_owned()))
                })?))
            }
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

/// Odrzuca wiadomość z polami, których format `v1` nie zna.
fn known(fields: &buffa::UnknownFields) -> Result<(), PolicyError> {
    if fields.is_empty() {
        Ok(())
    } else {
        Err(PolicyError::UnknownField)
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

/// Zbiór nazw z listy reguły `index`: od 1 do [`MAX_ENTRIES`], każda przechodzi `check`, bez
/// powtórzeń.
fn names(
    index: usize,
    list: &[String],
    check: impl Fn(&str) -> Result<(), PolicyError>,
) -> Result<BTreeSet<String>, PolicyError> {
    entries(index, list.len())?;

    let mut set = BTreeSet::new();
    for name in list {
        check(name)?;
        if !set.insert(name.clone()) {
            return Err(PolicyError::Duplicate(index));
        }
    }
    Ok(set)
}

fn entries(index: usize, count: usize) -> Result<(), PolicyError> {
    if count == 0 || count > MAX_ENTRIES {
        return Err(PolicyError::EntryCount(index, count));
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
