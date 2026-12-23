//! Ocena polityk akcji (FW-252): zakaz zawsze wygrywa, bez pasującej zgody odmowa, kolejność
//! reguł i podział na polityki nie mają znaczenia. Ocena nie dotyka sieci ani pamięci decyzji.

use std::collections::BTreeSet;

use thiserror::Error;

use crate::policy::{Effect, Policy, PolicyError, Rule, Who, is_event, is_method, is_role};

/// Tożsamość dzwoniącego z rekordu łańcucha.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Identity {
    /// Tożsamość najwyższego poziomu: sama jest swoją przestrzenią.
    TopLevel(u64),
    /// Tożsamość w przestrzeni właściciela `owner` (FW-258).
    Member {
        /// Numer tożsamości.
        id: u64,
        /// Numer tożsamości najwyższego poziomu, która jest jej właścicielem.
        owner: u64,
    },
}

/// Role dzwoniącego w obiektach usługi.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Roles {
    /// Pełny zbiór ról dzwoniącego w obiektach usługi. Niepełna lista (np. lista budzenia bramy)
    /// to nie ten wariant: zakaz dla roli spoza niej by go ominął.
    Complete(BTreeSet<String>),
    /// Role nieznane: strażnik do KP6 nie widzi ról dzwoniącego w obiektach. Ocena jest wtedy
    /// dolnym oszacowaniem, zgodą tylko wtedy, gdy byłaby zgodą przy każdym zbiorze ról: zgoda
    /// dla roli nie obejmuje dzwoniącego, a zakaz dla roli obejmuje każdego. Brama, której
    /// zgoda na obudzenie jest górnym oszacowaniem, tego trybu nie używa.
    Unknown,
}

/// Rodzaj dzwoniącego: rodzaj delegacji, którą pokazał.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Klient tożsamości: urządzenie osoby albo narzędzie, z delegacją `CLIENT`.
    Client,
    /// Działająca usługa, z delegacją `SERVICE`. Zgoda dla przestrzeni jej nie obejmuje: usługę
    /// wpuszcza tylko reguła, która ją nazywa, albo reguła dla każdego.
    Service,
}

/// Dzwoniący, jak go widzą brama i strażnik po sprawdzeniu podpisu i delegacji.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    identity: Identity,
    roles: Roles,
    kind: Kind,
}

/// Błąd faktów o dzwoniącym: takich faktów łańcuch ani usługa nie dają.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum CallerError {
    /// Numer tożsamości albo jej właściciela to zero.
    #[error("the identity of the caller or its owner is zero")]
    Zero,
    /// Tożsamość jest swoim własnym właścicielem.
    #[error("the caller owns itself")]
    OwnsItself,
    /// Rola dzwoniącego nie ma składni roli w obiekcie (FW-277).
    #[error("a role of the caller is not a role of an object")]
    Role,
}

impl Caller {
    /// Dzwoniący `identity` rodzaju `kind` z rolami `roles` w obiektach usługi, która wskazuje
    /// oceniane polityki. Wbudowanej roli kitu `anyone` się tu nie podaje: każdego dzwoniącego obejmuje
    /// podmiot `Anyone`, a rola `anyone` w pełnym zbiorze to [`CallerError::Role`]. Role
    /// nieznane ([`Roles::Unknown`]) nie mają składni do sprawdzenia.
    pub fn new(identity: Identity, roles: Roles, kind: Kind) -> Result<Self, CallerError> {
        match identity {
            Identity::TopLevel(0) | Identity::Member { id: 0, .. } => {
                return Err(CallerError::Zero);
            }
            Identity::Member { owner: 0, .. } => return Err(CallerError::Zero),
            Identity::Member { id, owner } if id == owner => return Err(CallerError::OwnsItself),
            Identity::TopLevel(_) | Identity::Member { .. } => {}
        }
        if let Roles::Complete(known) = &roles
            && !known.iter().all(|role| is_role(role))
        {
            return Err(CallerError::Role);
        }
        Ok(Self {
            identity,
            roles,
            kind,
        })
    }

    /// Numer tożsamości dzwoniącego.
    pub fn id(&self) -> u64 {
        match self.identity {
            Identity::TopLevel(id) | Identity::Member { id, .. } => id,
        }
    }

    /// Przestrzeń dzwoniącego: jego właściciel albo, dla tożsamości najwyższego poziomu, on sam
    /// (FW-258).
    pub fn namespace(&self) -> u64 {
        match self.identity {
            Identity::TopLevel(id) => id,
            Identity::Member { owner, .. } => owner,
        }
    }

    /// Tożsamość dzwoniącego.
    pub fn identity(&self) -> Identity {
        self.identity
    }

    /// Role dzwoniącego w obiektach usługi.
    pub fn roles(&self) -> &Roles {
        &self.roles
    }

    /// Rodzaj dzwoniącego.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Czy podmiot reguły o skutku `effect` obejmuje dzwoniącego. Przestrzeń obejmuje
    /// dzwoniącego, gdy jest jego przestrzenią; numer tożsamości, która nie jest najwyższego
    /// poziomu, nie wskazuje więc żadnej przestrzeni. Porównanie idzie po numerach, nigdy po
    /// nazwach. Zgoda dla przestrzeni obejmuje tylko klientów, a zakaz także usługi ([`Kind`]).
    /// Przy rolach nieznanych zgoda dla ról liczy się jak przy pustym zbiorze ról,
    /// a zakaz jak przy zbiorze wszystkich ról ([`Roles::Unknown`]).
    fn is(&self, who: &Who, effect: Effect) -> bool {
        match (who, &self.roles) {
            (Who::Identities(ids), _) => ids.contains(&self.id()),
            (Who::Namespaces(ids), _) => {
                (effect == Effect::Deny || self.kind == Kind::Client)
                    && ids.contains(&self.namespace())
            }
            (Who::Participants(roles), Roles::Complete(known)) => !roles.is_disjoint(known),
            // Polityka nie ma pustego zbioru ról (dekoder: `entry_count`), więc zakaz dla ról
            // obejmuje dzwoniącego przy zbiorze wszystkich ról.
            (Who::Participants(_), Roles::Unknown) => effect == Effect::Deny,
            (Who::Anyone, _) => true,
        }
    }
}

/// Czynność, o którą prosi dzwoniący; nazwy mają składnię z FW-277.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Act<'a>(Named<'a>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Named<'a> {
    Wake(&'a str),
    Call(&'a str),
    Subscribe(&'a str),
}

/// Nazwa w żądaniu nie ma składni metody albo zdarzenia (FW-277); takie żądanie dostaje odmowę.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("the act names no method or event of FW-277")]
pub struct ActError;

impl<'a> Act<'a> {
    /// Obudzenie usługi do wywołania metody `method` (pełna ścieżka gRPC). Wymaga zgody na
    /// `wake` i na wywołanie `method` naraz (FW-247).
    pub fn wake(method: &'a str) -> Result<Self, ActError> {
        is_method(method)
            .then_some(Self(Named::Wake(method)))
            .ok_or(ActError)
    }

    /// Wywołanie metody `method` (pełna ścieżka gRPC).
    pub fn call(method: &'a str) -> Result<Self, ActError> {
        is_method(method)
            .then_some(Self(Named::Call(method)))
            .ok_or(ActError)
    }

    /// Subskrypcja zdarzenia `event` (pełna nazwa proto).
    pub fn subscribe(event: &'a str) -> Result<Self, ActError> {
        is_event(event)
            .then_some(Self(Named::Subscribe(event)))
            .ok_or(ActError)
    }

    /// Czynności, z których każda musi mieć zgodę.
    pub fn needs(self) -> Vec<Need<'a>> {
        match self.0 {
            Named::Wake(method) => vec![Need::Wake, Need::Call(method)],
            Named::Call(method) => vec![Need::Call(method)],
            Named::Subscribe(event) => vec![Need::Subscribe(event)],
        }
    }
}

/// Pojedyncza czynność oceniana regułami; obudzenie to dwie takie czynności.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need<'a> {
    /// Prawo `wake`.
    Wake,
    /// Prawo wywołania metody.
    Call(&'a str),
    /// Prawo subskrypcji zdarzenia.
    Subscribe(&'a str),
}

impl Rule {
    /// Czy reguła dotyczy czynności `need`.
    fn covers(&self, need: Need<'_>) -> bool {
        let what = self.what();
        match need {
            Need::Wake => what.wake(),
            Need::Call(method) => what.call().is_some_and(|scope| scope.covers(method)),
            Need::Subscribe(event) => what.subscribe().is_some_and(|scope| scope.covers(event)),
        }
    }
}

/// Wszystkie polityki, które wskazuje usługa, przeczytane razem: nieczytelna choć jedna czyni
/// nieczytelnym cały zbiór, bo pominięcie jej zgubiłoby jej zakazy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policies(Vec<Policy>);

/// Polityka zbioru, której nie da się przeczytać.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("policy {index} of the service: {error}")]
pub struct PoliciesError {
    /// Numer polityki w zbiorze.
    pub index: usize,
    /// Powód.
    pub error: PolicyError,
}

impl Policies {
    /// Czyta wszystkie polityki usługi z ich bajtów. Pusty zbiór jest czytelny, a ocena przy nim
    /// zawsze odmawia (FW-249).
    pub fn decode(all: &[&[u8]]) -> Result<Self, PoliciesError> {
        all.iter()
            .enumerate()
            .map(|(index, bytes)| {
                Policy::decode(bytes).map_err(|error| PoliciesError { index, error })
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// Polityki w kolejności bajtów, z których je przeczytano.
    pub fn policies(&self) -> &[Policy] {
        &self.0
    }
}

/// Decyzja silnika.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Zgoda.
    Allow,
    /// Odmowa.
    Deny,
}

/// Reguła, która pasuje do żądania: numer polityki w zbiorze i numer reguły w niej.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Match {
    /// Numer polityki w zbiorze.
    pub policy: usize,
    /// Numer reguły w polityce.
    pub rule: usize,
}

/// Ocena jednej czynności: pasujące zgody i zakazy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step<'a> {
    /// Oceniana czynność.
    pub need: Need<'a>,
    /// Pasujące zgody.
    pub allows: Vec<Match>,
    /// Pasujące zakazy.
    pub denies: Vec<Match>,
}

impl Step<'_> {
    /// Czynność ma zgodę: nie pasuje żaden zakaz i pasuje choć jedna zgoda.
    pub fn allowed(&self) -> bool {
        self.denies.is_empty() && !self.allows.is_empty()
    }
}

/// Wyjaśnienie decyzji dla `x policy explain`: każda czynność z pasującymi regułami.
/// Dzwoniącemu nie pokazuje się go (odmowa nie zdradza reguł).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explanation<'a> {
    /// Oceny kolejnych czynności żądania; puste, gdy usługa nie wskazuje polityk.
    pub steps: Vec<Step<'a>>,
    /// Ocena przy rolach nieznanych ([`Roles::Unknown`]): dopasowania reguł dla ról są wtedy
    /// założeniem, nie faktem. Zakaz dla roli stoi w `denies`, jakby dzwoniący miał każdą rolę,
    /// a zgoda dla roli nie stoi w `allows`, jakby nie miał żadnej.
    pub roles_unknown: bool,
}

impl Explanation<'_> {
    /// Decyzja: zgoda tylko wtedy, gdy polityk jest co najmniej jedna i każda czynność ma
    /// zgodę.
    pub fn decision(&self) -> Decision {
        if !self.steps.is_empty() && self.steps.iter().all(Step::allowed) {
            Decision::Allow
        } else {
            Decision::Deny
        }
    }
}

/// Decyzja dla dzwoniącego `caller` i czynności `act` według wszystkich polityk usługi.
/// Pusty zbiór polityk to odmowa (FW-249).
pub fn decide(policies: &Policies, caller: &Caller, act: Act<'_>) -> Decision {
    explain(policies, caller, act).decision()
}

/// Ocena z pasującymi regułami każdej czynności. Bez polityk nie ocenia niczego, a decyzja to
/// odmowa (FW-249).
pub fn explain<'a>(policies: &Policies, caller: &Caller, act: Act<'a>) -> Explanation<'a> {
    if policies.0.is_empty() {
        return Explanation {
            steps: Vec::new(),
            roles_unknown: caller.roles == Roles::Unknown,
        };
    }

    let steps = act
        .needs()
        .into_iter()
        .map(|need| {
            let mut step = Step {
                need,
                allows: Vec::new(),
                denies: Vec::new(),
            };
            for (policy_index, policy) in policies.0.iter().enumerate() {
                for (rule_index, rule) in policy.rules().iter().enumerate() {
                    if !(caller.is(rule.who(), rule.effect()) && rule.covers(need)) {
                        continue;
                    }
                    let found = Match {
                        policy: policy_index,
                        rule: rule_index,
                    };
                    match rule.effect() {
                        Effect::Allow => step.allows.push(found),
                        Effect::Deny => step.denies.push(found),
                    }
                }
            }
            step
        })
        .collect();

    Explanation {
        steps,
        roles_unknown: caller.roles == Roles::Unknown,
    }
}
