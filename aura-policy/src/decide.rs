//! Ocena polityk akcji (FW-252): zakaz zawsze wygrywa, bez pasującej zgody odmowa, kolejność
//! reguł i podział na polityki nie mają znaczenia. Ocena nie dotyka sieci ani pamięci decyzji.

use std::collections::BTreeSet;

use thiserror::Error;

use crate::policy::{Effect, Policy, Rule, Who};

/// Dzwoniący, jak go widzą brama i strażnik po sprawdzeniu podpisu i delegacji.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    identity: u64,
    owner: Option<u64>,
    roles: BTreeSet<String>,
}

/// Błąd faktów o dzwoniącym: takich faktów łańcuch nie daje.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum CallerError {
    /// Numer tożsamości albo właściciela to zero.
    #[error("the caller has the identity zero")]
    Zero,
    /// Tożsamość jest swoim własnym właścicielem.
    #[error("the caller owns itself")]
    OwnsItself,
}

impl Caller {
    /// Dzwoniący `identity`, której właścicielem jest `owner` (`None` dla tożsamości najwyższego
    /// poziomu), z rolami `roles` w obiektach usługi, która wskazuje oceniane polityki.
    pub fn new(
        identity: u64,
        owner: Option<u64>,
        roles: BTreeSet<String>,
    ) -> Result<Self, CallerError> {
        if identity == 0 || owner == Some(0) {
            return Err(CallerError::Zero);
        }
        if owner == Some(identity) {
            return Err(CallerError::OwnsItself);
        }
        Ok(Self {
            identity,
            owner,
            roles,
        })
    }

    /// Numer tożsamości dzwoniącego.
    pub fn identity(&self) -> u64 {
        self.identity
    }

    /// Numer właściciela dzwoniącego; `None` dla tożsamości najwyższego poziomu.
    pub fn owner(&self) -> Option<u64> {
        self.owner
    }

    /// Role dzwoniącego w obiektach usługi.
    pub fn roles(&self) -> &BTreeSet<String> {
        &self.roles
    }

    /// Przestrzeń dzwoniącego: jego właściciel albo, dla tożsamości najwyższego poziomu, on sam
    /// (FW-258).
    pub fn namespace(&self) -> u64 {
        self.owner.unwrap_or(self.identity)
    }

    /// Czy podmiot reguły obejmuje dzwoniącego. Przestrzeń obejmuje dzwoniącego, gdy jest jego
    /// przestrzenią; numer tożsamości, która nie jest najwyższego poziomu, nie wskazuje więc
    /// żadnej przestrzeni. Porównanie idzie po numerach, nigdy po nazwach.
    fn is(&self, who: &Who) -> bool {
        match who {
            Who::Identities(ids) => ids.contains(&self.identity),
            Who::Namespaces(ids) => ids.contains(&self.namespace()),
            Who::Participants(roles) => !roles.is_disjoint(&self.roles),
            Who::Anyone => true,
        }
    }
}

/// Czynność, o którą prosi dzwoniący.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act<'a> {
    /// Obudzenie usługi do wywołania metody `method` (pełna ścieżka gRPC). Wymaga zgody na
    /// `wake` i na wywołanie `method` naraz (FW-248).
    Wake {
        /// Metoda, którą otwiera wywołanie.
        method: &'a str,
    },
    /// Wywołanie metody (pełna ścieżka gRPC).
    Call {
        /// Wołana metoda.
        method: &'a str,
    },
    /// Subskrypcja zdarzenia (pełna nazwa proto).
    Subscribe {
        /// Subskrybowane zdarzenie.
        event: &'a str,
    },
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

impl<'a> Act<'a> {
    /// Czynności, z których każda musi mieć zgodę.
    pub fn needs(self) -> Vec<Need<'a>> {
        match self {
            Self::Wake { method } => vec![Need::Wake, Need::Call(method)],
            Self::Call { method } => vec![Need::Call(method)],
            Self::Subscribe { event } => vec![Need::Subscribe(event)],
        }
    }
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

/// Decyzja silnika.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Zgoda.
    Allow,
    /// Odmowa.
    Deny,
}

/// Reguła, która pasuje do żądania: numer polityki w ocenianym zbiorze i numer reguły w niej.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Match {
    /// Numer polityki w zbiorze przekazanym do oceny.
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
    /// Oceny kolejnych czynności żądania.
    pub steps: Vec<Step<'a>>,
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

/// Decyzja dla dzwoniącego `caller` i czynności `act` według polityk `policies`, które wskazuje
/// usługa. Pusty zbiór polityk to odmowa (FW-249).
pub fn decide(policies: &[Policy], caller: &Caller, act: Act<'_>) -> Decision {
    explain(policies, caller, act).decision()
}

/// Ocena z pasującymi regułami każdej czynności. Bez polityk nie ocenia niczego, a decyzja to
/// odmowa (FW-249).
pub fn explain<'a>(policies: &[Policy], caller: &Caller, act: Act<'a>) -> Explanation<'a> {
    if policies.is_empty() {
        return Explanation { steps: Vec::new() };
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
            for (policy_index, policy) in policies.iter().enumerate() {
                for (rule_index, rule) in policy.rules().iter().enumerate() {
                    if !(caller.is(rule.who()) && rule.covers(need)) {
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

    Explanation { steps }
}
