//! Wspólne dla testów `aura-policy` i `aura-policy-cedar-diff`: model reguł testu i jego bajty,
//! fakty o dzwoniącym, ocena wzorcowa napisana niezależnie od silnika, generator losowy z ziarnem
//! i wektory z `testdata/policy/vectors.json`.

#![allow(dead_code)]

use std::collections::BTreeSet;

use aura_policy::proto::aura::policy::v1::ActionPolicy;
use aura_policy::{Act, Caller, Identity, Kind, Policies, Policy, Roles};
use buffa::Message;
use serde::Deserialize;

/// Reguła po stronie testów: ten sam model co w proto, bez sprawdzania kształtu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    pub allow: bool,
    pub who: Subject,
    pub wake: bool,
    pub call: Names,
    pub subscribe: Names,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    Identities(Vec<u64>),
    Namespaces(Vec<u64>),
    Roles(Vec<String>),
    Anyone,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Names {
    None,
    All,
    Some(Vec<String>),
}

/// Wiadomość `ActionPolicy` z reguł testu.
pub fn proto(id: u64, owner: u64, version: u64, specs: &[Spec]) -> ActionPolicy {
    use aura_policy::proto::aura::policy::v1::__buffa::oneof::rule::Who;
    use aura_policy::proto::aura::policy::v1::__buffa::oneof::what::{Call, Subscribe};
    use aura_policy::proto::aura::policy::v1::{
        All, Effect, Events, Identities, Methods, Namespaces, Participants, Rule, What,
    };

    let rules = specs
        .iter()
        .map(|spec| Rule {
            effect: if spec.allow {
                Effect::EFFECT_ALLOW
            } else {
                Effect::EFFECT_DENY
            }
            .into(),
            who: Some(match &spec.who {
                Subject::Identities(ids) => Who::Identities(Box::new(Identities {
                    ids: ids.clone(),
                    ..Default::default()
                })),
                Subject::Namespaces(ids) => Who::Namespaces(Box::new(Namespaces {
                    ids: ids.clone(),
                    ..Default::default()
                })),
                Subject::Roles(roles) => Who::Participants(Box::new(Participants {
                    roles: roles.clone(),
                    ..Default::default()
                })),
                Subject::Anyone => Who::Anyone(Box::default()),
            }),
            what: What {
                wake: spec.wake,
                call: match &spec.call {
                    Names::None => None,
                    Names::All => Some(Call::CallAll(Box::<All>::default())),
                    Names::Some(names) => Some(Call::CallMethods(Box::new(Methods {
                        names: names.clone(),
                        ..Default::default()
                    }))),
                },
                subscribe: match &spec.subscribe {
                    Names::None => None,
                    Names::All => Some(Subscribe::SubscribeAll(Box::<All>::default())),
                    Names::Some(names) => Some(Subscribe::SubscribeEvents(Box::new(Events {
                        names: names.clone(),
                        ..Default::default()
                    }))),
                },
                ..Default::default()
            }
            .into(),
            ..Default::default()
        })
        .collect();

    ActionPolicy {
        id,
        owner,
        version,
        rules,
        ..Default::default()
    }
}

/// Bajty polityki z reguł testu.
pub fn bytes(id: u64, owner: u64, version: u64, specs: &[Spec]) -> Vec<u8> {
    proto(id, owner, version, specs).encode_to_vec()
}

/// Polityka z reguł testu przez jej bajty, jak u bramy i strażnika.
pub fn policy(specs: &[Spec]) -> Policy {
    Policy::decode(&bytes(1, 7, 1, specs)).unwrap()
}

/// Zbiór polityk usługi z reguł testu, każda przez swoje bajty: polityka `i` ma numer `i + 1`.
pub fn policies(all: &[Vec<Spec>]) -> Policies {
    let encoded: Vec<Vec<u8>> = (1..)
        .zip(all)
        .map(|(id, specs)| bytes(id, 7, 1, specs))
        .collect();
    let slices: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
    Policies::decode(&slices).unwrap()
}

/// Fakty testu o dzwoniącym: numer, właściciel (`None` dla tożsamości najwyższego poziomu)
/// role w obiektach usługi i rodzaj.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub id: u64,
    pub owner: Option<u64>,
    pub roles: FactRoles,
    pub kind: Kind,
}

/// Role dzwoniącego w modelu testu: pełny zbiór albo nieznane (strażnik do KP6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FactRoles {
    Complete(Vec<String>),
    Unknown,
}

impl FactRoles {
    /// Pełny zbiór ról z listy.
    pub fn of(list: &[&str]) -> Self {
        Self::Complete(list.iter().map(|role| role.to_string()).collect())
    }
}

/// Najwięcej ról w politykach, przy których model wylicza wszystkie zbiory ról.
const MAX_ENUMERATED_ROLES: usize = 12;

/// Każdy zbiór ról z ról, które wymieniają polityki `policies`: przy rolach nieznanych zgoda
/// jest zgodą przy każdym z nich, a role spoza polityk niczego nie zmieniają.
pub fn role_sets(policies: &[Vec<Spec>]) -> Vec<Vec<String>> {
    let mut named: Vec<String> = policies
        .iter()
        .flatten()
        .filter_map(|spec| match &spec.who {
            Subject::Roles(roles) => Some(roles.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    named.sort();
    named.dedup();
    assert!(
        named.len() <= MAX_ENUMERATED_ROLES,
        "too many roles to enumerate"
    );
    (0..1u32 << named.len())
        .map(|mask| {
            named
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1 << bit) != 0)
                .map(|(_, role)| role.clone())
                .collect()
        })
        .collect()
}

impl Facts {
    pub fn caller(&self) -> Caller {
        let identity = match self.owner {
            None => Identity::TopLevel(self.id),
            Some(owner) => Identity::Member { id: self.id, owner },
        };
        let roles = match &self.roles {
            FactRoles::Complete(roles) => Roles::Complete(roles.iter().cloned().collect()),
            FactRoles::Unknown => Roles::Unknown,
        };
        Caller::new(identity, roles, self.kind).unwrap()
    }

    /// Przestrzeń dzwoniącego według FW-258, liczona tu niezależnie od silnika.
    pub fn namespace(&self) -> u64 {
        match self.owner {
            Some(owner) => owner,
            None => self.id,
        }
    }
}

/// Czynność testu, z nazwami na własność.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Want {
    Wake(String),
    Call(String),
    Subscribe(String),
}

/// Pojedyncza czynność testu, liczona niezależnie od silnika: obudzenie to `wake` i wywołanie.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum One {
    Wake,
    Call(String),
    Subscribe(String),
}

impl Want {
    pub fn act(&self) -> Act<'_> {
        match self {
            Self::Wake(method) => Act::wake(method),
            Self::Call(method) => Act::call(method),
            Self::Subscribe(event) => Act::subscribe(event),
        }
        .unwrap()
    }

    /// Czynności, z których każda musi mieć zgodę (FW-247).
    pub fn ones(&self) -> Vec<One> {
        match self {
            Self::Wake(method) => vec![One::Wake, One::Call(method.clone())],
            Self::Call(method) => vec![One::Call(method.clone())],
            Self::Subscribe(event) => vec![One::Subscribe(event.clone())],
        }
    }
}

/// Wzorcowa ocena z rozpoznania (rozdz. 4.1), napisana niezależnie od silnika. Przy rolach
/// nieznanych zgoda tylko wtedy, gdy jest zgodą przy każdym zbiorze ról ([`role_sets`]).
pub fn reference(policies: &[Vec<Spec>], facts: &Facts, want: &Want) -> bool {
    let FactRoles::Complete(known) = &facts.roles else {
        return role_sets(policies).into_iter().all(|roles| {
            let facts = Facts {
                roles: FactRoles::Complete(roles),
                ..facts.clone()
            };
            reference(policies, &facts, want)
        });
    };
    let names = |names: &Names, name: &str| match names {
        Names::None => false,
        Names::All => true,
        Names::Some(list) => list.iter().any(|n| n == name),
    };
    let matches = |spec: &Spec, one: &One| {
        let subject = match &spec.who {
            Subject::Identities(ids) => ids.contains(&facts.id),
            Subject::Namespaces(ids) => {
                ids.contains(&facts.namespace()) && !(spec.allow && facts.kind == Kind::Service)
            }
            Subject::Roles(roles) => roles.iter().any(|r| known.contains(r)),
            Subject::Anyone => true,
        };
        let action = match one {
            One::Wake => spec.wake,
            One::Call(method) => names(&spec.call, method),
            One::Subscribe(event) => names(&spec.subscribe, event),
        };
        subject && action
    };

    !policies.is_empty()
        && want.ones().iter().all(|one| {
            let rules = policies.iter().flatten();
            let denied = rules.clone().any(|spec| !spec.allow && matches(spec, one));
            let allowed = rules.clone().any(|spec| spec.allow && matches(spec, one));
            !denied && allowed
        })
}

/// Deterministyczny generator liczb (splitmix64) dla testów losowych z ziarnem.
#[derive(Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Liczba z `0..n`.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }

    pub fn chance(&mut self) -> bool {
        self.next() & 1 == 1
    }

    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i + 1));
        }
    }
}

/// Świat testów losowych: tożsamości 1..=4 najwyższego poziomu, 5..=8 należą do 1..=4; metody,
/// zdarzenia i role, z których reguły biorą część, a żądania całość.
pub const METHODS: &[&str] = &[
    "/a.v1.S/One",
    "/a.v1.S/Two",
    "/b.v1.T/Three",
    "/c.v1.U/Four",
];
pub const EVENTS: &[&str] = &["a.v1.Changed", "a.v1.Closed", "a.v1.Other"];
pub const ROLES: &[&str] = &["r1", "r2", "r3", "r4"];

fn some(rng: &mut Rng, all: &[&str]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for _ in 0..=rng.below(all.len()) {
        set.insert(rng.pick(all).to_string());
    }
    set.into_iter().collect()
}

pub fn random_spec(rng: &mut Rng) -> Spec {
    let names = |rng: &mut Rng, all: &[&str]| match rng.below(3) {
        0 => Names::None,
        1 => Names::All,
        _ => Names::Some(some(rng, all)),
    };
    let ids = |rng: &mut Rng| {
        let mut set = BTreeSet::new();
        for _ in 0..=rng.below(3) {
            set.insert(1 + rng.below(8) as u64);
        }
        set.into_iter().collect::<Vec<_>>()
    };

    loop {
        let who = match rng.below(4) {
            0 => Subject::Identities(ids(rng)),
            1 => Subject::Namespaces(ids(rng)),
            2 => Subject::Roles(some(rng, &ROLES[..3])),
            _ => Subject::Anyone,
        };
        let spec = Spec {
            allow: rng.chance(),
            who,
            wake: rng.chance(),
            call: names(rng, &METHODS[..3]),
            subscribe: names(rng, &EVENTS[..2]),
        };
        if spec.wake || spec.call != Names::None || spec.subscribe != Names::None {
            return spec;
        }
    }
}

pub fn random_facts(rng: &mut Rng) -> Facts {
    let id = 1 + rng.below(8) as u64;
    let owner = (id > 4).then(|| id - 4);
    let kind = if rng.chance() {
        Kind::Client
    } else {
        Kind::Service
    };
    // Co piąty dzwoniący ma role nieznane (strażnik do KP6).
    if rng.below(5) == 0 {
        return Facts {
            id,
            owner,
            roles: FactRoles::Unknown,
            kind,
        };
    }
    let mut roles = BTreeSet::new();
    for _ in 0..rng.below(3) {
        roles.insert(rng.pick(ROLES).to_string());
    }
    Facts {
        id,
        owner,
        roles: FactRoles::Complete(roles.into_iter().collect()),
        kind,
    }
}

pub fn random_want(rng: &mut Rng) -> Want {
    match rng.below(3) {
        0 => Want::Wake(rng.pick(METHODS).to_string()),
        1 => Want::Call(rng.pick(METHODS).to_string()),
        _ => Want::Subscribe(rng.pick(EVENTS).to_string()),
    }
}

/// Od 1 do 3 polityk po 1 do 6 reguł.
pub fn random_policies(rng: &mut Rng) -> Vec<Vec<Spec>> {
    (0..1 + rng.below(3))
        .map(|_| (0..1 + rng.below(6)).map(|_| random_spec(rng)).collect())
        .collect()
}

/// Ścieżka pliku wektorów.
pub const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../testdata/policy/vectors.json"
);

pub const DIFFERENTIAL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../testdata/policy/differential.json"
);

pub const LIMITS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../testdata/policy/limits.json"
);

/// Granice formatu razem (`limits.json`): przypadki kształtu jak w `vectors.json`.
#[derive(Debug, Deserialize)]
pub struct Limits {
    pub shape: Vec<ShapeVector>,
}

impl Limits {
    pub fn load() -> Self {
        serde_json::from_slice(&std::fs::read(LIMITS).unwrap()).unwrap()
    }
}

#[derive(Debug, Deserialize)]
pub struct Vectors {
    pub shape: Vec<ShapeVector>,
    pub decide: Vec<DecideVector>,
}

#[derive(Debug, Deserialize)]
pub struct ShapeVector {
    pub name: String,
    pub policy: Option<ActionPolicy>,
    pub hex: Option<String>,
    pub zeros: Option<usize>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DecideVector {
    pub name: String,
    pub policies: Vec<ActionPolicy>,
    pub caller: CallerVector,
    pub act: ActVector,
    pub allow: bool,
}

#[derive(Debug, Deserialize)]
pub struct CallerVector {
    pub identity: String,
    pub owner: Option<String>,
    pub roles: RolesVector,
    pub kind: KindVector,
}

/// Rodzaj dzwoniącego w wektorze.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KindVector {
    Client,
    Service,
}

/// Role dzwoniącego w wektorze: lista albo napis `unknown` (role nieznane, strażnik do KP6).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum RolesVector {
    Complete(Vec<String>),
    Unknown(UnknownRoles),
}

/// Napis `unknown` w polu ról wektora.
#[derive(Debug, Deserialize)]
pub enum UnknownRoles {
    #[serde(rename = "unknown")]
    Unknown,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActVector {
    Wake(String),
    Call(String),
    Subscribe(String),
}

impl Vectors {
    pub fn load() -> Self {
        serde_json::from_slice(&std::fs::read(VECTORS).unwrap()).unwrap()
    }
}

impl ShapeVector {
    /// Bajty polityki wektora: z hex, przy JSON proto równe jego kodowaniu, albo same zera.
    pub fn bytes(&self) -> Vec<u8> {
        match (&self.policy, &self.hex, self.zeros) {
            (Some(policy), Some(hex), None) => {
                let bytes = decode_hex(hex);
                assert_eq!(
                    policy.encode_to_vec(),
                    bytes,
                    "{}: canonical bytes",
                    self.name
                );
                bytes
            }
            (None, Some(hex), None) => decode_hex(hex),
            (None, None, Some(zeros)) => vec![0; zeros],
            _ => panic!("{}: a shape vector has exactly one form", self.name),
        }
    }
}

impl DecideVector {
    pub fn policies(&self) -> Policies {
        let encoded: Vec<Vec<u8>> = self.policies.iter().map(Message::encode_to_vec).collect();
        let slices: Vec<&[u8]> = encoded.iter().map(Vec::as_slice).collect();
        Policies::decode(&slices).unwrap()
    }

    /// Reguły polityk wektora w modelu testu, przeczytane z wiadomości bez silnika.
    pub fn specs(&self) -> Vec<Vec<Spec>> {
        self.policies.iter().map(specs_of).collect()
    }

    pub fn facts(&self) -> Facts {
        Facts {
            id: self.caller.identity.parse().unwrap(),
            owner: self
                .caller
                .owner
                .as_ref()
                .map(|owner| owner.parse().unwrap()),
            roles: match &self.caller.roles {
                RolesVector::Complete(roles) => FactRoles::Complete(roles.clone()),
                RolesVector::Unknown(UnknownRoles::Unknown) => FactRoles::Unknown,
            },
            kind: match self.caller.kind {
                KindVector::Client => Kind::Client,
                KindVector::Service => Kind::Service,
            },
        }
    }

    pub fn want(&self) -> Want {
        match &self.act {
            ActVector::Wake(method) => Want::Wake(method.clone()),
            ActVector::Call(method) => Want::Call(method.clone()),
            ActVector::Subscribe(event) => Want::Subscribe(event.clone()),
        }
    }
}

/// Reguły wiadomości `ActionPolicy` w modelu testu. Wektory decyzji mają tylko poprawne polityki.
pub fn specs_of(policy: &ActionPolicy) -> Vec<Spec> {
    use aura_policy::proto::aura::policy::v1::__buffa::oneof::rule::Who;
    use aura_policy::proto::aura::policy::v1::__buffa::oneof::what::{Call, Subscribe};
    use aura_policy::proto::aura::policy::v1::Effect;
    use buffa::EnumValue;

    policy
        .rules
        .iter()
        .map(|rule| {
            let what = rule.what.as_option().expect("the actions of a rule");
            Spec {
                allow: match rule.effect {
                    EnumValue::Known(Effect::EFFECT_ALLOW) => true,
                    EnumValue::Known(Effect::EFFECT_DENY) => false,
                    _ => panic!("a decide vector has an effect"),
                },
                who: match rule.who.as_ref().expect("the subject of a rule") {
                    Who::Identities(list) => Subject::Identities(list.ids.clone()),
                    Who::Namespaces(list) => Subject::Namespaces(list.ids.clone()),
                    Who::Participants(list) => Subject::Roles(list.roles.clone()),
                    Who::Anyone(_) => Subject::Anyone,
                },
                wake: what.wake,
                call: match &what.call {
                    None => Names::None,
                    Some(Call::CallAll(_)) => Names::All,
                    Some(Call::CallMethods(list)) => Names::Some(list.names.clone()),
                },
                subscribe: match &what.subscribe {
                    None => Names::None,
                    Some(Subscribe::SubscribeAll(_)) => Names::All,
                    Some(Subscribe::SubscribeEvents(list)) => Names::Some(list.names.clone()),
                },
            }
        })
        .collect()
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
