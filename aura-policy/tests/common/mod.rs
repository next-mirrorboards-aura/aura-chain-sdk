//! Wspólne dla testów: wektory z `testdata/policy/vectors.json` i ich przekład na typy silnika.

#![allow(dead_code)]

use std::collections::BTreeSet;

use aura_policy::proto::aura::policy::v1::ActionPolicy;
use aura_policy::{Act, Caller, Policy};
use buffa::Message;
use serde::Deserialize;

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
    pub identity: u64,
    pub owner: Option<u64>,
    pub roles: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActVector {
    Wake(String),
    Call(String),
    Subscribe(String),
}

impl<'a> From<&'a ActVector> for Act<'a> {
    fn from(act: &'a ActVector) -> Self {
        match act {
            ActVector::Wake(method) => Act::Wake { method },
            ActVector::Call(method) => Act::Call { method },
            ActVector::Subscribe(event) => Act::Subscribe { event },
        }
    }
}

impl Vectors {
    pub fn load() -> Self {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/policy/vectors.json"
        );
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }
}

/// Bajty polityki wektora kształtu: z JSON proto, z hex albo same zera.
pub fn bytes_of(vector: &ShapeVector) -> Vec<u8> {
    match (&vector.policy, &vector.hex, vector.zeros) {
        (Some(policy), None, None) => policy.encode_to_vec(),
        (None, Some(hex), None) => decode_hex(hex),
        (None, None, Some(zeros)) => vec![0; zeros],
        _ => panic!("{}: a shape vector has exactly one form", vector.name),
    }
}

/// Polityka z JSON proto przez jej bajty, jak u bramy i strażnika.
pub fn policy_of(policy: &ActionPolicy) -> Policy {
    Policy::decode(&policy.encode_to_vec()).unwrap()
}

pub fn caller_of(caller: &CallerVector) -> Caller {
    Caller::new(
        caller.identity,
        caller.owner,
        caller.roles.iter().cloned().collect::<BTreeSet<_>>(),
    )
    .unwrap()
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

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

/// Polityka z reguł testu przez jej bajty, jak u bramy i strażnika.
pub fn policy(owner: u64, version: u64, specs: &[Spec]) -> Policy {
    Policy::decode(&proto(owner, version, specs).encode_to_vec()).unwrap()
}

/// Wiadomość `ActionPolicy` z reguł testu.
pub fn proto(owner: u64, version: u64, specs: &[Spec]) -> ActionPolicy {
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
        owner,
        version,
        rules,
        ..Default::default()
    }
}

/// Dzwoniący testu: numer, przestrzeń, do której należy (on sam dla najwyższego poziomu), i role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Who {
    pub identity: u64,
    pub owner: Option<u64>,
    pub roles: Vec<String>,
}

impl Who {
    pub fn caller(&self) -> Caller {
        Caller::new(
            self.identity,
            self.owner,
            self.roles.iter().cloned().collect(),
        )
        .unwrap()
    }

    /// Przestrzeń dzwoniącego: właściciel albo on sam.
    fn namespace(&self) -> u64 {
        self.owner.unwrap_or(self.identity)
    }
}

/// Czynność testu, z nazwami na własność.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Want {
    Wake(String),
    Call(String),
    Subscribe(String),
}

impl Want {
    pub fn act(&self) -> Act<'_> {
        match self {
            Self::Wake(method) => Act::Wake { method },
            Self::Call(method) => Act::Call { method },
            Self::Subscribe(event) => Act::Subscribe { event },
        }
    }
}

/// Wzorcowa ocena z rozpoznania (rozdz. 4.1), napisana niezależnie od silnika: dopasowanie
/// przestrzeni przez przestrzeń dzwoniącego, obudzenie jako dwie czynności.
pub fn reference(policies: &[Vec<Spec>], who: &Who, want: &Want) -> bool {
    enum One<'a> {
        Wake,
        Call(&'a str),
        Subscribe(&'a str),
    }
    let ones = match want {
        Want::Wake(method) => vec![One::Wake, One::Call(method)],
        Want::Call(method) => vec![One::Call(method)],
        Want::Subscribe(event) => vec![One::Subscribe(event)],
    };
    let names = |names: &Names, name: &str| match names {
        Names::None => false,
        Names::All => true,
        Names::Some(list) => list.iter().any(|n| n == name),
    };
    let matches = |spec: &Spec, one: &One<'_>| {
        let subject = match &spec.who {
            Subject::Identities(ids) => ids.contains(&who.identity),
            Subject::Namespaces(ids) => ids.contains(&who.namespace()),
            Subject::Roles(roles) => roles.iter().any(|r| who.roles.contains(r)),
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
        && ones.iter().all(|one| {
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
