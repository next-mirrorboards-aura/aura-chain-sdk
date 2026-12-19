//! Silnik `aura-policy` i Cedar (`cedar-policy`, FW-257) dają te same decyzje: na wektorach
//! decyzji i na losowych politykach. Polityka idzie do Cedara przekładem jeden do jednego
//! (rozpoznanie 2026-12-18, rozdz. 5.2, wariant A): reguła staje się zasadami bez warunków,
//! jedną na wpis podmiotu, a dzwoniący encją w swojej przestrzeni i w zbiorach uczestników
//! swoich ról.

#[path = "../../aura-policy/tests/common/mod.rs"]
mod common;

use std::collections::HashSet;
use std::str::FromStr;

use aura_policy::{Act, Caller, Decision, Effect, Need, Policy, Scope, Who, decide};
use cedar_policy::{
    Authorizer, Context, Decision as CedarDecision, Entities, Entity, EntityUid, PolicySet,
    Request,
};

/// Usługa, która wskazuje oceniane polityki.
const SERVICE: &str = r#"Aura::Service::"service""#;

fn uid(text: &str) -> EntityUid {
    EntityUid::from_str(text).unwrap()
}

/// Literał napisu Cedara. Nazwy metod, zdarzeń i ról mają tylko znaki ASCII bez cudzysłowu
/// i ukośnika wstecznego (granice kształtu), więc nie trzeba ich niczym zastępować.
fn quoted(text: &str) -> String {
    assert!(
        text.bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\'),
        "{text:?}"
    );
    format!("\"{text}\"")
}

fn identity(id: u64) -> String {
    format!("Aura::Identity::\"{id}\"")
}

fn namespace(id: u64) -> String {
    format!("Aura::Namespace::\"{id}\"")
}

fn participants(role: &str) -> String {
    format!("Aura::Participants::{}", quoted(role))
}

/// Akcja Cedara czynności: `wake`, a metody i zdarzenia w grupach `call` i `subscribe`.
fn action(need: Need<'_>) -> String {
    match need {
        Need::Wake => r#"Aura::Action::"wake""#.to_owned(),
        Need::Call(method) => format!("Aura::Action::{}", quoted(&format!("call:{method}"))),
        Need::Subscribe(event) => {
            format!("Aura::Action::{}", quoted(&format!("subscribe:{event}")))
        }
    }
}

/// Polityki jako zbiór zasad Cedara bez warunków.
fn cedar_policies(policies: &[Policy]) -> PolicySet {
    let mut text = String::new();
    for policy in policies {
        for rule in policy.rules() {
            let effect = match rule.effect() {
                Effect::Allow => "permit",
                Effect::Deny => "forbid",
            };

            let mut actions = Vec::new();
            let what = rule.what();
            if what.wake() {
                actions.push(action(Need::Wake));
            }
            match what.call() {
                None => {}
                Some(Scope::All) => actions.push(r#"Aura::Action::"call""#.to_owned()),
                Some(Scope::Names(names)) => {
                    actions.extend(names.iter().map(|name| action(Need::Call(name))));
                }
            }
            match what.subscribe() {
                None => {}
                Some(Scope::All) => actions.push(r#"Aura::Action::"subscribe""#.to_owned()),
                Some(Scope::Names(names)) => {
                    actions.extend(names.iter().map(|name| action(Need::Subscribe(name))));
                }
            }
            let actions = actions.join(", ");

            let principals: Vec<String> = match rule.who() {
                Who::Identities(ids) => ids
                    .iter()
                    .map(|&id| format!("principal == {}", identity(id)))
                    .collect(),
                Who::Namespaces(ids) => ids
                    .iter()
                    .map(|&id| format!("principal in {}", namespace(id)))
                    .collect(),
                Who::Participants(roles) => roles
                    .iter()
                    .map(|role| format!("principal in {}", participants(role)))
                    .collect(),
                Who::Anyone => vec!["principal".to_owned()],
            };
            for principal in principals {
                text.push_str(&format!(
                    "{effect} ({principal}, action in [{actions}], resource == {SERVICE});\n"
                ));
            }
        }
    }
    PolicySet::from_str(&text).unwrap()
}

/// Encje żądania: dzwoniący w swojej przestrzeni (FW-258) i w zbiorach uczestników swoich ról,
/// akcje metod i zdarzeń w swoich grupach.
fn entities(caller: &Caller, needs: &[Need<'_>]) -> Entities {
    let mut parents: HashSet<EntityUid> = HashSet::from([uid(&namespace(caller.namespace()))]);
    parents.extend(caller.roles().iter().map(|role| uid(&participants(role))));

    let mut all = vec![Entity::new_no_attrs(uid(&identity(caller.identity())), parents)];
    for &need in needs {
        let group = match need {
            Need::Wake => continue,
            Need::Call(_) => r#"Aura::Action::"call""#,
            Need::Subscribe(_) => r#"Aura::Action::"subscribe""#,
        };
        all.push(Entity::new_no_attrs(
            uid(&action(need)),
            HashSet::from([uid(group)]),
        ));
    }
    Entities::from_entities(all, None).unwrap()
}

/// Decyzja Cedara: każda czynność żądania musi mieć zgodę, a pusty zbiór polityk odmawia.
fn cedar_decide(policies: &[Policy], caller: &Caller, act: Act<'_>) -> Decision {
    let set = cedar_policies(policies);
    let needs = act.needs();
    let entities = entities(caller, &needs);
    let authorizer = Authorizer::new();

    let allowed = needs.iter().all(|&need| {
        let request = Request::new(
            uid(&identity(caller.identity())),
            uid(&action(need)),
            uid(SERVICE),
            Context::empty(),
            None,
        )
        .unwrap();
        let response = authorizer.is_authorized(&request, &set, &entities);
        assert_eq!(response.diagnostics().errors().count(), 0);
        response.decision() == CedarDecision::Allow
    });

    if allowed && !policies.is_empty() {
        Decision::Allow
    } else {
        Decision::Deny
    }
}

#[test]
fn cedar_decides_every_decide_vector_as_the_vector() {
    let vectors = common::Vectors::load();
    for vector in &vectors.decide {
        let policies: Vec<Policy> = vector.policies.iter().map(common::policy_of).collect();
        let caller = common::caller_of(&vector.caller);
        let act: Act<'_> = (&vector.act).into();
        let want = if vector.allow {
            Decision::Allow
        } else {
            Decision::Deny
        };
        assert_eq!(cedar_decide(&policies, &caller, act), want, "{}", vector.name);
        assert_eq!(decide(&policies, &caller, act), want, "{}", vector.name);
    }
}

#[test]
fn the_engine_and_cedar_decide_random_policies_alike() {
    let mut rng = common::Rng::new(6);
    let (mut allowed, mut denied) = (0, 0);
    for _ in 0..5_000 {
        let policies: Vec<Policy> = (0..1 + rng.below(3))
            .map(|_| {
                let specs: Vec<common::Spec> =
                    (0..1 + rng.below(6)).map(|_| random_spec(&mut rng)).collect();
                common::policy(7, 1, &specs)
            })
            .collect();
        let who = random_who(&mut rng);
        let want = random_want(&mut rng);
        let caller = who.caller();

        let got = decide(&policies, &caller, want.act());
        assert_eq!(
            cedar_decide(&policies, &caller, want.act()),
            got,
            "{policies:?} {who:?} {want:?}"
        );
        if got == Decision::Allow { allowed += 1 } else { denied += 1 }
    }
    assert!(allowed > 250 && denied > 250, "{allowed} {denied}");
}

const METHODS: &[&str] = &["/a.v1.S/One", "/a.v1.S/Two", "/b.v1.T/Three", "/c.v1.U/Four"];
const EVENTS: &[&str] = &["a.v1.Changed", "a.v1.Closed", "a.v1.Other"];
const ROLES: &[&str] = &["r1", "r2", "r3", "r4"];

fn random_spec(rng: &mut common::Rng) -> common::Spec {
    use common::{Names, Spec, Subject};
    let some = |rng: &mut common::Rng, all: &[&str]| {
        let mut set = std::collections::BTreeSet::new();
        for _ in 0..=rng.below(all.len()) {
            set.insert(rng.pick(all).to_string());
        }
        set.into_iter().collect::<Vec<_>>()
    };
    let names = |rng: &mut common::Rng, all: &[&str]| match rng.below(3) {
        0 => Names::None,
        1 => Names::All,
        _ => Names::Some(some(rng, all)),
    };
    let ids = |rng: &mut common::Rng| {
        let mut set = std::collections::BTreeSet::new();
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

fn random_who(rng: &mut common::Rng) -> common::Who {
    let identity = 1 + rng.below(8) as u64;
    // Tożsamości 1..=4 są najwyższego poziomu, 5..=8 należą do 1..=4.
    let owner = (identity > 4).then(|| identity - 4);
    let mut roles = std::collections::BTreeSet::new();
    for _ in 0..rng.below(3) {
        roles.insert(rng.pick(ROLES).to_string());
    }
    common::Who {
        identity,
        owner,
        roles: roles.into_iter().collect(),
    }
}

fn random_want(rng: &mut common::Rng) -> common::Want {
    use common::Want;
    match rng.below(3) {
        0 => Want::Wake(rng.pick(METHODS).to_string()),
        1 => Want::Call(rng.pick(METHODS).to_string()),
        _ => Want::Subscribe(rng.pick(EVENTS).to_string()),
    }
}
