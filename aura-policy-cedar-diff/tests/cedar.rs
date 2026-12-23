//! Silnik `aura-policy` i Cedar (`cedar-policy`, FW-257) dają te same decyzje: na wektorach
//! decyzji i na losowych politykach. Polityka idzie do Cedara przekładem jeden do jednego
//! (rozpoznanie 2026-12-18, rozdz. 5.2, wariant A): reguła staje się zasadami, jedną
//! na wpis podmiotu, a dzwoniący encją w swojej przestrzeni i w zbiorach uczestników
//! swoich ról. Warunek ma tylko zgoda dla przestrzeni: rodzaj dzwoniącego z kontekstu żądania.
//!
//! Strona Cedara bierze reguły, fakty o dzwoniącym i czynności z modelu testu, nie z silnika:
//! przestrzeń dzwoniącego, rozbicie obudzenia na `wake` i wywołanie oraz odmowę przy pustym
//! zbiorze polityk liczy sama.

#[path = "../../aura-policy/tests/common/mod.rs"]
mod common;

use std::collections::HashSet;
use std::str::FromStr;

use aura_policy::{Decision, Kind, decide};
use cedar_policy::{
    Authorizer, Context, Decision as CedarDecision, Entities, Entity, EntityUid, PolicySet,
    Request, RestrictedExpression,
};
use common::{FactRoles, Facts, Names, One, Spec, Subject, Want};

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
fn action(one: &One) -> String {
    match one {
        One::Wake => r#"Aura::Action::"wake""#.to_owned(),
        One::Call(method) => format!("Aura::Action::{}", quoted(&format!("call:{method}"))),
        One::Subscribe(event) => {
            format!("Aura::Action::{}", quoted(&format!("subscribe:{event}")))
        }
    }
}

/// Polityki jako zbiór zasad Cedara; warunek ma tylko zgoda dla przestrzeni, bo nie obejmuje usług.
fn cedar_policies(policies: &[Vec<Spec>]) -> PolicySet {
    let mut text = String::new();
    for spec in policies.iter().flatten() {
        let effect = if spec.allow { "permit" } else { "forbid" };

        let mut actions = Vec::new();
        if spec.wake {
            actions.push(action(&One::Wake));
        }
        match &spec.call {
            Names::None => {}
            Names::All => actions.push(r#"Aura::Action::"call""#.to_owned()),
            Names::Some(names) => {
                actions.extend(names.iter().map(|name| action(&One::Call(name.clone()))));
            }
        }
        match &spec.subscribe {
            Names::None => {}
            Names::All => actions.push(r#"Aura::Action::"subscribe""#.to_owned()),
            Names::Some(names) => {
                actions.extend(
                    names
                        .iter()
                        .map(|name| action(&One::Subscribe(name.clone()))),
                );
            }
        }
        let actions = actions.join(", ");

        let principals: Vec<String> = match &spec.who {
            Subject::Identities(ids) => ids
                .iter()
                .map(|&id| format!("principal == {}", identity(id)))
                .collect(),
            Subject::Namespaces(ids) => ids
                .iter()
                .map(|&id| format!("principal in {}", namespace(id)))
                .collect(),
            Subject::Roles(roles) => roles
                .iter()
                .map(|role| format!("principal in {}", participants(role)))
                .collect(),
            Subject::Anyone => vec!["principal".to_owned()],
        };
        let condition = match (&spec.who, spec.allow) {
            (Subject::Namespaces(_), true) => " when { context.client }",
            _ => "",
        };
        for principal in principals {
            text.push_str(&format!(
                "{effect} ({principal}, action in [{actions}], resource == {SERVICE}){condition};\n"
            ));
        }
    }
    PolicySet::from_str(&text).unwrap()
}

/// Encje żądania: dzwoniący w swojej przestrzeni (FW-258) i w zbiorach uczestników swoich ról,
/// akcje metod i zdarzeń w swoich grupach.
fn entities(facts: &Facts, roles: &[String], ones: &[One]) -> Entities {
    let mut parents: HashSet<EntityUid> = HashSet::from([uid(&namespace(facts.namespace()))]);
    parents.extend(roles.iter().map(|role| uid(&participants(role))));

    let mut all = vec![Entity::new_no_attrs(uid(&identity(facts.id)), parents)];
    for one in ones {
        let group = match one {
            One::Wake => continue,
            One::Call(_) => r#"Aura::Action::"call""#,
            One::Subscribe(_) => r#"Aura::Action::"subscribe""#,
        };
        all.push(Entity::new_no_attrs(
            uid(&action(one)),
            HashSet::from([uid(group)]),
        ));
    }
    Entities::from_entities(all, None).unwrap()
}

/// Decyzja Cedara: każda czynność żądania musi mieć zgodę, a pusty zbiór polityk odmawia. Przy
/// rolach nieznanych zgoda tylko wtedy, gdy Cedar zgadza się przy każdym zbiorze ról z polityk.
fn cedar_decide(policies: &[Vec<Spec>], facts: &Facts, want: &Want) -> Decision {
    let sets = match &facts.roles {
        FactRoles::Complete(roles) => vec![roles.clone()],
        FactRoles::Unknown => common::role_sets(policies),
    };
    if sets
        .iter()
        .all(|roles| cedar_decide_with(policies, facts, roles, want) == Decision::Allow)
    {
        Decision::Allow
    } else {
        Decision::Deny
    }
}

/// Decyzja Cedara dla dzwoniącego `facts` z rolami `roles`.
fn cedar_decide_with(
    policies: &[Vec<Spec>],
    facts: &Facts,
    roles: &[String],
    want: &Want,
) -> Decision {
    if policies.is_empty() {
        return Decision::Deny;
    }
    let set = cedar_policies(policies);
    let ones = want.ones();
    let entities = entities(facts, roles, &ones);
    let authorizer = Authorizer::new();

    let allowed = ones.iter().all(|one| {
        let request = Request::new(
            uid(&identity(facts.id)),
            uid(&action(one)),
            uid(SERVICE),
            Context::from_pairs([(
                "client".to_owned(),
                RestrictedExpression::new_bool(facts.kind == Kind::Client),
            )])
            .unwrap(),
            None,
        )
        .unwrap();
        let response = authorizer.is_authorized(&request, &set, &entities);
        assert_eq!(response.diagnostics().errors().count(), 0);
        response.decision() == CedarDecision::Allow
    });

    if allowed {
        Decision::Allow
    } else {
        Decision::Deny
    }
}

#[test]
fn cedar_decides_every_decide_vector_as_the_vector() {
    let vectors = common::Vectors::load();
    for vector in &vectors.decide {
        let facts = vector.facts();
        let want = vector.want();
        let expected = if vector.allow {
            Decision::Allow
        } else {
            Decision::Deny
        };
        assert_eq!(
            cedar_decide(&vector.specs(), &facts, &want),
            expected,
            "{}",
            vector.name
        );
        assert_eq!(
            decide(&vector.policies(), &facts.caller(), want.act()),
            expected,
            "{}",
            vector.name
        );
    }
}

#[test]
fn the_engine_and_cedar_decide_random_policies_alike() {
    let mut rng = common::Rng::new(7);
    let (mut allowed, mut denied) = (0, 0);
    for _ in 0..5_000 {
        let specs = common::random_policies(&mut rng);
        let facts = common::random_facts(&mut rng);
        let want = common::random_want(&mut rng);

        let got = decide(&common::policies(&specs), &facts.caller(), want.act());
        assert_eq!(
            cedar_decide(&specs, &facts, &want),
            got,
            "{specs:?} {facts:?} {want:?}"
        );
        if got == Decision::Allow {
            allowed += 1
        } else {
            denied += 1
        }
    }
    assert!(allowed > 250 && denied > 250, "{allowed} {denied}");
}
