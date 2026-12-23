//! Ocena: wyczerpujące sprawdzenie małego świata względem oceny wzorcowej, własności na losowych
//! politykach, zbiór polityk usługi, wyjaśnienie decyzji, fakty o dzwoniącym i składnia żądań.

mod common;

use std::collections::BTreeSet;

use aura_policy::{
    Act, ActError, Caller, CallerError, Decision, Identity, Kind, Match, Need, Policies, Roles,
    decide, explain,
};
use common::{
    FactRoles, Facts, Names, Rng, Spec, Subject, Want, bytes, policies, random_facts,
    random_policies, random_spec, random_want, reference,
};

const M1: &str = "/a.v1.S/One";
const M2: &str = "/a.v1.S/Two";
const E1: &str = "a.v1.Changed";
const E2: &str = "a.v1.Closed";

/// Mały świat: przestrzeń 1 z tożsamością 2, przestrzeń 3 z tożsamością 4, role r1 i r2 albo
/// role nieznane, każdy jako klient i jako usługa.
fn callers() -> Vec<Facts> {
    let roles = [
        FactRoles::of(&[]),
        FactRoles::of(&["r1"]),
        FactRoles::of(&["r2"]),
        FactRoles::of(&["r1", "r2"]),
        FactRoles::Unknown,
    ];
    let mut callers = Vec::new();
    for (id, owner) in [(1, None), (2, Some(1)), (3, None), (4, Some(3))] {
        for set in &roles {
            for kind in [Kind::Client, Kind::Service] {
                callers.push(Facts {
                    id,
                    owner,
                    roles: set.clone(),
                    kind,
                });
            }
        }
    }
    callers
}

fn wants() -> Vec<Want> {
    vec![
        Want::Wake(M1.into()),
        Want::Wake(M2.into()),
        Want::Call(M1.into()),
        Want::Call(M2.into()),
        Want::Subscribe(E1.into()),
        Want::Subscribe(E2.into()),
    ]
}

fn subjects() -> Vec<Subject> {
    vec![
        Subject::Identities(vec![1]),
        Subject::Identities(vec![2]),
        Subject::Identities(vec![2, 3]),
        Subject::Namespaces(vec![1]),
        Subject::Namespaces(vec![3]),
        // Tożsamość 2 nie jest najwyższego poziomu, więc nie wskazuje przestrzeni.
        Subject::Namespaces(vec![2]),
        Subject::Roles(vec!["r1".into()]),
        Subject::Roles(vec!["r1".into(), "r2".into()]),
        Subject::Anyone,
    ]
}

/// Wszystkie niepuste czynności małego świata: `wake` tak albo nie, wywołanie żadne, wszystkie,
/// M1, M2 albo obie, subskrypcja żadna, wszystkie albo E1.
fn whats() -> Vec<(bool, Names, Names)> {
    let calls = [
        Names::None,
        Names::All,
        Names::Some(vec![M1.into()]),
        Names::Some(vec![M2.into()]),
        Names::Some(vec![M1.into(), M2.into()]),
    ];
    let subscribes = [Names::None, Names::All, Names::Some(vec![E1.into()])];
    let mut whats = Vec::new();
    for wake in [false, true] {
        for call in &calls {
            for subscribe in &subscribes {
                if wake || *call != Names::None || *subscribe != Names::None {
                    whats.push((wake, call.clone(), subscribe.clone()));
                }
            }
        }
    }
    whats
}

fn specs(subjects: &[Subject], whats: &[(bool, Names, Names)]) -> Vec<Spec> {
    let mut specs = Vec::new();
    for allow in [true, false] {
        for who in subjects {
            for (wake, call, subscribe) in whats {
                specs.push(Spec {
                    allow,
                    who: who.clone(),
                    wake: *wake,
                    call: call.clone(),
                    subscribe: subscribe.clone(),
                });
            }
        }
    }
    specs
}

fn decision(allow: bool) -> Decision {
    if allow {
        Decision::Allow
    } else {
        Decision::Deny
    }
}

fn check(sets: &[Vec<Spec>]) -> (usize, usize) {
    let callers = callers();
    let wants = wants();
    let (mut allowed, mut denied) = (0, 0);
    for specs in sets {
        let service = policies(std::slice::from_ref(specs));
        for facts in &callers {
            let caller = facts.caller();
            for want in &wants {
                let want_allow = reference(std::slice::from_ref(specs), facts, want);
                assert_eq!(
                    decide(&service, &caller, want.act()),
                    decision(want_allow),
                    "{specs:?} {facts:?} {want:?}"
                );
                if want_allow {
                    allowed += 1
                } else {
                    denied += 1
                }
            }
        }
    }
    (allowed, denied)
}

#[test]
fn every_rule_of_a_small_world_decides_as_the_reference() {
    // 2 skutki × 9 podmiotów × 29 czynności.
    let all = specs(&subjects(), &whats());
    assert_eq!(all.len(), 2 * 9 * 29);
    let sets: Vec<Vec<Spec>> = all.into_iter().map(|spec| vec![spec]).collect();
    let (allowed, denied) = check(&sets);
    assert!(allowed > 0 && denied > 0);
}

#[test]
fn every_pair_of_rules_of_a_smaller_world_decides_as_the_reference() {
    // Pary w obu kolejnościach z czynności, które rozróżniają wake, metodę i zdarzenie.
    let whats = vec![
        (true, Names::None, Names::None),
        (false, Names::All, Names::None),
        (false, Names::Some(vec![M1.into()]), Names::None),
        (false, Names::None, Names::Some(vec![E1.into()])),
        (true, Names::Some(vec![M2.into()]), Names::All),
    ];
    let universe = specs(&subjects(), &whats);
    let mut sets = Vec::new();
    for first in &universe {
        for second in &universe {
            sets.push(vec![first.clone(), second.clone()]);
        }
    }
    let (allowed, denied) = check(&sets);
    assert!(allowed > 0 && denied > 0);
}

fn decide_specs(all: &[Vec<Spec>], facts: &Facts, want: &Want) -> Decision {
    decide(&policies(all), &facts.caller(), want.act())
}

const ROUNDS: u64 = 20_000;

#[test]
fn random_policies_decide_as_the_reference() {
    let mut rng = Rng::new(1);
    let (mut allowed, mut denied) = (0, 0);
    for _ in 0..ROUNDS {
        let all = random_policies(&mut rng);
        let facts = random_facts(&mut rng);
        let want = random_want(&mut rng);
        let want_allow = reference(&all, &facts, &want);
        assert_eq!(
            decide_specs(&all, &facts, &want),
            decision(want_allow),
            "{all:?} {facts:?} {want:?}"
        );
        if want_allow {
            allowed += 1
        } else {
            denied += 1
        }
    }
    assert!(
        allowed > ROUNDS / 20 && denied > ROUNDS / 20,
        "{allowed} {denied}"
    );
}

#[test]
fn the_order_of_rules_and_their_split_into_policies_do_not_change_a_decision() {
    let mut rng = Rng::new(2);
    for _ in 0..ROUNDS {
        let all = random_policies(&mut rng);
        let facts = random_facts(&mut rng);
        let want = random_want(&mut rng);
        let got = decide_specs(&all, &facts, &want);

        let mut merged: Vec<Spec> = all.iter().flatten().cloned().collect();
        rng.shuffle(&mut merged);
        assert_eq!(
            decide_specs(&[merged.clone()], &facts, &want),
            got,
            "{merged:?}"
        );

        let single: Vec<Vec<Spec>> = merged.into_iter().map(|spec| vec![spec]).collect();
        assert_eq!(decide_specs(&single, &facts, &want), got, "{single:?}");
    }
}

#[test]
fn a_deny_never_widens_and_an_allow_never_narrows() {
    let mut rng = Rng::new(3);
    for _ in 0..ROUNDS {
        let mut all = random_policies(&mut rng);
        let facts = random_facts(&mut rng);
        let want = random_want(&mut rng);
        let before = decide_specs(&all, &facts, &want);

        let added = random_spec(&mut rng);
        let at = rng.below(all.len());
        all[at].push(added.clone());
        let after = decide_specs(&all, &facts, &want);

        if added.allow {
            assert!(
                !(before == Decision::Allow && after == Decision::Deny),
                "{all:?}"
            );
        } else {
            assert!(
                !(before == Decision::Deny && after == Decision::Allow),
                "{all:?}"
            );
        }
    }
}

fn spec(allow: bool, who: Subject, wake: bool, call: Names, subscribe: Names) -> Spec {
    Spec {
        allow,
        who,
        wake,
        call,
        subscribe,
    }
}

#[test]
fn no_policies_and_a_policy_without_a_matching_allow_deny() {
    let facts = Facts {
        id: 1,
        owner: None,
        roles: FactRoles::of(&["r1"]),
        kind: Kind::Client,
    };
    let none = Policies::decode(&[]).unwrap();
    for want in wants() {
        assert_eq!(decide(&none, &facts.caller(), want.act()), Decision::Deny);
        assert!(explain(&none, &facts.caller(), want.act()).steps.is_empty());
    }

    let deny_only = policies(&[vec![spec(
        false,
        Subject::Identities(vec![9]),
        true,
        Names::All,
        Names::All,
    )]]);
    for want in wants() {
        assert_eq!(
            decide(&deny_only, &facts.caller(), want.act()),
            Decision::Deny
        );
    }
}

#[test]
fn one_unreadable_policy_makes_the_policies_of_the_service_unreadable() {
    let allow = bytes(
        1,
        7,
        1,
        &[spec(true, Subject::Anyone, true, Names::All, Names::All)],
    );
    let deny = bytes(
        2,
        7,
        1,
        &[spec(false, Subject::Anyone, true, Names::All, Names::All)],
    );
    let mut unreadable = deny.clone();
    unreadable.extend([0x78, 0x01]); // pole 15, nieznane formatowi

    assert!(Policies::decode(&[&allow, &deny]).is_ok());
    let error = Policies::decode(&[&allow, &unreadable]).unwrap_err();
    assert_eq!(error.index, 1);
    assert_eq!(error.error.code(), "unknown_field");
    assert_eq!(Policies::decode(&[&allow]).unwrap().policies().len(), 1);
}

#[test]
fn explain_names_the_matching_rules_of_each_need() {
    let service = policies(&[
        vec![
            spec(true, Subject::Anyone, true, Names::None, Names::None),
            spec(
                true,
                Subject::Namespaces(vec![1]),
                false,
                Names::Some(vec![M1.into()]),
                Names::None,
            ),
        ],
        vec![spec(
            false,
            Subject::Identities(vec![2]),
            false,
            Names::All,
            Names::None,
        )],
    ]);
    let at = |policy, rule| Match { policy, rule };

    let member = Caller::new(
        Identity::Member { id: 2, owner: 1 },
        Roles::Complete(BTreeSet::new()),
        Kind::Client,
    )
    .unwrap();
    let explanation = explain(&service, &member, Act::wake(M1).unwrap());
    assert_eq!(explanation.steps.len(), 2);
    assert_eq!(explanation.steps[0].need, Need::Wake);
    assert_eq!(explanation.steps[0].allows, vec![at(0, 0)]);
    assert!(explanation.steps[0].denies.is_empty());
    assert!(explanation.steps[0].allowed());
    assert_eq!(explanation.steps[1].need, Need::Call(M1));
    assert_eq!(explanation.steps[1].allows, vec![at(0, 1)]);
    assert_eq!(explanation.steps[1].denies, vec![at(1, 0)]);
    assert!(!explanation.steps[1].allowed());
    assert_eq!(explanation.decision(), Decision::Deny);

    let top = Caller::new(
        Identity::TopLevel(1),
        Roles::Complete(BTreeSet::new()),
        Kind::Client,
    )
    .unwrap();
    let explanation = explain(&service, &top, Act::wake(M1).unwrap());
    assert!(explanation.steps.iter().all(|step| step.allowed()));
    assert_eq!(explanation.decision(), Decision::Allow);
    assert!(!explanation.roles_unknown);

    // Przy rolach nieznanych wyjaśnienie mówi, że dopasowania reguł dla ról są założeniem:
    // zakaz dla roli stoi w denies, a zgoda dla roli nie stoi w allows.
    let by_role = policies(&[vec![
        spec(
            true,
            Subject::Roles(vec!["r1".into()]),
            false,
            Names::All,
            Names::None,
        ),
        spec(true, Subject::Anyone, false, Names::All, Names::None),
        spec(
            false,
            Subject::Roles(vec!["r2".into()]),
            false,
            Names::All,
            Names::None,
        ),
    ]]);
    let unknown = Caller::new(Identity::TopLevel(1), Roles::Unknown, Kind::Client).unwrap();
    let explanation = explain(&by_role, &unknown, Act::call(M1).unwrap());
    assert!(explanation.roles_unknown);
    assert_eq!(explanation.steps[0].allows, vec![at(0, 1)]);
    assert_eq!(explanation.steps[0].denies, vec![at(0, 2)]);
    assert_eq!(explanation.decision(), Decision::Deny);
    let none = Policies::decode(&[]).unwrap();
    assert!(explain(&none, &unknown, Act::call(M1).unwrap()).roles_unknown);
}

#[test]
fn a_caller_has_facts_the_chain_gives() {
    let none = || Roles::Complete(BTreeSet::new());
    let member = |id, owner| Identity::Member { id, owner };
    assert_eq!(
        Caller::new(Identity::TopLevel(0), none(), Kind::Client),
        Err(CallerError::Zero)
    );
    assert_eq!(
        Caller::new(member(0, 1), none(), Kind::Client),
        Err(CallerError::Zero)
    );
    assert_eq!(
        Caller::new(member(2, 0), none(), Kind::Client),
        Err(CallerError::Zero)
    );
    assert_eq!(
        Caller::new(member(2, 2), none(), Kind::Service),
        Err(CallerError::OwnsItself)
    );
    for role in ["anyone", "Client", "client ", ""] {
        assert_eq!(
            Caller::new(
                Identity::TopLevel(1),
                Roles::Complete([role.to_string()].into()),
                Kind::Client
            ),
            Err(CallerError::Role),
            "{role:?}"
        );
    }

    let caller = Caller::new(
        member(2, 1),
        Roles::Complete(["r1".to_string()].into()),
        Kind::Service,
    )
    .unwrap();
    assert_eq!(caller.id(), 2);
    assert_eq!(caller.namespace(), 1);
    assert_eq!(caller.identity(), member(2, 1));
    assert_eq!(caller.kind(), Kind::Service);
    assert_eq!(caller.roles(), &Roles::Complete(["r1".to_string()].into()));

    // Role nieznane nie mają składni do sprawdzenia, a fakty o tożsamości dalej obowiązują.
    let unknown = Caller::new(member(2, 1), Roles::Unknown, Kind::Client).unwrap();
    assert_eq!(unknown.roles(), &Roles::Unknown);
    assert_eq!(
        Caller::new(member(2, 2), Roles::Unknown, Kind::Client),
        Err(CallerError::OwnsItself)
    );

    let top = Caller::new(Identity::TopLevel(3), none(), Kind::Client).unwrap();
    assert_eq!((top.id(), top.namespace()), (3, 3));
}

#[test]
fn an_act_names_a_method_or_an_event_of_fw_277() {
    for method in [
        "",
        "Ask",
        "/a.S/Ask ",
        "//a.S/Ask",
        "/a.S/",
        "/S/Ask",
        "/a.S/A/b",
    ] {
        assert_eq!(Act::wake(method), Err(ActError), "{method:?}");
        assert_eq!(Act::call(method), Err(ActError), "{method:?}");
    }
    for event in ["", "Changed", "a..Changed", "/a.Changed", "a.Changed "] {
        assert_eq!(Act::subscribe(event), Err(ActError), "{event:?}");
    }

    assert_eq!(
        Act::wake(M1).unwrap().needs(),
        vec![Need::Wake, Need::Call(M1)]
    );
    assert_eq!(Act::call(M1).unwrap().needs(), vec![Need::Call(M1)]);
    assert_eq!(
        Act::subscribe(E1).unwrap().needs(),
        vec![Need::Subscribe(E1)]
    );
}
