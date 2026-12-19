//! Ocena: wyczerpujące sprawdzenie małego świata względem oceny wzorcowej, własności na losowych
//! politykach, wyjaśnienie decyzji i fakty o dzwoniącym.

mod common;

use std::collections::BTreeSet;

use aura_policy::{
    Act, Caller, CallerError, Decision, Match, Need, Policy, decide, explain,
};
use common::{Names, Rng, Spec, Subject, Want, Who, policy, reference};

const M1: &str = "/a.v1.S/One";
const M2: &str = "/a.v1.S/Two";
const E1: &str = "a.v1.Changed";
const E2: &str = "a.v1.Closed";

/// Mały świat: przestrzeń 1 z tożsamością 2, przestrzeń 3 z tożsamością 4, role r1 i r2.
fn callers() -> Vec<Who> {
    let roles: [&[&str]; 4] = [&[], &["r1"], &["r2"], &["r1", "r2"]];
    let mut callers = Vec::new();
    for (identity, owner) in [(1, None), (2, Some(1)), (3, None), (4, Some(3))] {
        for set in roles {
            callers.push(Who {
                identity,
                owner,
                roles: set.iter().map(|r| r.to_string()).collect(),
            });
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

/// Wszystkie reguły małego świata: podmioty × czynności × skutki.
fn universe() -> Vec<Spec> {
    let subjects = vec![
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
    ];
    let whats = [
        (true, Names::None, Names::None),
        (false, Names::All, Names::None),
        (false, Names::Some(vec![M1.into()]), Names::None),
        (false, Names::None, Names::Some(vec![E1.into()])),
        (false, Names::None, Names::All),
        (true, Names::Some(vec![M1.into()]), Names::None),
    ];

    let mut specs = Vec::new();
    for allow in [true, false] {
        for who in &subjects {
            for (wake, call, subscribe) in &whats {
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
    if allow { Decision::Allow } else { Decision::Deny }
}

#[test]
fn every_policy_of_up_to_two_rules_in_a_small_world_decides_as_the_reference() {
    let universe = universe();
    let callers = callers();
    let wants = wants();

    let mut sets: Vec<Vec<Spec>> = universe.iter().map(|spec| vec![spec.clone()]).collect();
    for first in &universe {
        for second in &universe {
            sets.push(vec![first.clone(), second.clone()]);
        }
    }

    let (mut allowed, mut denied) = (0, 0);
    for specs in &sets {
        let policies = [policy(1, 1, specs)];
        for who in &callers {
            let caller = who.caller();
            for want in &wants {
                let want_allow = reference(std::slice::from_ref(specs), who, want);
                assert_eq!(
                    decide(&policies, &caller, want.act()),
                    decision(want_allow),
                    "{specs:?} {who:?} {want:?}"
                );
                if want_allow { allowed += 1 } else { denied += 1 }
            }
        }
    }
    assert!(allowed > 0 && denied > 0);
}

/// Losowa reguła nad większym światem niż mały: 8 tożsamości, 3 role, 3 metody, 2 zdarzenia.
fn random_spec(rng: &mut Rng) -> Spec {
    let ids = |rng: &mut Rng| {
        let mut set = BTreeSet::new();
        for _ in 0..=rng.below(3) {
            set.insert(1 + rng.below(8) as u64);
        }
        set.into_iter().collect::<Vec<_>>()
    };
    let names = |rng: &mut Rng, all: &[&str]| match rng.below(3) {
        0 => Names::None,
        1 => Names::All,
        _ => {
            let mut set = BTreeSet::new();
            for _ in 0..=rng.below(all.len()) {
                set.insert(rng.pick(all).to_string());
            }
            Names::Some(set.into_iter().collect())
        }
    };

    loop {
        let who = match rng.below(4) {
            0 => Subject::Identities(ids(rng)),
            1 => Subject::Namespaces(ids(rng)),
            2 => {
                let mut set = BTreeSet::new();
                for _ in 0..=rng.below(2) {
                    set.insert(rng.pick(&["r1", "r2", "r3"]).to_string());
                }
                Subject::Roles(set.into_iter().collect())
            }
            _ => Subject::Anyone,
        };
        let spec = Spec {
            allow: rng.chance(),
            who,
            wake: rng.chance(),
            call: names(rng, &[M1, M2, "/b.v1.T/Three"]),
            subscribe: names(rng, &[E1, E2]),
        };
        if spec.wake || spec.call != Names::None || spec.subscribe != Names::None {
            return spec;
        }
    }
}

fn random_who(rng: &mut Rng) -> Who {
    let identity = 1 + rng.below(8) as u64;
    // Tożsamości 1..=4 są najwyższego poziomu, 5..=8 należą do 1..=4.
    let owner = (identity > 4).then(|| identity - 4);
    let mut roles = BTreeSet::new();
    for _ in 0..rng.below(3) {
        roles.insert(rng.pick(&["r1", "r2", "r3", "r4"]).to_string());
    }
    Who {
        identity,
        owner,
        roles: roles.into_iter().collect(),
    }
}

fn random_want(rng: &mut Rng) -> Want {
    match rng.below(3) {
        0 => Want::Wake(rng.pick(&[M1, M2, "/b.v1.T/Three", "/c.v1.U/Four"]).to_string()),
        1 => Want::Call(rng.pick(&[M1, M2, "/b.v1.T/Three", "/c.v1.U/Four"]).to_string()),
        _ => Want::Subscribe(rng.pick(&[E1, E2, "a.v1.Other"]).to_string()),
    }
}

fn random_policies(rng: &mut Rng) -> Vec<Vec<Spec>> {
    (0..1 + rng.below(3))
        .map(|_| (0..1 + rng.below(6)).map(|_| random_spec(rng)).collect())
        .collect()
}

fn decide_specs(policies: &[Vec<Spec>], who: &Who, want: &Want) -> Decision {
    let policies: Vec<Policy> = policies.iter().map(|specs| policy(7, 1, specs)).collect();
    decide(&policies, &who.caller(), want.act())
}

const ROUNDS: u64 = 20_000;

#[test]
fn random_policies_decide_as_the_reference() {
    let mut rng = Rng::new(1);
    let (mut allowed, mut denied) = (0, 0);
    for _ in 0..ROUNDS {
        let policies = random_policies(&mut rng);
        let who = random_who(&mut rng);
        let want = random_want(&mut rng);
        let want_allow = reference(&policies, &who, &want);
        assert_eq!(
            decide_specs(&policies, &who, &want),
            decision(want_allow),
            "{policies:?} {who:?} {want:?}"
        );
        if want_allow { allowed += 1 } else { denied += 1 }
    }
    assert!(allowed > ROUNDS / 20 && denied > ROUNDS / 20, "{allowed} {denied}");
}

#[test]
fn the_order_of_rules_and_their_split_into_policies_do_not_change_a_decision() {
    let mut rng = Rng::new(2);
    for _ in 0..ROUNDS {
        let policies = random_policies(&mut rng);
        let who = random_who(&mut rng);
        let want = random_want(&mut rng);
        let got = decide_specs(&policies, &who, &want);

        let mut all: Vec<Spec> = policies.iter().flatten().cloned().collect();
        rng.shuffle(&mut all);
        assert_eq!(decide_specs(&[all.clone()], &who, &want), got, "{all:?}");

        let single: Vec<Vec<Spec>> = all.into_iter().map(|spec| vec![spec]).collect();
        assert_eq!(decide_specs(&single, &who, &want), got, "{single:?}");
    }
}

#[test]
fn a_deny_never_widens_and_an_allow_never_narrows() {
    let mut rng = Rng::new(3);
    for _ in 0..ROUNDS {
        let mut policies = random_policies(&mut rng);
        let who = random_who(&mut rng);
        let want = random_want(&mut rng);
        let before = decide_specs(&policies, &who, &want);

        let mut added = random_spec(&mut rng);
        let at = rng.below(policies.len());
        added.allow = rng.chance();
        policies[at].push(added.clone());
        let after = decide_specs(&policies, &who, &want);

        if added.allow {
            assert!(!(before == Decision::Allow && after == Decision::Deny), "{policies:?}");
        } else {
            assert!(!(before == Decision::Deny && after == Decision::Allow), "{policies:?}");
        }
    }
}

#[test]
fn no_policies_and_a_policy_without_a_matching_allow_deny() {
    let who = Who {
        identity: 1,
        owner: None,
        roles: vec!["r1".into()],
    };
    for want in wants() {
        assert_eq!(decide(&[], &who.caller(), want.act()), Decision::Deny);
        assert!(explain(&[], &who.caller(), want.act()).steps.is_empty());
    }

    let deny_only = policy(
        1,
        1,
        &[Spec {
            allow: false,
            who: Subject::Identities(vec![9]),
            wake: true,
            call: Names::All,
            subscribe: Names::All,
        }],
    );
    for want in wants() {
        assert_eq!(decide(std::slice::from_ref(&deny_only), &who.caller(), want.act()), Decision::Deny);
    }
}

#[test]
fn explain_names_the_matching_rules_of_each_need() {
    let allow_wake = Spec {
        allow: true,
        who: Subject::Anyone,
        wake: true,
        call: Names::None,
        subscribe: Names::None,
    };
    let allow_call = Spec {
        allow: true,
        who: Subject::Namespaces(vec![1]),
        wake: false,
        call: Names::Some(vec![M1.into()]),
        subscribe: Names::None,
    };
    let deny_call = Spec {
        allow: false,
        who: Subject::Identities(vec![2]),
        wake: false,
        call: Names::All,
        subscribe: Names::None,
    };
    let policies = [
        policy(1, 1, &[allow_wake, allow_call]),
        policy(1, 1, &[deny_call]),
    ];
    let at = |policy, rule| Match { policy, rule };

    let member = Caller::new(2, Some(1), BTreeSet::new()).unwrap();
    let explanation = explain(&policies, &member, Act::Wake { method: M1 });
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

    let top = Caller::new(1, None, BTreeSet::new()).unwrap();
    let explanation = explain(&policies, &top, Act::Wake { method: M1 });
    assert!(explanation.steps.iter().all(|step| step.allowed()));
    assert_eq!(explanation.decision(), Decision::Allow);
}

#[test]
fn a_caller_has_facts_the_chain_gives() {
    let none = BTreeSet::new;
    assert_eq!(Caller::new(0, None, none()), Err(CallerError::Zero));
    assert_eq!(Caller::new(0, Some(1), none()), Err(CallerError::Zero));
    assert_eq!(Caller::new(2, Some(0), none()), Err(CallerError::Zero));
    assert_eq!(Caller::new(2, Some(2), none()), Err(CallerError::OwnsItself));

    let caller = Caller::new(2, Some(1), ["r1".to_string()].into()).unwrap();
    assert_eq!(caller.identity(), 2);
    assert_eq!(caller.owner(), Some(1));
    assert!(caller.roles().contains("r1"));
}
