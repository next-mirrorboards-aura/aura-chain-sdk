//! Dekoder pod bajtami od najemcy: nie panikuje, każda przyjęta polityka mieści się w granicach,
//! a największe polityki w granicach przechodzą.

mod common;

use aura_policy::proto::aura::policy::v1::ActionPolicy;
use aura_policy::{
    MAX_ENTRIES, MAX_POLICY_BYTES, MAX_RULES, Policy, PolicyError, Scope, Who, is_event,
    is_method, is_role,
};
use buffa::Message;
use common::{Names, Rng, Spec, Subject, Vectors, bytes_of, proto};

/// Sprawdza, że przyjęta polityka mieści się w granicach z komentarzy proto.
fn within_bounds(policy: &Policy) {
    assert!(policy.owner() != 0 && policy.version() != 0);
    assert!((1..=MAX_RULES).contains(&policy.rules().len()));
    for rule in policy.rules() {
        match rule.who() {
            Who::Identities(ids) | Who::Namespaces(ids) => {
                assert!((1..=MAX_ENTRIES).contains(&ids.len()));
                assert!(!ids.contains(&0));
            }
            Who::Participants(roles) => {
                assert!((1..=MAX_ENTRIES).contains(&roles.len()));
                assert!(roles.iter().all(|role| is_role(role)));
            }
            Who::Anyone => {}
        }
        let what = rule.what();
        assert!(what.wake() || what.call().is_some() || what.subscribe().is_some());
        if let Some(Scope::Names(names)) = what.call() {
            assert!((1..=MAX_ENTRIES).contains(&names.len()));
            assert!(names.iter().all(|name| is_method(name)));
        }
        if let Some(Scope::Names(names)) = what.subscribe() {
            assert!((1..=MAX_ENTRIES).contains(&names.len()));
            assert!(names.iter().all(|name| is_event(name)));
        }
    }
}

fn decode(bytes: &[u8]) {
    if let Ok(policy) = Policy::decode(bytes) {
        within_bounds(&policy);
    }
}

#[test]
fn random_bytes_never_panic_and_any_policy_they_make_is_within_bounds() {
    let mut rng = Rng::new(4);
    for _ in 0..200_000 {
        let length = rng.below(64);
        let bytes: Vec<u8> = (0..length).map(|_| rng.next() as u8).collect();
        decode(&bytes);
    }
}

#[test]
fn mutated_vectors_never_panic_and_any_policy_they_make_is_within_bounds() {
    let seeds: Vec<Vec<u8>> = Vectors::load()
        .shape
        .iter()
        .map(bytes_of)
        .filter(|bytes| bytes.len() <= 4096)
        .collect();

    let mut rng = Rng::new(5);
    let mut accepted = 0;
    for _ in 0..200_000 {
        let mut bytes = rng.pick(&seeds).clone();
        for _ in 0..=rng.below(4) {
            match rng.below(4) {
                0 if !bytes.is_empty() => {
                    let at = rng.below(bytes.len());
                    bytes[at] = rng.next() as u8;
                }
                1 if !bytes.is_empty() => {
                    let at = rng.below(bytes.len());
                    bytes[at] ^= 1 << rng.below(8);
                }
                2 => {
                    let at = rng.below(bytes.len() + 1);
                    bytes.insert(at, rng.next() as u8);
                }
                _ => bytes.truncate(rng.below(bytes.len() + 1)),
            }
        }
        if Policy::decode(&bytes).is_ok() {
            accepted += 1;
        }
        decode(&bytes);
    }
    // Mutacje mają też dawać polityki, które dekoder przyjmuje, bo inaczej test sprawdzałby tylko
    // odmowy.
    assert!(accepted > 1000, "{accepted}");
}

#[test]
fn the_largest_policies_within_the_bounds_decode() {
    // Najwięcej wpisów: reguły z 256 rolami po dwa, trzy znaki, aż do granicy rozmiaru.
    let roles: Vec<String> = (0..MAX_ENTRIES)
        .map(|i| format!("{}{}", (b'a' + (i / 26) as u8) as char, (b'a' + (i % 26) as u8) as char))
        .collect();
    let rule = Spec {
        allow: true,
        who: Subject::Roles(roles),
        wake: true,
        call: Names::None,
        subscribe: Names::None,
    };
    let mut specs = Vec::new();
    while proto(1, 1, &[specs.clone(), vec![rule.clone()]].concat()).encode_to_vec().len()
        <= MAX_POLICY_BYTES
        && specs.len() < MAX_RULES
    {
        specs.push(rule.clone());
    }
    let bytes = proto(1, 1, &specs).encode_to_vec();
    assert!(bytes.len() > MAX_POLICY_BYTES - 1024, "{}", bytes.len());
    within_bounds(&Policy::decode(&bytes).unwrap());

    // Najwięcej reguł: 64 reguły z 256 metodami o długości granicy nie zmieszczą się w 64 KiB,
    // więc tyle metod, ile wejdzie.
    let method = |i: usize| format!("/a.S/M{i:0>250}");
    let mut names = Vec::new();
    while proto(1, 1, &[methods_rule(&[names.clone(), vec![method(names.len())]].concat())])
        .encode_to_vec()
        .len()
        <= MAX_POLICY_BYTES
    {
        names.push(method(names.len()));
    }
    within_bounds(&Policy::decode(&proto(1, 1, &[methods_rule(&names)]).encode_to_vec()).unwrap());
}

fn methods_rule(names: &[String]) -> Spec {
    Spec {
        allow: true,
        who: Subject::Anyone,
        wake: false,
        call: Names::Some(names.to_vec()),
        subscribe: Names::None,
    }
}

#[test]
fn many_empty_rules_within_the_size_are_too_large_not_slow() {
    // 32 767 pustych reguł mieści się w 64 KiB, ale zajęłoby wielokrotność ich bajtów w pamięci.
    let mut bytes = vec![0x08, 0x01, 0x10, 0x01];
    while bytes.len() + 2 <= MAX_POLICY_BYTES {
        bytes.extend([0x1a, 0x00]);
    }
    assert_eq!(Policy::decode(&bytes), Err(PolicyError::TooLarge));
}

#[test]
fn a_policy_made_in_code_with_unknown_fields_is_unreadable() {
    let rule = Spec {
        allow: true,
        who: Subject::Anyone,
        wake: true,
        call: Names::All,
        subscribe: Names::All,
    };
    let clean = proto(1, 1, std::slice::from_ref(&rule));
    assert!(Policy::from_proto(&clean).is_ok());

    let unknown = {
        let mut message = ActionPolicy::default();
        message
            .merge_from_slice(&[0x48, 0x01])
            .expect("an unknown varint field");
        message.__buffa_unknown_fields
    };

    let mut top = clean.clone();
    top.__buffa_unknown_fields = unknown.clone();
    let mut in_rule = clean.clone();
    in_rule.rules[0].__buffa_unknown_fields = unknown.clone();
    let mut in_what = clean.clone();
    in_what.rules[0]
        .what
        .as_option_mut()
        .expect("the actions of the rule")
        .__buffa_unknown_fields = unknown.clone();

    for message in [top, in_rule, in_what] {
        assert_eq!(Policy::from_proto(&message), Err(PolicyError::UnknownField));
    }
}

#[test]
fn deeply_nested_groups_in_an_unknown_field_are_malformed_not_a_stack_overflow() {
    // Pole 9 jako grupa (typ 3) zagnieżdżona 100 000 razy, za początkiem poprawnej polityki.
    let mut bytes = vec![0x08, 0x01, 0x10, 0x01];
    bytes.extend(std::iter::repeat_n(0x4b, 100_000).take(MAX_POLICY_BYTES - 8));
    assert!(matches!(Policy::decode(&bytes), Err(PolicyError::Malformed(_))));
}
