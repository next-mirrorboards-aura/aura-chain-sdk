//! Dekoder pod bajtami od najemcy: nie panikuje, przyjmuje tylko kodowanie kanoniczne, każda
//! przyjęta polityka mieści się w granicach, a największe polityki w granicach przechodzą
//! szybko.

mod common;

use std::time::{Duration, Instant};

use aura_policy::proto::aura::policy::v1::ActionPolicy;
use aura_policy::{MAX_POLICY_BYTES, Policy, PolicyError, Scope, Who};
use buffa::Message;
use common::Rng;
use common::{Names, Spec, Subject, Vectors, bytes};

/// Identyfikator proto, sprawdzony tu po znakach, niezależnie od silnika.
fn identifier(part: &str) -> bool {
    let mut chars = part.chars();
    matches!(chars.next(), Some('a'..='z' | 'A'..='Z' | '_'))
        && chars.all(|c| matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '_'))
}

fn full_name(name: &str) -> bool {
    let parts: Vec<&str> = name.split('.').collect();
    parts.len() >= 2 && parts.iter().all(|part| identifier(part))
}

/// Granice z komentarzy proto i FW-277, zapisane tu drugi raz, niezależnie od silnika.
fn method(name: &str) -> bool {
    let parts: Vec<&str> = name.split('/').collect();
    name.len() <= 256
        && parts.len() == 3
        && parts[0].is_empty()
        && full_name(parts[1])
        && identifier(parts[2])
}

fn event(name: &str) -> bool {
    name.len() <= 256 && full_name(name)
}

fn role(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| matches!(c, 'a'..='z' | '0'..='9' | '-'))
        && !name.ends_with('-')
        && !name.contains("--")
        && name != "anyone"
}

fn list(len: usize) -> bool {
    (1..=256).contains(&len)
}

/// Sprawdza, że przyjęta polityka mieści się w granicach i że jej bajty są kanoniczne.
fn within_bounds(bytes: &[u8], policy: &Policy) {
    assert!(bytes.len() <= 65536);
    assert!(policy.id() != 0 && policy.owner() != 0 && policy.version() != 0);
    assert!((1..=64).contains(&policy.rules().len()));
    for rule in policy.rules() {
        match rule.who() {
            Who::Identities(ids) | Who::Namespaces(ids) => {
                assert!(list(ids.len()) && !ids.contains(&0));
            }
            Who::Participants(roles) => {
                assert!(list(roles.len()) && roles.iter().all(|r| role(r)));
            }
            Who::Anyone => {}
        }
        let what = rule.what();
        assert!(what.wake() || what.call().is_some() || what.subscribe().is_some());
        if let Some(Scope::Names(names)) = what.call() {
            assert!(list(names.len()) && names.iter().all(|n| method(n)));
        }
        if let Some(Scope::Names(names)) = what.subscribe() {
            assert!(list(names.len()) && names.iter().all(|n| event(n)));
        }
    }
}

fn decode(bytes: &[u8]) -> bool {
    match Policy::decode(bytes) {
        Ok(policy) => {
            within_bounds(bytes, &policy);
            let message = ActionPolicy::decode_from_slice(bytes).unwrap();
            assert_eq!(
                message.encode_to_vec(),
                bytes,
                "accepted bytes are canonical"
            );
            true
        }
        Err(_) => false,
    }
}

#[test]
fn random_bytes_never_panic_and_any_policy_they_make_is_within_bounds() {
    let mut rng = Rng::new(4);
    for _ in 0..100_000 {
        let length = rng.below(64);
        let bytes: Vec<u8> = (0..length).map(|_| rng.next() as u8).collect();
        decode(&bytes);
    }
    for _ in 0..200 {
        let length = rng.below(MAX_POLICY_BYTES + 2);
        let bytes: Vec<u8> = (0..length).map(|_| rng.next() as u8).collect();
        decode(&bytes);
    }
}

#[test]
fn mutated_vectors_never_panic_and_any_policy_they_make_is_within_bounds() {
    let seeds: Vec<Vec<u8>> = Vectors::load().shape.iter().map(|v| v.bytes()).collect();

    let mut rng = Rng::new(5);
    let mut accepted = 0;
    for round in 0..100_000 {
        let mut bytes = seeds[round % seeds.len()].clone();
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
        if decode(&bytes) {
            accepted += 1;
        }
    }
    // Mutacje mają też dawać polityki, które dekoder przyjmuje, bo inaczej test sprawdzałby tylko
    // odmowy; kodowanie kanoniczne odrzuca większość z nich (około 0,8%).
    assert!(accepted > 500, "{accepted}");
}

fn largest_roles_policy() -> Vec<u8> {
    let roles: Vec<String> = (0..256)
        .map(|i| {
            format!(
                "{}{}",
                (b'a' + (i / 26) as u8) as char,
                (b'a' + (i % 26) as u8) as char
            )
        })
        .collect();
    let rule = Spec {
        allow: true,
        who: Subject::Roles(roles),
        wake: true,
        call: Names::None,
        subscribe: Names::None,
    };
    let mut specs = Vec::new();
    while bytes(1, 1, 1, &[specs.clone(), vec![rule.clone()]].concat()).len() <= MAX_POLICY_BYTES
        && specs.len() < 64
    {
        specs.push(rule.clone());
    }
    bytes(1, 1, 1, &specs)
}

#[test]
fn the_largest_policies_within_the_bounds_decode() {
    let roles = largest_roles_policy();
    assert!(roles.len() > MAX_POLICY_BYTES - 1024, "{}", roles.len());
    assert!(decode(&roles));

    // Najdłuższe nazwy metod, tyle, ile wejdzie.
    let methods_rule = |names: Vec<String>| Spec {
        allow: true,
        who: Subject::Anyone,
        wake: false,
        call: Names::Some(names),
        subscribe: Names::None,
    };
    let method = |i: usize| format!("/a.S/M{i:0>250}");
    let mut names = Vec::new();
    while bytes(
        1,
        1,
        1,
        &[methods_rule(
            [names.clone(), vec![method(names.len())]].concat(),
        )],
    )
    .len()
        <= MAX_POLICY_BYTES
    {
        names.push(method(names.len()));
    }
    assert!(decode(&bytes(1, 1, 1, &[methods_rule(names)])));
}

/// Dekodowanie najgorszych wejść w granicy rozmiaru trwa ułamek sekundy także bez optymalizacji.
fn quick(bytes: &[u8]) -> Result<Policy, PolicyError> {
    let start = Instant::now();
    let result = Policy::decode(bytes);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    result
}

/// `memory` nie zachodzi w granicy rozmiaru: najwięcej pamięci na bajt wejścia biorą puste
/// reguły, a 32 765 z nich w 64 KiB dostaje kod kształtu jak w Go, szybko.
#[test]
fn the_most_empty_rules_within_the_size_take_no_more_memory_than_allowed_and_little_time() {
    let mut bytes = vec![0x08, 0x01, 0x10, 0x01, 0x18, 0x01];
    while bytes.len() + 2 <= MAX_POLICY_BYTES {
        bytes.extend([0x22, 0x00]);
    }
    assert_eq!(quick(&bytes), Err(PolicyError::RuleCount));
    // Bez nagłówka pustych reguł mieści się jedna więcej.
    let rules = [0x22, 0x00].repeat(MAX_POLICY_BYTES / 2);
    assert_eq!(quick(&rules), Err(PolicyError::Zero("id")));
    assert!(quick(&largest_roles_policy()).is_ok());
}

fn ld(field: u8, bytes: &[u8]) -> Vec<u8> {
    assert!(bytes.len() < 128);
    [vec![field << 3 | 2, bytes.len() as u8], bytes.to_vec()].concat()
}

#[test]
fn groups_in_unknown_fields_are_refused_quickly_at_every_depth() {
    // Pole 15 jako grupa (typ 3) zagnieżdżona tyle razy, ile wejdzie.
    let mut bytes = vec![0x08, 0x01, 0x10, 0x01, 0x18, 0x01];
    while bytes.len() < MAX_POLICY_BYTES {
        bytes.push(0x7b);
    }
    assert_eq!(
        quick(&bytes).map_err(|e| e.code()).err(),
        Some("unknown_field")
    );

    // Pusta grupa pola 15 w polityce, regule, czynnościach i liście metod.
    let group = [0x7b, 0x7c];
    let head = [0x08, 0x01, 0x10, 0x01, 0x18, 0x01];
    let rule = |what: &[u8]| [vec![0x08, 0x01], ld(5, b""), ld(6, what)].concat();
    for (depth, policy) in [
        [&head[..], &ld(4, &rule(&ld(2, b""))), &group].concat(),
        [
            &head[..],
            &ld(4, &[rule(&ld(2, b"")), group.to_vec()].concat()),
        ]
        .concat(),
        [
            &head[..],
            &ld(4, &rule(&[ld(2, b""), group.to_vec()].concat())),
        ]
        .concat(),
        [
            &head[..],
            &ld(
                4,
                &rule(&ld(3, &[ld(1, b"/a.S/M"), group.to_vec()].concat())),
            ),
        ]
        .concat(),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            quick(&policy).map_err(|e| e.code()).err(),
            Some("unknown_field"),
            "{depth}"
        );
    }
}
