//! Wektory silnika w `testdata/policy/vectors.json`: plik piszą przypadki z tego testu
//! (`AURA_POLICY_UPDATE_VECTORS=1 cargo test -p aura-policy --test vectors the_vectors_file`), a testy tu i w Go
//! sprawdzają na nim kształt polityk z bajtów i decyzje.

mod common;

use aura_policy::{
    Decision, MAX_ENTRIES, MAX_NAME_BYTES, MAX_POLICY_BYTES, MAX_RULES, Policy, decide,
};
use common::{DIFFERENTIAL, LIMITS, Limits, Rng, VECTORS, Vectors};
use serde_json::{Value, json};

const ASK: &str = "/xboards.opiekun.v1.Opiekun/Ask";
const WATCH: &str = "/xboards.opiekun.v1.Opiekun/Watch";
const EVENT: &str = "xboards.opiekun.v1.CaseChanged";

const DESCRIPTION: &str = "The action policy engine aura.policy.v1 (FW-249...FW-262, FW-277). \
shape: a policy as proto JSON (policy) with its canonical bytes (hex), as bytes alone (hex) or \
as that many zero bytes (zeros), and the code of its shape error or null; the bytes of a policy \
in proto JSON are written by hand, so every encoder must give exactly them, and bytes are read \
only when they are the canonical encoding of what they decode to. decide: the policies \
of a service as proto JSON, the caller (owner null for a top-level identity, roles in the objects \
of the service, or the text unknown when the guard does not know them until KP6: then only what every \
set of roles allows is allowed, an allow for a role covers no caller and a deny for a role every \
caller; kind is client for a client of the identity and service for the running service itself, \
which an allow for a namespace does not cover and a deny for a namespace does) and the act: wake and call with the full gRPC path of a method, subscribe with \
the full proto name of an event. The numbers stand for mania 10, mania/opiekun 11, \
zamienmieszkanie 20, zamienmieszkanie/stazysta 21, zamienmieszkanie/agent 22, mania-x 30, \
jan 40. The aura-policy test vectors writes this file (AURA_POLICY_UPDATE_VECTORS=1); the Rust \
crate and the Go module of policies check against it.";

// Polityki jako JSON proto.

fn policy_json(id: u64, owner: u64, version: u64, rules: Vec<Value>) -> Value {
    json!({
        "id": id.to_string(),
        "owner": owner.to_string(),
        "version": version.to_string(),
        "rules": rules,
    })
}

fn p(rules: Vec<Value>) -> Value {
    policy_json(1, 10, 1, rules)
}

#[derive(Clone)]
enum N {
    No,
    All,
    Some(Vec<String>),
}

fn names(list: &[&str]) -> N {
    N::Some(list.iter().map(|name| name.to_string()).collect())
}

fn rule(effect: &str, who: Value, wake: bool, call: N, subscribe: N) -> Value {
    let mut what = serde_json::Map::new();
    if wake {
        what.insert("wake".into(), json!(true));
    }
    match call {
        N::No => {}
        N::All => {
            what.insert("callAll".into(), json!({}));
        }
        N::Some(list) => {
            what.insert("callMethods".into(), json!({ "names": list }));
        }
    }
    match subscribe {
        N::No => {}
        N::All => {
            what.insert("subscribeAll".into(), json!({}));
        }
        N::Some(list) => {
            what.insert("subscribeEvents".into(), json!({ "names": list }));
        }
    }

    let mut rule = serde_json::Map::new();
    rule.insert(
        "effect".into(),
        json!(format!("EFFECT_{}", effect.to_uppercase())),
    );
    let (key, value) = who.as_object().unwrap().iter().next().unwrap();
    rule.insert(key.clone(), value.clone());
    rule.insert("what".into(), Value::Object(what));
    Value::Object(rule)
}

fn ids(list: impl IntoIterator<Item = u64>) -> Value {
    let list: Vec<String> = list.into_iter().map(|id| id.to_string()).collect();
    json!({ "identities": { "ids": list } })
}

fn namespaces(list: impl IntoIterator<Item = u64>) -> Value {
    let list: Vec<String> = list.into_iter().map(|id| id.to_string()).collect();
    json!({ "namespaces": { "ids": list } })
}

fn roles(list: &[&str]) -> Value {
    json!({ "participants": { "roles": list } })
}

fn anyone() -> Value {
    json!({ "anyone": {} })
}

fn call_all(effect: &str, who: Value) -> Value {
    rule(effect, who, false, N::All, N::No)
}

// Bajty protobuf dla wektorów, których nie da się zapisać jako JSON proto.

fn varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

fn tag(field: u64, wire: u64) -> Vec<u8> {
    varint(field << 3 | wire)
}

fn ld(field: u64, bytes: &[u8]) -> Vec<u8> {
    [tag(field, 2), varint(bytes.len() as u64), bytes.to_vec()].concat()
}

fn vi(field: u64, n: u64) -> Vec<u8> {
    [tag(field, 0), varint(n)].concat()
}

/// Pole nieznane formatowi `v1`.
fn unknown() -> Vec<u8> {
    vi(15, 1)
}

/// Lista numerów w zapisie spakowanym, jak w kodowaniu kanonicznym.
fn packed(ids: &[u64]) -> Vec<u8> {
    ld(
        1,
        &ids.iter().flat_map(|&id| varint(id)).collect::<Vec<_>>(),
    )
}

/// Reguła „zgoda dla każdego na wszystkie wywołania” z podmiotem `who` i czynnościami `what`.
fn wire_rule(who: &[u8], what: &[u8]) -> Vec<u8> {
    [vi(1, 1), who.to_vec(), ld(6, what)].concat()
}

fn wire_policy(rules: &[Vec<u8>], tail: &[u8]) -> Vec<u8> {
    let mut bytes = [vi(1, 1), vi(2, 10), vi(3, 1)].concat();
    for rule in rules {
        bytes.extend(ld(4, rule));
    }
    bytes.extend(tail);
    bytes
}

fn anyone_all() -> Vec<u8> {
    wire_rule(&ld(5, b""), &ld(2, b""))
}

/// Kanoniczne bajty polityki z JSON proto, zapisane tu ręcznie, niezależnie od kodera buffa: pola
/// w kolejności numerów, bez wartości domyślnych, listy liczb spakowane.
fn encode_policy(policy: &Value) -> Vec<u8> {
    let number = |key: &str| {
        policy
            .get(key)
            .map_or(0, |n| n.as_str().unwrap().parse::<u64>().unwrap())
    };
    let mut out = Vec::new();
    for (field, key) in [(1, "id"), (2, "owner"), (3, "version")] {
        if number(key) != 0 {
            out.extend(vi(field, number(key)));
        }
    }
    for rule in policy["rules"].as_array().unwrap() {
        out.extend(ld(4, &encode_rule(rule)));
    }
    out
}

fn encode_rule(rule: &Value) -> Vec<u8> {
    let strings = |list: &Value| -> Vec<u8> {
        list.as_array()
            .map(|list| {
                list.iter()
                    .flat_map(|name| ld(1, name.as_str().unwrap().as_bytes()))
                    .collect()
            })
            .unwrap_or_default()
    };
    let numbers = |list: &Value| -> Vec<u8> {
        let ids: Vec<u8> = list
            .as_array()
            .map(|list| {
                list.iter()
                    .flat_map(|id| varint(id.as_str().unwrap().parse().unwrap()))
                    .collect()
            })
            .unwrap_or_default();
        if ids.is_empty() { ids } else { ld(1, &ids) }
    };

    let mut out = Vec::new();
    match rule["effect"].as_str().unwrap() {
        "EFFECT_UNSPECIFIED" => {}
        "EFFECT_ALLOW" => out.extend(vi(1, 1)),
        "EFFECT_DENY" => out.extend(vi(1, 2)),
        effect => panic!("{effect}"),
    }
    if let Some(list) = rule.get("identities") {
        out.extend(ld(2, &numbers(&list["ids"])));
    }
    if let Some(list) = rule.get("namespaces") {
        out.extend(ld(3, &numbers(&list["ids"])));
    }
    if let Some(list) = rule.get("participants") {
        out.extend(ld(4, &strings(&list["roles"])));
    }
    if rule.get("anyone").is_some() {
        out.extend(ld(5, b""));
    }
    if let Some(what) = rule.get("what") {
        let mut inner = Vec::new();
        if what.get("wake") == Some(&Value::Bool(true)) {
            inner.extend(vi(1, 1));
        }
        if what.get("callAll").is_some() {
            inner.extend(ld(2, b""));
        }
        if let Some(methods) = what.get("callMethods") {
            inner.extend(ld(3, &strings(&methods["names"])));
        }
        if what.get("subscribeAll").is_some() {
            inner.extend(ld(4, b""));
        }
        if let Some(events) = what.get("subscribeEvents") {
            inner.extend(ld(5, &strings(&events["names"])));
        }
        out.extend(ld(6, &inner));
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// Najkrótsze różne słowa: najpierw wszystkie jednoznakowe, potem dwuznakowe, i tak dalej; pierwszy
// znak spełnia `first`, kolejne `rest`.
fn shortest(first: fn(u8) -> bool, rest: fn(u8) -> bool, count: usize) -> Vec<String> {
    let firsts: Vec<u8> = (0..=127u8).filter(|&b| first(b)).collect();
    let rests: Vec<u8> = (0..=127u8).filter(|&b| rest(b)).collect();
    let mut words: Vec<String> = firsts.iter().map(|&b| (b as char).to_string()).collect();
    let mut level = words.clone();
    while words.len() < count {
        level = level
            .iter()
            .flat_map(|word| rests.iter().map(move |&b| format!("{word}{}", b as char)))
            .collect();
        words.extend(level.iter().cloned());
    }
    words.truncate(count);
    words
}

// Najkrótsze identyfikatory protobuf.
fn identifiers(count: usize) -> Vec<String> {
    shortest(
        |b| b.is_ascii_alphabetic() || b == b'_',
        |b| b.is_ascii_alphanumeric() || b == b'_',
        count,
    )
}

// Polityka z `count` nazwami `name` kolejnych najkrótszych identyfikatorów, po 256 w regule.
fn with_names(rule: fn(Vec<String>) -> Value, name: fn(&str) -> String, count: usize) -> Value {
    let names: Vec<String> = identifiers(count).iter().map(|id| name(id)).collect();
    p(names
        .chunks(MAX_ENTRIES)
        .map(|chunk| rule(chunk.to_vec()))
        .collect())
}

// Polityka z największą liczbą nazw `name`, jaka mieści się w MAX_POLICY_BYTES (bisekcja po liczbie
// nazw; rozmiar rośnie z nią monotonicznie).
fn most(rule: fn(Vec<String>) -> Value, name: fn(&str) -> String) -> Value {
    with_names(rule, name, most_count(rule, name))
}

fn most_count(rule: fn(Vec<String>) -> Value, name: fn(&str) -> String) -> usize {
    let (mut fits, mut over) = (1, MAX_RULES * MAX_ENTRIES + 1);
    assert!(encode_policy(&with_names(rule, name, fits)).len() <= MAX_POLICY_BYTES);
    if encode_policy(&with_names(rule, name, over - 1)).len() <= MAX_POLICY_BYTES {
        return over - 1;
    }
    while over - fits > 1 {
        let middle = (fits + over) / 2;
        if encode_policy(&with_names(rule, name, middle)).len() <= MAX_POLICY_BYTES {
            fits = middle;
        } else {
            over = middle;
        }
    }
    fits
}

// Polityka dokładnie MAX_POLICY_BYTES bajtów: najwięcej najkrótszych metod bez kilku ostatnich,
// a pierwsza metoda wydłużona tak, by wypełnić resztę. Wydłużona nazwa ma co najmniej 8 znaków,
// dłużej niż każdy najkrótszy identyfikator, więc się nie powtarza.
fn exactly_the_largest() -> Value {
    let rule = |names: Vec<String>| rule("allow", anyone(), false, N::Some(names), N::No);
    let most = most_count(rule, method);
    for dropped in 1..8 {
        let count = most - dropped;
        let mut names: Vec<String> = identifiers(count).iter().map(|id| method(id)).collect();
        for length in 8..=(MAX_NAME_BYTES - 5) {
            names[0] = format!("/a.S/{}", "L".repeat(length));
            let policy = p(names
                .chunks(MAX_ENTRIES)
                .map(|chunk| rule(chunk.to_vec()))
                .collect());
            match encode_policy(&policy).len() {
                MAX_POLICY_BYTES => return policy,
                size if size > MAX_POLICY_BYTES => break,
                _ => {}
            }
        }
    }
    panic!("no policy of exactly {MAX_POLICY_BYTES} bytes");
}

fn method(id: &str) -> String {
    format!("/a.S/{id}")
}

fn shape_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    let mut policy = |name: &str, policy: Value, error: Option<&str>| {
        let hex = hex(&encode_policy(&policy));
        cases.push(json!({ "name": name, "policy": policy, "hex": hex, "error": error }));
    };

    policy(
        "one rule for anyone",
        p(vec![call_all("allow", anyone())]),
        None,
    );
    policy(
        "every subject and every scope",
        p(vec![
            rule("allow", ids([11, 12]), true, names(&[ASK]), N::No),
            rule("deny", namespaces([20]), false, N::All, N::All),
            rule(
                "allow",
                roles(&["client", "co-owner2"]),
                false,
                N::No,
                names(&[EVENT]),
            ),
            rule("deny", anyone(), true, N::No, N::No),
        ]),
        None,
    );
    policy(
        "64 rules",
        p((1..=64).map(|i| call_all("allow", ids([i]))).collect()),
        None,
    );
    policy(
        "256 identities",
        p(vec![call_all("allow", ids(1..=256))]),
        None,
    );
    let role32 = "a".repeat(32);
    policy(
        "a role of 32 characters",
        p(vec![call_all("allow", roles(&[&role32]))]),
        None,
    );
    let method256 = format!("/a.S/{}", "M".repeat(251));
    policy(
        "a method of 256 bytes",
        p(vec![rule(
            "allow",
            anyone(),
            false,
            names(&[&method256]),
            N::No,
        )]),
        None,
    );
    let event256 = format!("a.{}", "E".repeat(254));
    policy(
        "an event of 256 bytes",
        p(vec![rule(
            "allow",
            anyone(),
            false,
            N::No,
            names(&[&event256]),
        )]),
        None,
    );
    policy(
        "names with underscores and digits",
        p(vec![rule(
            "allow",
            anyone(),
            false,
            names(&["/_p.v1.S_2/M_3"]),
            names(&["_p.v1.E9"]),
        )]),
        None,
    );

    policy(
        "id zero",
        policy_json(0, 10, 1, vec![call_all("allow", anyone())]),
        Some("zero"),
    );
    policy(
        "owner zero",
        policy_json(1, 0, 1, vec![call_all("allow", anyone())]),
        Some("zero"),
    );
    policy(
        "version zero",
        policy_json(1, 10, 0, vec![call_all("allow", anyone())]),
        Some("zero"),
    );
    policy("no rules", p(vec![]), Some("rule_count"));
    policy(
        "65 rules",
        p((1..=65).map(|i| call_all("allow", ids([i]))).collect()),
        Some("rule_count"),
    );
    let mut unspecified = call_all("allow", anyone());
    unspecified["effect"] = json!("EFFECT_UNSPECIFIED");
    policy(
        "a rule without an effect",
        p(vec![unspecified]),
        Some("effect"),
    );
    policy(
        "a rule without a subject",
        p(vec![
            json!({ "effect": "EFFECT_ALLOW", "what": { "callAll": {} } }),
        ]),
        Some("no_subject"),
    );
    policy(
        "no identities",
        p(vec![call_all("allow", ids([]))]),
        Some("entry_count"),
    );
    policy(
        "no namespaces",
        p(vec![call_all("allow", namespaces([]))]),
        Some("entry_count"),
    );
    policy(
        "no roles",
        p(vec![call_all("allow", roles(&[]))]),
        Some("entry_count"),
    );
    policy(
        "no methods",
        p(vec![rule("allow", anyone(), false, N::Some(vec![]), N::No)]),
        Some("entry_count"),
    );
    policy(
        "no events",
        p(vec![rule("allow", anyone(), false, N::No, N::Some(vec![]))]),
        Some("entry_count"),
    );
    policy(
        "257 identities",
        p(vec![call_all("allow", ids(1..=257))]),
        Some("entry_count"),
    );
    policy(
        "257 namespaces",
        p(vec![call_all("allow", namespaces(1..=257))]),
        Some("entry_count"),
    );
    let roles257: Vec<String> = (0..257).map(|i| format!("r{i}")).collect();
    let roles257: Vec<&str> = roles257.iter().map(String::as_str).collect();
    policy(
        "257 roles",
        p(vec![call_all("allow", roles(&roles257))]),
        Some("entry_count"),
    );
    let methods257: Vec<String> = (0..257).map(|i| format!("/a.S/M{i}")).collect();
    policy(
        "257 methods",
        p(vec![rule(
            "allow",
            anyone(),
            false,
            N::Some(methods257),
            N::No,
        )]),
        Some("entry_count"),
    );
    let events257: Vec<String> = (0..257).map(|i| format!("a.E{i}")).collect();
    policy(
        "257 events",
        p(vec![rule(
            "allow",
            anyone(),
            false,
            N::No,
            N::Some(events257),
        )]),
        Some("entry_count"),
    );
    policy(
        "the identity zero",
        p(vec![call_all("allow", ids([5, 0]))]),
        Some("zero_identity"),
    );
    policy(
        "the namespace zero",
        p(vec![call_all("allow", namespaces([0]))]),
        Some("zero_identity"),
    );
    policy(
        "an identity twice",
        p(vec![call_all("allow", ids([5, 5]))]),
        Some("duplicate"),
    );
    policy(
        "a namespace twice",
        p(vec![call_all("allow", namespaces([5, 6, 5]))]),
        Some("duplicate"),
    );
    policy(
        "a role twice",
        p(vec![call_all("allow", roles(&["client", "client"]))]),
        Some("duplicate"),
    );
    policy(
        "a method twice",
        p(vec![rule(
            "allow",
            anyone(),
            false,
            names(&[ASK, ASK]),
            N::No,
        )]),
        Some("duplicate"),
    );
    policy(
        "an event twice",
        p(vec![rule(
            "allow",
            anyone(),
            false,
            N::No,
            names(&[EVENT, EVENT]),
        )]),
        Some("duplicate"),
    );
    for (name, role) in [
        ("the built-in role anyone", "anyone".to_owned()),
        ("an empty role", String::new()),
        ("a role of 33 characters", "a".repeat(33)),
        ("a role with a capital", "Client".to_owned()),
        ("a role from a digit", "1client".to_owned()),
        ("a role from a hyphen", "-client".to_owned()),
        ("a role ending in a hyphen", "client-".to_owned()),
        ("a role with two hyphens", "co--owner".to_owned()),
        ("a role with an underscore", "co_owner".to_owned()),
        ("a role with a non-ASCII letter", "klientś".to_owned()),
    ] {
        policy(
            name,
            p(vec![call_all("allow", roles(&[&role]))]),
            Some("role"),
        );
    }
    for (name, method) in [
        (
            "a method without a slash",
            "xboards.opiekun.v1.Opiekun/Ask".to_owned(),
        ),
        ("a bare method", "Ask".to_owned()),
        (
            "a method of a service without a package",
            "/Opiekun/Ask".to_owned(),
        ),
        (
            "a method without a name",
            "/xboards.opiekun.v1.Opiekun/".to_owned(),
        ),
        (
            "a method with three parts",
            "/xboards.opiekun.v1.Opiekun/Ask/x".to_owned(),
        ),
        (
            "a method of an empty package part",
            "/xboards..v1.Opiekun/Ask".to_owned(),
        ),
        (
            "a method from a digit",
            "/xboards.opiekun.v1.Opiekun/1Ask".to_owned(),
        ),
        (
            "a method with a hyphen",
            "/xboards.opiekun.v1.Opiekun/A-sk".to_owned(),
        ),
        ("a method of 257 bytes", format!("/a.S/{}", "M".repeat(252))),
        (
            "a method with a space",
            "/xboards.opiekun.v1.Opiekun/Ask ".to_owned(),
        ),
        (
            "a method with two leading slashes",
            "//xboards.opiekun.v1.Opiekun/Ask".to_owned(),
        ),
    ] {
        policy(
            name,
            p(vec![rule(
                "allow",
                anyone(),
                false,
                names(&[&method]),
                N::No,
            )]),
            Some("method"),
        );
    }
    for (name, event) in [
        ("an event without a package", "CaseChanged".to_owned()),
        (
            "an event with an empty part",
            "xboards..CaseChanged".to_owned(),
        ),
        (
            "an event with a slash",
            "/xboards.opiekun.v1.CaseChanged".to_owned(),
        ),
        ("an event ending in a dot", "xboards.opiekun.".to_owned()),
        ("an event of 257 bytes", format!("a.{}", "E".repeat(255))),
    ] {
        policy(
            name,
            p(vec![rule(
                "allow",
                anyone(),
                false,
                N::No,
                names(&[&event]),
            )]),
            Some("event"),
        );
    }
    policy(
        "a rule without actions",
        p(vec![json!({ "effect": "EFFECT_ALLOW", "anyone": {} })]),
        Some("no_action"),
    );
    policy(
        "a rule with empty actions",
        p(vec![
            json!({ "effect": "EFFECT_ALLOW", "anyone": {}, "what": {} }),
        ]),
        Some("no_action"),
    );

    let mut bytes = |name: &str, bytes: Vec<u8>, error: Option<&str>| {
        cases.push(json!({ "name": name, "hex": hex(&bytes), "error": error }));
    };
    let all = ld(2, b"");

    bytes("bytes of one rule", wire_policy(&[anyone_all()], b""), None);
    bytes(
        "an effect outside the format",
        wire_policy(&[[vi(1, 3), ld(5, b""), ld(6, &all)].concat()], b""),
        Some("effect"),
    );

    for (name, rule, tail) in [
        ("an unknown field of the policy", anyone_all(), unknown()),
        (
            "an unknown field of a rule",
            [anyone_all(), unknown()].concat(),
            vec![],
        ),
        (
            "an unknown field of identities",
            wire_rule(&ld(2, &[packed(&[5]), unknown()].concat()), &all),
            vec![],
        ),
        (
            "an unknown field of namespaces",
            wire_rule(&ld(3, &[packed(&[5]), unknown()].concat()), &all),
            vec![],
        ),
        (
            "an unknown field of participants",
            wire_rule(&ld(4, &[ld(1, b"client"), unknown()].concat()), &all),
            vec![],
        ),
        (
            "an unknown field of anyone",
            wire_rule(&ld(5, &unknown()), &all),
            vec![],
        ),
        (
            "an unknown field of the actions",
            wire_rule(&ld(5, b""), &[all.clone(), unknown()].concat()),
            vec![],
        ),
        (
            "an unknown field of all methods",
            wire_rule(&ld(5, b""), &ld(2, &unknown())),
            vec![],
        ),
        (
            "an unknown field of methods",
            wire_rule(&ld(5, b""), &ld(3, &[ld(1, b"/a.S/M"), unknown()].concat())),
            vec![],
        ),
        (
            "an unknown field of all events",
            wire_rule(&ld(5, b""), &ld(4, &unknown())),
            vec![],
        ),
        (
            "an unknown field of events",
            wire_rule(&ld(5, b""), &ld(5, &[ld(1, b"a.E"), unknown()].concat())),
            vec![],
        ),
    ] {
        bytes(name, wire_policy(&[rule], &tail), Some("unknown_field"));
    }

    let rule = ld(4, &anyone_all());
    for (name, encoded) in [
        (
            "fields out of the order of their numbers",
            [vi(2, 10), vi(1, 1), vi(3, 1), rule.clone()].concat(),
        ),
        (
            "a field twice",
            [vi(1, 1), vi(2, 10), vi(2, 10), vi(3, 1), rule.clone()].concat(),
        ),
        (
            "a number in a longer form than needed",
            [
                vi(1, 1),
                tag(2, 0),
                vec![0x8a, 0x00],
                vi(3, 1),
                rule.clone(),
            ]
            .concat(),
        ),
        (
            "a default value written out",
            wire_policy(
                &[wire_rule(&ld(5, b""), &[vi(1, 0), all.clone()].concat())],
                b"",
            ),
        ),
        (
            "an effect wider than 32 bits",
            wire_policy(
                &[[vi(1, 0x1_0000_0001), ld(5, b""), ld(6, &all)].concat()],
                b"",
            ),
        ),
        (
            "two subjects of one rule",
            wire_policy(
                &[[vi(1, 1), ld(2, &packed(&[5])), ld(5, b""), ld(6, &all)].concat()],
                b"",
            ),
        ),
        (
            "one subject written twice",
            wire_policy(
                &[[
                    vi(1, 1),
                    ld(2, &packed(&[5])),
                    ld(2, &packed(&[6])),
                    ld(6, &all),
                ]
                .concat()],
                b"",
            ),
        ),
        (
            "identities not packed",
            wire_policy(
                &[wire_rule(&ld(2, &[vi(1, 5), vi(1, 6)].concat()), &all)],
                b"",
            ),
        ),
    ] {
        bytes(name, encoded, Some("non_canonical"));
    }

    let one = wire_policy(&[anyone_all()], b"");
    bytes(
        "cut bytes",
        one[..one.len() - 1].to_vec(),
        Some("malformed"),
    );
    bytes(
        "a string that is not UTF-8",
        wire_policy(&[wire_rule(&ld(5, b""), &ld(3, &ld(1, b"/a.S/\xff")))], b""),
        Some("malformed"),
    );
    // Granice zapisu, na których kolejność błędów rozstrzyga, który dekoder ma rację (KP2):
    // dziesiąty bajt liczby niesie tylko 64. bit, tag ma najwyżej 32 bity, a liczba z listy
    // spakowanej kończy się w niej, choćby za listą było pole nieznane.
    bytes(
        "a number past 64 bits",
        [
            vec![0x08],
            vec![0xff; 9],
            vec![0x02],
            vi(2, 10),
            vi(3, 1),
            ld(4, &anyone_all()),
        ]
        .concat(),
        Some("malformed"),
    );
    bytes(
        "a tag past 32 bits",
        [
            vec![0x80, 0x80, 0x80, 0x80, 0x10],
            wire_policy(&[anyone_all()], b""),
        ]
        .concat(),
        Some("malformed"),
    );
    bytes(
        "a packed identity cut at the end of its list",
        wire_policy(
            &[wire_rule(
                &ld(2, &ld(1, &[0x85])),
                &[tag(15, 0), vec![0]].concat(),
            )],
            b"",
        ),
        Some("malformed"),
    );
    // Pole znane z innym typem zapisu jest dla protobuf-go polem nieznanym.
    bytes(
        "a field of the wrong wire type",
        [tag(1, 2), varint(1), vec![0], vi(2, 1)].concat(),
        Some("unknown_field"),
    );
    bytes(
        "a group under the number of the rules",
        wire_policy(&[], &[tag(4, 3), tag(4, 4)].concat()),
        Some("unknown_field"),
    );
    bytes(
        "a group in an unknown field",
        wire_policy(&[anyone_all()], &[tag(15, 3), tag(15, 4)].concat()),
        Some("unknown_field"),
    );
    let depth = 10_001;
    bytes(
        "groups in an unknown field nested deeper than the protobuf-go limit",
        wire_policy(
            &[anyone_all()],
            &[tag(15, 3).repeat(depth), tag(15, 4).repeat(depth)].concat(),
        ),
        Some("unknown_field"),
    );

    // Liczby w dłuższym zapisie niż trzeba: numer pola, długość i wpis listy spakowanej.
    let rule = anyone_all();
    for (name, encoded) in [
        (
            "the number of a field in a longer form than needed",
            [
                vec![0x88, 0x00],
                varint(1),
                vi(2, 10),
                vi(3, 1),
                ld(4, &rule),
            ]
            .concat(),
        ),
        (
            "a length in a longer form than needed",
            [
                vi(1, 1),
                vi(2, 10),
                vi(3, 1),
                tag(4, 2),
                vec![rule.len() as u8 | 0x80, 0x00],
                rule.clone(),
            ]
            .concat(),
        ),
        (
            "an identity in a longer form than needed",
            wire_policy(
                &[wire_rule(&ld(2, &ld(1, &[0x85, 0x00])), &ld(2, b""))],
                b"",
            ),
        ),
    ] {
        bytes(name, encoded, Some("non_canonical"));
    }

    cases.push(json!({ "name": "65536 zero bytes are read and are no policy", "zeros": 65536, "error": "malformed" }));
    cases.push(json!({ "name": "65537 bytes", "zeros": 65537, "error": "too_large" }));
    cases
}

// Granice razem (KP2), w osobnym pliku, bo każda polityka ma tu ok. 64 KiB: 64 reguły po 256
// wpisów, gdy się mieszczą, a gdy nie, najwięcej najkrótszych wpisów, jakie mieści 65536 bajtów;
// do tego polityka dokładnie 65536 bajtów. Dekoder nie zwraca na nich `memory`.
fn limit_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    let mut policy = |name: &str, policy: Value, error: Option<&str>| {
        let hex = hex(&encode_policy(&policy));
        cases.push(json!({ "name": name, "policy": policy, "hex": hex, "error": error }));
    };

    policy(
        "64 rules of 256 identities",
        p((0..64).map(|_| call_all("allow", ids(1..=256))).collect()),
        None,
    );
    policy(
        "64 rules of 256 namespaces",
        p((0..64)
            .map(|_| call_all("allow", namespaces(1..=256)))
            .collect()),
        None,
    );
    let short_roles = shortest(
        |first| first.is_ascii_lowercase(),
        |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit(),
        MAX_ENTRIES,
    );
    let short_roles: Vec<&str> = short_roles.iter().map(String::as_str).collect();
    let all_roles = p((0..64)
        .map(|_| call_all("allow", roles(&short_roles)))
        .collect());
    assert!(encode_policy(&all_roles).len() <= MAX_POLICY_BYTES);
    policy("64 rules of 256 of the shortest roles", all_roles, None);
    policy(
        "the most of the shortest methods in 65536 bytes",
        most(
            |names| rule("allow", anyone(), false, N::Some(names), N::No),
            |id| format!("/a.S/{id}"),
        ),
        None,
    );
    policy(
        "the most of the shortest events in 65536 bytes",
        most(
            |names| rule("allow", anyone(), false, N::No, N::Some(names)),
            |id| format!("a.{id}"),
        ),
        None,
    );
    policy(
        "a policy of exactly 65536 bytes",
        exactly_the_largest(),
        None,
    );
    // Najwięcej elementów w 65536 bajtach: same puste reguły. Pamięć ich dekodowania mieści się
    // w granicy dekodera Rust, więc oba dekodery dają kod kształtu.
    cases.push(json!({
        "name": "the most empty rules in 65536 bytes",
        "hex": hex(&[0x22, 0x00].repeat(MAX_POLICY_BYTES / 2)),
        "error": "zero",
    }));
    cases
}

fn decide_cases() -> Vec<Value> {
    let mut cases = Vec::new();
    let mut case = |name: &str,
                    policies: Vec<Value>,
                    id: u64,
                    owner: Option<u64>,
                    roles: &[&str],
                    act: Value,
                    allow: bool| {
        cases.push(json!({
            "name": name,
            "policies": policies,
            "caller": {
                "identity": id.to_string(),
                "owner": owner.map(|owner| owner.to_string()),
                "roles": roles,
                "kind": "client",
            },
            "act": act,
            "allow": allow,
        }));
    };
    let wake = |method: &str| json!({ "wake": method });
    let call = |method: &str| json!({ "call": method });
    let subscribe = |event: &str| json!({ "subscribe": event });

    let case_agent = p(vec![
        rule("allow", namespaces([20]), true, N::All, N::No),
        rule("deny", ids([21]), true, N::All, N::All),
        rule("allow", roles(&["client"]), true, names(&[ASK]), N::No),
    ]);
    let one = |policy: &Value| vec![policy.clone()];
    case(
        "a member of an allowed namespace wakes",
        one(&case_agent),
        22,
        Some(20),
        &[],
        wake(ASK),
        true,
    );
    case(
        "the top-level identity of an allowed namespace calls",
        one(&case_agent),
        20,
        None,
        &[],
        call(WATCH),
        true,
    );
    case(
        "a denied identity cannot call though its namespace may",
        one(&case_agent),
        21,
        Some(20),
        &[],
        call(ASK),
        false,
    );
    case(
        "a denied identity cannot wake though its namespace may",
        one(&case_agent),
        21,
        Some(20),
        &[],
        wake(ASK),
        false,
    );
    case(
        "a namespace does not match an identity with a similar name",
        one(&case_agent),
        30,
        None,
        &[],
        call(ASK),
        false,
    );
    case(
        "a client wakes the agent of its case",
        one(&case_agent),
        40,
        None,
        &["client"],
        wake(ASK),
        true,
    );
    case(
        "a client calls only the actions of its rule",
        one(&case_agent),
        40,
        None,
        &["client"],
        call(WATCH),
        false,
    );
    case(
        "a role that no rule names does not match",
        one(&case_agent),
        40,
        None,
        &["owner"],
        call(ASK),
        false,
    );
    case(
        "an identity without roles is no participant",
        one(&case_agent),
        40,
        None,
        &[],
        call(ASK),
        false,
    );
    case(
        "a client cannot subscribe without a rule",
        one(&case_agent),
        40,
        None,
        &["client"],
        subscribe(EVENT),
        false,
    );
    case(
        "a namespace allowed to call cannot subscribe",
        one(&case_agent),
        22,
        Some(20),
        &[],
        subscribe(EVENT),
        false,
    );
    case(
        "no policies deny everything",
        vec![],
        22,
        Some(20),
        &[],
        call(ASK),
        false,
    );

    let wake_only = p(vec![rule("allow", anyone(), true, N::No, N::No)]);
    case(
        "wake alone does not allow a call",
        one(&wake_only),
        40,
        None,
        &[],
        call(ASK),
        false,
    );
    case(
        "waking needs the right to call",
        one(&wake_only),
        40,
        None,
        &[],
        wake(ASK),
        false,
    );
    let call_only = p(vec![call_all("allow", anyone())]);
    case(
        "calling does not allow waking",
        one(&call_only),
        40,
        None,
        &[],
        wake(ASK),
        false,
    );
    case(
        "calling allows a call",
        one(&call_only),
        40,
        None,
        &[],
        call(ASK),
        true,
    );
    case(
        "waking with both rights in two rules",
        vec![p(vec![
            rule("allow", anyone(), true, N::No, N::No),
            rule("allow", ids([40]), false, names(&[ASK]), N::No),
        ])],
        40,
        None,
        &[],
        wake(ASK),
        true,
    );
    let deny_ask = p(vec![
        rule("allow", anyone(), true, N::All, N::No),
        rule("deny", anyone(), false, names(&[ASK]), N::No),
    ]);
    case(
        "a denied call denies waking for it",
        one(&deny_ask),
        40,
        None,
        &[],
        wake(ASK),
        false,
    );
    case(
        "a denied call leaves other calls",
        one(&deny_ask),
        40,
        None,
        &[],
        wake(WATCH),
        true,
    );
    case(
        "a deny in another policy wins",
        vec![
            call_only.clone(),
            policy_json(
                2,
                20,
                1,
                vec![rule("deny", ids([40]), false, names(&[ASK]), N::No)],
            ),
        ],
        40,
        None,
        &[],
        call(ASK),
        false,
    );
    case(
        "an allow in another policy adds",
        vec![
            p(vec![call_all("allow", ids([41]))]),
            policy_json(
                2,
                20,
                1,
                vec![rule("allow", ids([40]), false, names(&[ASK]), N::No)],
            ),
        ],
        40,
        None,
        &[],
        call(ASK),
        true,
    );
    let ns = p(vec![call_all("allow", namespaces([10]))]);
    case(
        "a namespace matches its top-level identity",
        one(&ns),
        10,
        None,
        &[],
        call(ASK),
        true,
    );
    case(
        "a namespace matches an identity it owns",
        one(&ns),
        11,
        Some(10),
        &[],
        call(ASK),
        true,
    );
    case(
        "a namespace does not match another namespace",
        one(&ns),
        21,
        Some(20),
        &[],
        call(ASK),
        false,
    );
    case(
        "a namespace does not match a top-level identity it does not own",
        one(&ns),
        20,
        None,
        &[],
        call(ASK),
        false,
    );
    let member_ns = p(vec![call_all("allow", namespaces([11]))]);
    case(
        "a namespace of an identity that is not top-level matches not that identity",
        one(&member_ns),
        11,
        Some(10),
        &[],
        call(ASK),
        false,
    );
    case(
        "a namespace of an identity that is not top-level matches not its siblings",
        one(&member_ns),
        12,
        Some(10),
        &[],
        call(ASK),
        false,
    );
    let identity = p(vec![call_all("allow", ids([11]))]);
    case(
        "an identity rule matches the identity",
        one(&identity),
        11,
        Some(10),
        &[],
        call(ASK),
        true,
    );
    case(
        "an identity rule does not match its owner",
        one(&identity),
        10,
        None,
        &[],
        call(ASK),
        false,
    );
    case(
        "an identity rule does not match a sibling",
        one(&identity),
        12,
        Some(10),
        &[],
        call(ASK),
        false,
    );
    let named_event = p(vec![rule("allow", anyone(), false, N::No, names(&[EVENT]))]);
    case(
        "subscribing to a named event",
        one(&named_event),
        40,
        None,
        &[],
        subscribe(EVENT),
        true,
    );
    case(
        "subscribing to another event",
        one(&named_event),
        40,
        None,
        &[],
        subscribe(&format!("{EVENT}2")),
        false,
    );
    case(
        "subscribing to all events",
        vec![p(vec![rule("allow", anyone(), false, N::No, N::All)])],
        40,
        None,
        &[],
        subscribe(EVENT),
        true,
    );
    case(
        "a call is not a subscription to a name alike",
        vec![p(vec![rule(
            "allow",
            anyone(),
            false,
            N::No,
            names(&["xboards.opiekun.v1.Ask"]),
        )])],
        40,
        None,
        &[],
        call(ASK),
        false,
    );
    case(
        "a method is compared byte by byte",
        vec![p(vec![rule(
            "allow",
            anyone(),
            false,
            names(&[ASK]),
            N::No,
        )])],
        40,
        None,
        &[],
        call(&ASK.to_lowercase()),
        false,
    );
    case(
        "a deny for anyone wins over an allow for an identity",
        vec![p(vec![
            call_all("allow", ids([40])),
            call_all("deny", anyone()),
        ])],
        40,
        None,
        &[],
        call(ASK),
        false,
    );
    case(
        "a deny for a role wins",
        vec![p(vec![
            call_all("allow", anyone()),
            call_all("deny", roles(&["blocked"])),
        ])],
        40,
        None,
        &["client", "blocked"],
        call(ASK),
        false,
    );

    // Role nieznane (strażnik do KP6): zgoda tylko taka, jaka byłaby przy każdym zbiorze ról.
    let mut unknown =
        |name: &str, policies: Vec<Value>, id: u64, owner: Option<u64>, act: Value, allow: bool| {
            cases.push(json!({
                "name": name,
                "policies": policies,
                "caller": {
                    "identity": id.to_string(),
                    "owner": owner.map(|owner| owner.to_string()),
                    "roles": "unknown",
                    "kind": "client",
                },
                "act": act,
                "allow": allow,
            }));
        };
    unknown(
        "an allow for a role lets no caller of unknown roles in",
        vec![p(vec![call_all("allow", roles(&["client"]))])],
        40,
        None,
        call(ASK),
        false,
    );
    unknown(
        "a deny for a role stops every caller of unknown roles",
        vec![p(vec![
            call_all("allow", namespaces([20])),
            call_all("deny", roles(&["blocked"])),
        ])],
        22,
        Some(20),
        call(ASK),
        false,
    );
    unknown(
        "a deny for a role of another method does not stop a caller of unknown roles",
        vec![p(vec![
            call_all("allow", namespaces([20])),
            rule("deny", roles(&["blocked"]), false, names(&[WATCH]), N::No),
        ])],
        22,
        Some(20),
        call(ASK),
        true,
    );
    unknown(
        "an allow for anyone lets a caller of unknown roles in",
        vec![p(vec![call_all("allow", anyone())])],
        40,
        None,
        call(ASK),
        true,
    );
    unknown(
        "a wake allowed for a namespace and a call allowed for a role stop a caller of unknown roles",
        vec![p(vec![
            rule("allow", namespaces([20]), true, N::No, N::No),
            call_all("allow", roles(&["client"])),
        ])],
        22,
        Some(20),
        wake(ASK),
        false,
    );
    unknown(
        "a wake and a call allowed for a namespace let a caller of unknown roles wake",
        vec![p(vec![
            rule("allow", namespaces([20]), true, N::All, N::No),
            rule("deny", roles(&["blocked"]), false, N::No, N::All),
        ])],
        22,
        Some(20),
        wake(ASK),
        true,
    );
    unknown(
        "a deny of the subscription for a role stops a caller of unknown roles",
        vec![p(vec![
            rule("allow", anyone(), false, N::No, N::All),
            rule("deny", roles(&["blocked"]), false, N::No, names(&[EVENT])),
        ])],
        40,
        None,
        subscribe(EVENT),
        false,
    );
    unknown(
        "a deny for another identity does not stop a caller of unknown roles",
        vec![p(vec![
            call_all("allow", anyone()),
            call_all("deny", ids([21])),
        ])],
        40,
        None,
        call(ASK),
        true,
    );
    unknown(
        "a deny for anyone stops a caller of unknown roles",
        vec![p(vec![
            call_all("allow", namespaces([40])),
            call_all("deny", anyone()),
        ])],
        40,
        None,
        call(ASK),
        false,
    );
    unknown(
        "an allow for a namespace beside an allow for a role lets a caller of unknown roles in",
        vec![p(vec![
            call_all("allow", roles(&["client"])),
            call_all("allow", namespaces([20])),
        ])],
        21,
        Some(20),
        call(ASK),
        true,
    );

    // Działająca usługa (delegacja SERVICE): zgoda dla przestrzeni jej nie obejmuje, a zakaz tak.
    let mut service = |name: &str, policies: Vec<Value>, roles: Value, act: Value, allow: bool| {
        cases.push(json!({
            "name": name,
            "policies": policies,
            "caller": {
                "identity": "22",
                "owner": "20",
                "roles": roles,
                "kind": "service",
            },
            "act": act,
            "allow": allow,
        }));
    };
    let none = || json!([]);
    service(
        "an allow for a namespace does not cover a service of it",
        vec![p(vec![call_all("allow", namespaces([20]))])],
        none(),
        call(ASK),
        false,
    );
    service(
        "an allow for a namespace does not let a service of it wake",
        vec![p(vec![
            rule("allow", namespaces([20]), true, N::No, N::No),
            call_all("allow", ids([22])),
        ])],
        none(),
        wake(ASK),
        false,
    );
    service(
        "an allow for a namespace does not let a service of it subscribe",
        vec![p(vec![rule(
            "allow",
            namespaces([20]),
            false,
            N::No,
            N::All,
        )])],
        none(),
        subscribe(EVENT),
        false,
    );
    service(
        "an allow for the identity of a service covers the service",
        vec![p(vec![call_all("allow", ids([22]))])],
        none(),
        call(ASK),
        true,
    );
    service(
        "an allow for anyone covers a service",
        vec![p(vec![call_all("allow", anyone())])],
        none(),
        call(ASK),
        true,
    );
    service(
        "an allow for a role covers a service with the role",
        vec![p(vec![call_all("allow", roles(&["client"]))])],
        json!(["client"]),
        call(ASK),
        true,
    );
    service(
        "a deny for a namespace covers a service of it",
        vec![p(vec![
            call_all("allow", ids([22])),
            call_all("deny", namespaces([20])),
        ])],
        none(),
        call(ASK),
        false,
    );
    service(
        "a deny for a namespace covers a service of unknown roles",
        vec![p(vec![
            call_all("allow", anyone()),
            call_all("deny", namespaces([20])),
        ])],
        json!("unknown"),
        call(ASK),
        false,
    );
    service(
        "a deny for another namespace does not cover a service",
        vec![p(vec![
            call_all("allow", ids([22])),
            call_all("deny", namespaces([10])),
        ])],
        none(),
        call(ASK),
        true,
    );
    cases
}

/// Wartość z kluczami w porządku bajtów, niezależnie od cech `serde_json` w grafie budowania.
fn sorted(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(entries.into_iter().map(|(k, v)| (k, sorted(v))).collect())
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
        other => other,
    }
}

/// Plik wektorów: opis, potem wektory kształtu i decyzji, każdy w jednej linii.
fn lines(cases: Vec<Value>) -> String {
    cases
        .into_iter()
        .map(|case| format!("    {}", serde_json::to_string(&sorted(case)).unwrap()))
        .collect::<Vec<_>>()
        .join(",\n")
}

const LIMITS_DESCRIPTION: &str = "The limits of the format v1 of aura.policy.v1 together, apart \
from vectors.json because each policy here is about 64 KiB: 64 rules of 256 entries where they \
fit, else the most of the shortest entries in 65536 bytes, and a policy of exactly 65536 bytes. \
shape as in vectors.json. The aura-policy test vectors writes this file \
(AURA_POLICY_UPDATE_VECTORS=1); the Rust crate and the Go module of policies check against it.";

fn written_limits() -> String {
    format!(
        "{{\n  \"description\": {},\n  \"shape\": [\n{}\n  ]\n}}\n",
        serde_json::to_string(LIMITS_DESCRIPTION).unwrap(),
        lines(limit_cases()),
    )
}

const DIFFERENTIAL_DESCRIPTION: &str = "A corpus of inputs for the decoders of aura.policy.v1 \
side by side (KP2): the cases of shape of vectors.json up to 512 bytes mutated with a fixed seed \
(a byte replaced, a bit flipped, a byte inserted, the end cut), each with the code aura-policy \
gives it (error, null when it takes the policy). memory, which only the Rust decoder knows, never \
comes up here. The aura-policy test vectors writes this file (AURA_POLICY_UPDATE_VECTORS=1); \
the Go module of policies must give every input the same code.";

// Wejścia korpusu różnicowego z kodem dekodera Rust, bez powtórzeń i bez wejść samych wektorów.
fn differential_cases() -> Vec<Value> {
    let seeds: Vec<Vec<u8>> = shape_cases()
        .iter()
        .filter_map(|case| case["hex"].as_str().map(unhex))
        .filter(|bytes| bytes.len() <= 512)
        .collect();
    let mut seen: std::collections::BTreeSet<Vec<u8>> = seeds.iter().cloned().collect();

    let mut rng = Rng::new(7);
    let mut cases = Vec::new();
    while cases.len() < 2000 {
        let mut bytes = rng.pick(&seeds).clone();
        for _ in 0..=rng.below(3) {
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
        if !seen.insert(bytes.clone()) {
            continue;
        }
        let error = Policy::decode(&bytes).err().map(|error| error.code());
        assert_ne!(error, Some("memory"), "{}", hex(&bytes));
        cases.push(json!({ "hex": hex(&bytes), "error": error }));
    }
    cases
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn written_differential() -> String {
    format!(
        "{{\n  \"description\": {},\n  \"cases\": [\n{}\n  ]\n}}\n",
        serde_json::to_string(DIFFERENTIAL_DESCRIPTION).unwrap(),
        lines(differential_cases()),
    )
}

fn written() -> String {
    format!(
        "{{\n  \"description\": {},\n  \"shape\": [\n{}\n  ],\n  \"decide\": [\n{}\n  ]\n}}\n",
        serde_json::to_string(DESCRIPTION).unwrap(),
        lines(shape_cases()),
        lines(decide_cases()),
    )
}

#[test]
fn the_vectors_file_is_what_the_cases_write() {
    let want = written();
    if std::env::var_os("AURA_POLICY_UPDATE_VECTORS").is_some() {
        std::fs::write(VECTORS, &want).unwrap();
    }
    let got = std::fs::read_to_string(VECTORS).unwrap();
    assert!(
        got == want,
        "run AURA_POLICY_UPDATE_VECTORS=1 cargo test -p aura-policy --test vectors the_vectors_file"
    );
}

#[test]
fn the_differential_file_is_what_the_cases_write() {
    let want = written_differential();
    if std::env::var_os("AURA_POLICY_UPDATE_VECTORS").is_some() {
        std::fs::write(DIFFERENTIAL, &want).unwrap();
    }
    let got = std::fs::read_to_string(DIFFERENTIAL).unwrap();
    assert!(
        got == want,
        "run AURA_POLICY_UPDATE_VECTORS=1 cargo test -p aura-policy --test vectors the_differential_file"
    );
}

#[test]
fn the_limits_file_is_what_the_cases_write() {
    let want = written_limits();
    if std::env::var_os("AURA_POLICY_UPDATE_VECTORS").is_some() {
        std::fs::write(LIMITS, &want).unwrap();
    }
    let got = std::fs::read_to_string(LIMITS).unwrap();
    assert!(
        got == want,
        "run AURA_POLICY_UPDATE_VECTORS=1 cargo test -p aura-policy --test vectors the_limits_file"
    );
}

#[test]
fn every_shape_vector_decodes_to_its_error() {
    let vectors = Vectors::load();
    assert!(vectors.shape.iter().any(|v| v.error.is_none()));
    assert!(vectors.shape.iter().any(|v| v.error.is_some()));

    let limits = Limits::load();
    assert!(limits.shape.len() >= 6);
    for vector in vectors.shape.iter().chain(&limits.shape) {
        let got = Policy::decode(&vector.bytes())
            .err()
            .map(|error| error.code());
        assert_eq!(got, vector.error.as_deref(), "{}", vector.name);
    }
}

#[test]
fn every_decide_vector_has_its_decision() {
    let vectors = Vectors::load();
    assert!(vectors.decide.iter().any(|v| v.allow));
    assert!(vectors.decide.iter().any(|v| !v.allow));

    for vector in &vectors.decide {
        let want = vector.want();
        let got = decide(&vector.policies(), &vector.facts().caller(), want.act());
        let expected = if vector.allow {
            Decision::Allow
        } else {
            Decision::Deny
        };
        assert_eq!(got, expected, "{}", vector.name);
    }
}
