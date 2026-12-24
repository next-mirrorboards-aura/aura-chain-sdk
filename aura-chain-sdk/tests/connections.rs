//! Lista połączeń usługi na wektorach `testdata/cell/connections.json` z niezależnego generatora
//! `testdata/gen/connections.py`.

use std::collections::BTreeSet;

use aura_chain_sdk::cell::connections::{Connection, Connections, ConnectionsError};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    accepted: Vec<Accepted>,
    refused: Vec<Refused>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Accepted {
    name: String,
    list: String,
    services: Vec<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Refused {
    name: String,
    list: String,
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/cell/connections.json"
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn a_list_has_one_form_and_every_other_text_is_refused() {
    let vectors = vectors();
    assert!(!vectors.accepted.is_empty() && !vectors.refused.is_empty());
    for case in vectors.accepted {
        let list = Connections::decode(&case.list).unwrap_or_else(|error| {
            panic!("{}: {error}", case.name);
        });
        assert_eq!(list.encode(), case.list, "{}", case.name);
        let services: BTreeSet<_> = list.iter().map(|connection| connection.service).collect();
        assert!(services.into_iter().eq(case.services), "{}", case.name);
    }
    for case in vectors.refused {
        assert!(Connections::decode(&case.list).is_err(), "{}", case.name);
    }
}

fn connection(name: &str, methods: &[&str]) -> Connection {
    Connection {
        methods: methods.iter().map(|&method| method.to_owned()).collect(),
        name: name.to_owned(),
        resource: Some(17),
        service: 12,
        target: "mania/xs3".to_owned(),
    }
}

const GET: &str = "/aura.xs3.v1.Bucket/GetObject";
const PUT: &str = "/aura.xs3.v1.Bucket/PutObject";

#[test]
fn a_new_list_puts_its_connections_and_methods_in_order() {
    let list = Connections::new(vec![
        connection("logs", &[PUT, GET]),
        connection("data", &[GET]),
    ])
    .unwrap();
    let names: Vec<_> = list.iter().map(|connection| &connection.name).collect();
    assert_eq!(names, ["data", "logs"]);
    assert_eq!(Connections::decode(&list.encode()).unwrap(), list);
    assert_eq!(Connections::new(Vec::new()), Err(ConnectionsError::Empty));

    let twice = Connections::new(vec![connection("data", &[GET]), connection("data", &[PUT])]);
    assert!(matches!(twice, Err(ConnectionsError::Connection(name, _)) if name == "data"));
    let long = format!("/p.S/{}", "M".repeat(200));
    let many: Vec<_> = (0..32)
        .map(|index| {
            let methods: Vec<_> = (0..4).map(|method| format!("{long}{method}")).collect();
            let methods: Vec<_> = methods.iter().map(String::as_str).collect();
            connection(&format!("c{index}"), &methods)
        })
        .collect();
    assert!(matches!(
        Connections::new(many),
        Err(ConnectionsError::TooLong(_))
    ));
}

#[test]
fn a_connection_allows_only_its_own_methods() {
    let list =
        Connections::new(vec![connection("data", &[GET]), connection("logs", &[PUT])]).unwrap();
    assert_eq!(list.allows("data", GET).unwrap().name, "data");
    for (name, method) in [
        ("data", PUT),
        ("logs", GET),
        ("other", GET),
        ("Data", GET),
        ("data", "/aura.xs3.v1.Bucket/getobject"),
        ("data", "/aura.xs3.v1.Bucket/GetObject/"),
        ("data", ""),
    ] {
        assert!(list.allows(name, method).is_none(), "{name} {method}");
    }
}
