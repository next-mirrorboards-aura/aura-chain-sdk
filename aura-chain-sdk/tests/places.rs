//! Lista miejsc łącznika na wektorach `testdata/cell/places.json` z niezależnego generatora
//! `testdata/gen/places.py`.

use aura_chain_sdk::cell::connections::MOST_CONNECTIONS;
use aura_chain_sdk::cell::places::{
    MOST_PLACES, MOST_PLACES_BYTES, PlaceAddress, Places, PlacesError, REFUSAL_HEADER, Refusal,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    most_places: usize,
    most_bytes: usize,
    localnet: String,
    elsewhere: Vec<String>,
    accepted: Vec<Accepted>,
    localnet_only: Vec<Accepted>,
    refusal_header: String,
    refusals: Vec<String>,
    refused: Vec<Refused>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Accepted {
    name: String,
    list: String,
    places: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    address: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Refused {
    name: String,
    list: String,
    why: String,
}

fn vectors() -> Vectors {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/cell/places.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn why(error: &PlacesError) -> &'static str {
    match error {
        PlacesError::Empty => "empty",
        PlacesError::TooLong(_) => "long",
        PlacesError::TooMany(_) => "many",
        PlacesError::Form(_) => "form",
        PlacesError::Order(_) => "order",
        PlacesError::Address(_) => "address",
    }
}

#[test]
fn a_list_has_one_form_and_the_addresses_of_its_aura() {
    let vectors = vectors();
    assert_eq!(vectors.most_places, MOST_PLACES);
    assert_eq!(vectors.most_places, MOST_CONNECTIONS);
    assert_eq!(vectors.most_bytes, MOST_PLACES_BYTES);
    assert!(!vectors.accepted.is_empty() && !vectors.localnet_only.is_empty());
    assert!(!vectors.elsewhere.is_empty() && !vectors.refused.is_empty());

    let taken = |case: &Accepted, aura: &str| {
        let list = Places::decode(&case.list, aura)
            .unwrap_or_else(|error| panic!("{} on {aura:?}: {error}", case.name));
        assert_eq!(list.encode(), case.list, "{}", case.name);
        let read: Vec<_> = list
            .iter()
            .map(|place| (place.name.clone(), place.address.to_string()))
            .collect();
        let meant: Vec<_> = case
            .places
            .iter()
            .map(|entry| (entry.name.clone(), entry.address.clone()))
            .collect();
        assert_eq!(read, meant, "{}", case.name);
    };
    let refused = |name: &str, list: &str, aura: &str, reason: &str| {
        let error = Places::decode(list, aura).expect_err(name);
        assert_eq!(why(&error), reason, "{name} on {aura:?}: {error}");
    };
    for case in &vectors.accepted {
        taken(case, &vectors.localnet);
        for aura in &vectors.elsewhere {
            taken(case, aura);
        }
    }
    for case in &vectors.localnet_only {
        taken(case, &vectors.localnet);
        for aura in &vectors.elsewhere {
            refused(&case.name, &case.list, aura, "address");
        }
    }
    for case in &vectors.refused {
        for aura in vectors.elsewhere.iter().chain([&vectors.localnet]) {
            refused(&case.name, &case.list, aura, &case.why);
        }
    }
}

/// The refusals of a manifest for its places are those of the file, and only they are read back.
#[test]
fn the_refusals_of_a_provider_are_those_of_the_file() {
    let vectors = vectors();
    assert!(REFUSAL_HEADER.eq_ignore_ascii_case(&vectors.refusal_header));
    let refusals = [Refusal::None, Refusal::Unlisted];
    assert_eq!(vectors.refusals, refusals.map(Refusal::as_str));
    for refusal in refusals {
        assert_eq!(Refusal::of(refusal.as_str()), Some(refusal));
    }
    for other in ["", "places", "Places_none", "places-none", "no_cell"] {
        assert_eq!(Refusal::of(other), None, "{other:?}");
    }
}

fn place(name: &str, address: &str) -> PlaceAddress {
    PlaceAddress {
        name: name.to_owned(),
        address: address.parse().unwrap(),
    }
}

#[test]
fn a_new_list_puts_its_places_in_order_and_keeps_every_rule() {
    let list = Places::new(
        vec![
            place("schowek", "10.0.0.7:7002"),
            place("echo", "10.0.0.7:7001"),
        ],
        "aura-localnet",
    )
    .unwrap();
    assert_eq!(list.encode(), "echo=10.0.0.7:7001,schowek=10.0.0.7:7002");
    assert_eq!(Places::decode(&list.encode(), "aura-localnet"), Ok(list));

    let many = |count: u16| {
        (0..count).map(|port| place(&format!("p{port}"), &format!("10.0.0.7:{}", port + 1)))
    };
    assert!(Places::new(many(32).collect(), "aura-localnet").is_ok());
    for (places, reason) in [
        (Vec::new(), "empty"),
        (many(33).collect(), "many"),
        (
            vec![place("a", "10.0.0.7:1"), place("a", "10.0.0.7:2")],
            "order",
        ),
        (vec![place("A", "10.0.0.7:1")], "form"),
        (vec![place("a,b", "10.0.0.7:1")], "form"),
        (vec![place("a", "10.0.0.7:0")], "form"),
        (vec![place("a", "[::ffff:10.0.0.7]:1")], "form"),
        (vec![place("a", "[fd12::7%1]:1")], "form"),
        (vec![place("a", "127.0.0.1:1")], "address"),
    ] {
        let error = Places::new(places, "aura-localnet").unwrap_err();
        assert_eq!(why(&error), reason, "{error}");
    }
    assert_eq!(
        Places::new(vec![place("a", "10.0.0.7:1")], "akashnet-2"),
        Err(PlacesError::Address("a=10.0.0.7:1".to_owned()))
    );
}

#[test]
fn an_address_is_found_only_by_its_whole_name() {
    let list = Places::decode(
        "echo=1.2.3.4:7001,schowek=1.2.3.4:7002,schowek-2=1.2.3.4:7003",
        "akashnet-2",
    )
    .unwrap();
    assert_eq!(
        list.address("schowek"),
        Some("1.2.3.4:7002".parse().unwrap())
    );
    for name in ["schow", "schowek-", "schowek-22", "Schowek", "chowek", ""] {
        assert_eq!(list.address(name), None, "{name:?}");
    }
}
