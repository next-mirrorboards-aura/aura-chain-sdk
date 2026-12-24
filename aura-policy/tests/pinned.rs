//! Droga do polityki przypiętej usłudze: każdy fakt z udowodnionych bajtów, który nie daje
//! polityki, ma swój powód, a ocena idzie pełną ścieżką metody, bez normalizacji.

use std::sync::Arc;

use aura_chain_sdk::proto::aura::catalog::v1::{Entry, Pin};
use aura_chain_sdk::proto::aura::policy::v1::PolicyHead;
use aura_policy::pinned::{
    Denied, Head, Ready, Service, Unready, admits, pinned_policy, read_content, read_entry,
    read_head, read_pin,
};
use aura_policy::{Kind, Policies};
use buffa::Message;
use sha2::{Digest, Sha256};

const KEY: [u8; 33] = [2; 33];

fn service() -> Service<'static> {
    Service {
        number: 7,
        owner: 5,
        key: &KEY,
    }
}

fn pin(policy: u64, sequence: u64) -> Pin {
    Pin {
        policy,
        sequence,
        mirrorboards_chain_id: "mirrorboards-test".to_owned(),
        client_id: "07-tendermint-0".to_owned(),
        key: KEY.to_vec(),
        ..Default::default()
    }
}

fn head(owner: u64, version: u64, hash: Vec<u8>) -> Vec<u8> {
    PolicyHead {
        admin: "akash1admin".to_owned(),
        owner,
        version,
        hash,
        ..Default::default()
    }
    .encode_to_vec()
}

/// Kanoniczna polityka: jedna reguła zgody na wywołanie każdej metody dla przestrzeni
/// `namespace` (pola w kolejności numerów, jak koder kanoniczny).
fn content(id: u64, owner: u64, version: u64, namespace: u64) -> Vec<u8> {
    content_of(id, owner, version, namespace, None)
}

/// To samo z zgodą tylko na metodę `method`, gdy jest.
fn content_of(id: u64, owner: u64, version: u64, namespace: u64, method: Option<&str>) -> Vec<u8> {
    let call = match method {
        // What.call_all = All {}
        None => vec![0x12, 0x00],
        // What.call_methods = Methods { names: [method] }
        Some(method) => {
            let name = method.as_bytes();
            let length = u8::try_from(name.len()).unwrap();
            let mut call = vec![0x1a, length + 2, 0x0a, length];
            call.extend_from_slice(name);
            call
        }
    };
    let namespaces = [0x0a, 0x01, u8::try_from(namespace).unwrap()]; // Namespaces.ids
    let mut rule = vec![0x08, 0x01, 0x1a, 0x03]; // effect ALLOW, who = namespaces
    rule.extend_from_slice(&namespaces);
    rule.extend_from_slice(&[0x32, u8::try_from(call.len()).unwrap()]); // what
    rule.extend_from_slice(&call);
    let mut policy = vec![
        0x08,
        u8::try_from(id).unwrap(),
        0x10,
        u8::try_from(owner).unwrap(),
        0x18,
        u8::try_from(version).unwrap(),
        0x22,
        u8::try_from(rule.len()).unwrap(),
    ];
    policy.extend_from_slice(&rule);
    policy
}

fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

#[test]
fn a_catalog_entry_is_proven_present_and_of_the_type_and_version() {
    let entry = |r#type: &str, version| {
        Entry {
            r#type: r#type.to_owned(),
            version,
            publisher: "akash1publisher".to_owned(),
            ..Default::default()
        }
        .encode_to_vec()
    };
    const ECHO: &str = "xboards.echo.v1.Echo";
    assert_eq!(read_entry(Some(&entry(ECHO, 3)), ECHO, 3), Ok(()));
    assert_eq!(read_entry(None, ECHO, 3), Err(Unready::NoCatalogEntry));
    for bytes in [
        vec![0xff],
        entry(ECHO, 4),
        entry("xboards.other.v1.Other", 3),
    ] {
        assert_eq!(
            read_entry(Some(&bytes), ECHO, 3),
            Err(Unready::UnreadableCatalogEntry)
        );
    }
}

#[test]
fn a_pin_is_proven_present_decodable_and_counted() {
    assert_eq!(read_pin(None), Err(Unready::NotPinned));
    assert_eq!(read_pin(Some(&[0xff])), Err(Unready::UnreadablePin));
    assert_eq!(
        read_pin(Some(&pin(1, 0).encode_to_vec())),
        Err(Unready::UnreadablePin)
    );
    assert_eq!(read_pin(Some(&pin(1, 3).encode_to_vec())), Ok(pin(1, 3)));
}

#[test]
fn a_pin_serves_the_service_only_of_this_chain_client_and_key() {
    let ok = pinned_policy(
        &pin(4, 1),
        &service(),
        "mirrorboards-test",
        "07-tendermint-0",
    );
    assert_eq!(ok, Ok(4));
    let at = |pin: &Pin, chain: &str, client: &str| pinned_policy(pin, &service(), chain, client);
    assert_eq!(
        at(&pin(0, 2), "mirrorboards-test", "07-tendermint-0"),
        Err(Unready::Unpinned { sequence: 2 })
    );
    assert_eq!(
        at(&pin(4, 1), "mirrorboards-other", "07-tendermint-0"),
        Err(Unready::PinOfAnotherChain)
    );
    assert_eq!(
        at(&pin(4, 1), "mirrorboards-test", "07-tendermint-1"),
        Err(Unready::PinOfAnotherClient)
    );
    let mut other = pin(4, 1);
    other.key[0] = 3;
    assert_eq!(
        at(&other, "mirrorboards-test", "07-tendermint-0"),
        Err(Unready::PinOfAnotherKey)
    );
    // Odpięcie innym kluczem, innego łańcucha albo klienta mówi o tym, nie o odpięciu.
    let mut unpinned = pin(0, 2);
    unpinned.key[0] = 3;
    assert_eq!(
        at(&unpinned, "mirrorboards-test", "07-tendermint-0"),
        Err(Unready::PinOfAnotherKey)
    );
    assert_eq!(
        at(&pin(0, 2), "mirrorboards-other", "07-tendermint-0"),
        Err(Unready::PinOfAnotherChain)
    );
    assert_eq!(
        at(&pin(0, 2), "mirrorboards-test", "07-tendermint-1"),
        Err(Unready::PinOfAnotherClient)
    );
}

#[test]
fn a_top_level_service_has_no_namespace_for_a_policy() {
    assert_eq!(service().namespace(), Ok(5));
    let top = Service {
        owner: 0,
        ..service()
    };
    assert_eq!(top.namespace(), Err(Unready::TopLevelService));
}

#[test]
fn a_head_has_content_of_the_namespace_of_the_service() {
    let good = head(5, 2, vec![9; 32]);
    assert_eq!(
        read_head(Some(&good), 5),
        Ok(Head {
            version: 2,
            hash: [9; 32]
        })
    );
    assert_eq!(read_head(None, 5), Err(Unready::PolicyUnknown));
    assert_eq!(read_head(Some(&[0xff]), 5), Err(Unready::UnreadableHead));
    assert_eq!(
        read_head(Some(&head(5, 0, Vec::new())), 5),
        Err(Unready::NoContent)
    );
    assert_eq!(
        read_head(Some(&head(5, 2, vec![9; 31])), 5),
        Err(Unready::UnreadableHead)
    );
    assert_eq!(
        read_head(Some(&head(6, 2, vec![9; 32])), 5),
        Err(Unready::PolicyOfAnotherOwner)
    );
}

#[test]
fn a_content_has_the_hash_and_names_its_entry() {
    let bytes = content(4, 5, 2, 5);
    let head = Head {
        version: 2,
        hash: hash(&bytes),
    };
    let policies = read_content(Some(&bytes), 4, 5, &head).unwrap();
    assert_eq!(policies.policies().len(), 1);

    assert_eq!(
        read_content(None, 4, 5, &head),
        Err(Unready::ContentMissing)
    );
    let other = content(4, 5, 2, 6);
    assert_eq!(
        read_content(Some(&other), 4, 5, &head),
        Err(Unready::ContentOfAnotherHash)
    );
    let unreadable = [0x08, 0x04];
    let at = |bytes: &[u8], policy, namespace, version| {
        read_content(
            Some(bytes),
            policy,
            namespace,
            &Head {
                version,
                hash: hash(bytes),
            },
        )
    };
    assert_eq!(at(&unreadable, 4, 5, 2), Err(Unready::UnreadableContent));
    assert_eq!(at(&bytes, 3, 5, 2), Err(Unready::ContentOfAnotherEntry));
    assert_eq!(at(&bytes, 4, 6, 2), Err(Unready::ContentOfAnotherEntry));
    assert_eq!(at(&bytes, 4, 5, 3), Err(Unready::ContentOfAnotherEntry));
}

fn ready(namespace: u64) -> Ready {
    ready_of(content(4, 5, 2, namespace))
}

fn ready_of(bytes: Vec<u8>) -> Ready {
    Ready {
        service: 7,
        pin_sequence: 1,
        policy: 4,
        version: 2,
        hash: hash(&bytes),
        policies: Arc::new(Policies::decode(&[&bytes]).unwrap()),
    }
}

#[test]
fn the_policy_admits_a_call_by_the_exact_path() {
    let ready = ready(5);
    assert_eq!(
        admits(&ready, 9, 5, Kind::Client, "/xboards.echo.v1.Echo/Say"),
        Ok(())
    );
    assert_eq!(
        admits(&ready, 5, 0, Kind::Client, "/xboards.echo.v1.Echo/Say"),
        Ok(())
    );
    assert_eq!(
        admits(&ready, 9, 6, Kind::Client, "/xboards.echo.v1.Echo/Say"),
        Err(Denied::Policy)
    );
    for path in [
        "/xboards.echo.v1.Echo/Say/",
        "//xboards.echo.v1.Echo/Say",
        "/xboards.echo.v1.Echo/%53ay",
        "xboards.echo.v1.Echo/Say",
        "",
    ] {
        assert_eq!(
            admits(&ready, 9, 5, Kind::Client, path),
            Err(Denied::Method),
            "{path:?}"
        );
    }
    // Zgoda na jedną metodę: inna wielkość liter to inna metoda.
    let one = ready_of(content_of(4, 5, 2, 5, Some("/xboards.echo.v1.Echo/Say")));
    assert_eq!(
        admits(&one, 9, 5, Kind::Client, "/xboards.echo.v1.Echo/Say"),
        Ok(())
    );
    for path in [
        "/xboards.echo.v1.Echo/say",
        "/Xboards.echo.v1.Echo/Say",
        "/xboards.echo.v1.Echo/Watch",
    ] {
        assert_eq!(
            admits(&one, 9, 5, Kind::Client, path),
            Err(Denied::Policy),
            "{path:?}"
        );
    }
    assert_eq!(
        admits(&ready, 9, 5, Kind::Client, "/xboards.echo.v1.Echo/%53ay"),
        Err(Denied::Method)
    );
    assert_eq!(
        admits(&ready, 5, 5, Kind::Client, "/xboards.echo.v1.Echo/Say"),
        Err(Denied::Caller)
    );
    assert_eq!(
        admits(&ready, 0, 0, Kind::Client, "/xboards.echo.v1.Echo/Say"),
        Err(Denied::Caller)
    );
}

#[test]
fn a_deny_for_a_role_stops_every_caller_while_roles_are_unknown() {
    // Zgoda dla każdego i zakaz dla roli `blocked` (Participants, pole 4) na każdą metodę.
    let allow = [0x08, 0x01, 0x2a, 0x00, 0x32, 0x02, 0x12, 0x00];
    let deny = [
        0x08, 0x02, 0x22, 0x09, 0x0a, 0x07, b'b', b'l', b'o', b'c', b'k', b'e', b'd', 0x32, 0x02,
        0x12, 0x00,
    ];
    let mut policy = vec![0x08, 0x04, 0x10, 0x05, 0x18, 0x02];
    for rule in [&allow[..], &deny[..]] {
        policy.extend_from_slice(&[0x22, u8::try_from(rule.len()).unwrap()]);
        policy.extend_from_slice(rule);
    }
    let ready = ready_of(policy);
    assert_eq!(
        admits(&ready, 9, 5, Kind::Client, "/xboards.echo.v1.Echo/Say"),
        Err(Denied::Policy)
    );
}

#[test]
fn the_roles_are_unknown_in_one_place() {
    // KP6 zmienia tryb ról jednym cięciem: jedno użycie w drodze do stanu „gotowe”, z której
    // biorą strażnik i `x`.
    let source = include_str!("../src/pinned.rs");
    let needle = ["Roles", "::Unknown"].concat();
    assert_eq!(source.matches(needle.as_str()).count(), 1);
}
