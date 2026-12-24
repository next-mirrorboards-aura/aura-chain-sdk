//! Droga do polityki przypiętej usłudze: każdy fakt z udowodnionych bajtów, który nie daje
//! polityki, ma swój powód, a ocena idzie pełną ścieżką metody, bez normalizacji.

use std::collections::HashMap;
use std::future::Future as _;

use aura_chain_sdk::proto::aura::catalog::v1::{Entry as CatalogEntry, Pin};
use aura_chain_sdk::proto::aura::policy::v1::PolicyHead;
use aura_chain_sdk::{catalog, policy};
use aura_policy::Kind;
use aura_policy::pinned::{
    Asked, At, Cataloged, Denied, Head, Read, Ready, Service, Source, Unready, admits,
    pinned_policy, read_content, read_entry, read_head, read_pin, ready as compose,
};
use buffa::Message;
use serde::Deserialize;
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
        CatalogEntry {
            r#type: r#type.to_owned(),
            version,
            publisher: "akash1publisher".to_owned(),
            ..Default::default()
        }
        .encode_to_vec()
    };
    const ECHO: &str = "xboards.echo.v1.Echo";
    assert_eq!(read_entry(Some(&entry(ECHO, 3)), ECHO, 3).map(drop), Ok(()));
    assert_eq!(
        read_entry(None, ECHO, 3).map(drop),
        Err(Unready::NoCatalogEntry)
    );
    for bytes in [
        vec![0xff],
        entry(ECHO, 4),
        entry("xboards.other.v1.Other", 3),
    ] {
        assert_eq!(
            read_entry(Some(&bytes), ECHO, 3).map(drop),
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

/// Polityka 4 w wersji 2 z treścią `bytes`, przypięta usłudze [`service`], złożona drogą.
fn ready_of(bytes: Vec<u8>) -> Ready {
    let mut store = Store::pinned(4, 1, bytes);
    compose_now(&mut store, Some(service())).unwrap()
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

const ECHO: &str = "xboards.echo.v1.Echo";
const CHAIN: &str = "mirrorboards-test";
const CLIENT: &str = "07-tendermint-0";

/// Pytanie testów: wpis katalogu echo w wersji 1 i przypięcie z łańcucha i klienta [`pin`].
const ASKED: Asked<'static> = Asked {
    r#type: ECHO,
    version: 1,
    chain_id: CHAIN,
    client_id: CLIENT,
};

/// Magazyny w pamięci: bajty pod (magazyn, klucz), odpowiedzi zapadki, pamięć treści i ślad
/// tego, o co droga pytała.
#[derive(Default)]
struct Store {
    entries: HashMap<(&'static str, Vec<u8>), Vec<u8>>,
    known: Option<Cataloged>,
    cataloged: usize,
    pin_seen: Option<Unready>,
    head_seen: Option<Unready>,
    remembered: Option<(At, Read)>,
    asked: Vec<&'static str>,
}

impl Store {
    /// Wpis katalogu echo w wersji 1, przypięcie (licznik `sequence`) polityki `policy`
    /// usługi [`service`] i głowa wersji 2 oraz treść `content` tej polityki.
    fn pinned(policy: u64, sequence: u64, content: Vec<u8>) -> Self {
        let mut store = Self::default();
        let entry = CatalogEntry {
            r#type: ECHO.to_owned(),
            version: 1,
            publisher: "akash1publisher".to_owned(),
            ..Default::default()
        };
        store.put(
            catalog::STORE_KEY,
            catalog::entry_key(ECHO, 1).to_vec(),
            entry.encode_to_vec(),
        );
        store.put(
            catalog::STORE_KEY,
            catalog::pin_key(7).to_vec(),
            pin(policy, sequence).encode_to_vec(),
        );
        store.put(
            policy::STORE_KEY,
            policy::head_key(policy).to_vec(),
            head(5, 2, hash(&content).to_vec()),
        );
        store.put(
            policy::STORE_KEY,
            policy::content_key(policy).to_vec(),
            content,
        );
        store
    }

    fn put(&mut self, store: &'static str, key: Vec<u8>, value: Vec<u8>) {
        self.entries.insert((store, key), value);
    }

    fn get(&self, store: &'static str, key: &[u8]) -> Option<Vec<u8>> {
        self.entries.get(&(store, key.to_vec())).cloned()
    }
}

impl Source for Store {
    type Error = std::convert::Infallible;

    // Magazyn pamięta jeden dowód wpisu, jakiegokolwiek typu: porównuje go droga.
    fn known(&self, _type: &str, _version: u64) -> Option<&Cataloged> {
        self.known.as_ref()
    }

    async fn entry(&mut self, r#type: &str, version: u64) -> Result<Option<Vec<u8>>, Self::Error> {
        self.asked.push("entry");
        Ok(self.get(catalog::STORE_KEY, &catalog::entry_key(r#type, version)))
    }

    fn cataloged(&mut self, cataloged: Cataloged) {
        self.cataloged += 1;
        self.known = Some(cataloged);
    }

    async fn pin(&mut self, service: u64) -> Result<Option<Vec<u8>>, Self::Error> {
        self.asked.push("pin");
        Ok(self.get(catalog::STORE_KEY, &catalog::pin_key(service)))
    }

    fn pin_seen(&mut self, _service: u64, _pin: &Pin) -> Result<(), Unready> {
        self.asked.push("pin seen");
        self.pin_seen.map_or(Ok(()), Err)
    }

    async fn head(&mut self, policy: u64) -> Result<Option<Vec<u8>>, Self::Error> {
        self.asked.push("head");
        Ok(self.get(policy::STORE_KEY, &policy::head_key(policy)))
    }

    fn head_seen(&mut self, _service: u64, _policy: u64, _head: &Head) -> Result<(), Unready> {
        self.asked.push("head seen");
        self.head_seen.map_or(Ok(()), Err)
    }

    fn remembered(&mut self, at: &At) -> Option<Read> {
        self.remembered
            .as_ref()
            .filter(|(seen, _)| seen == at)
            .map(|(_, read)| read.clone())
    }

    async fn content(&mut self, policy: u64) -> Result<Option<Vec<u8>>, Self::Error> {
        self.asked.push("content");
        Ok(self.get(policy::STORE_KEY, &policy::content_key(policy)))
    }

    fn remember(&mut self, at: At, read: &Read) {
        self.remembered = Some((at, read.clone()));
    }
}

/// Droga na magazynie `store` od razu: odczyty w pamięci nie czekają.
fn compose_now(store: &mut Store, service: Option<Service<'_>>) -> Result<Ready, Unready> {
    compose_asked(store, &ASKED, service)
}

/// Droga na magazynie `store` od razu dla pytania `asked`.
fn compose_asked(
    store: &mut Store,
    asked: &Asked<'_>,
    service: Option<Service<'_>>,
) -> Result<Ready, Unready> {
    let future = std::pin::pin!(compose(asked, service, store));
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match future.poll(&mut context) {
        std::task::Poll::Ready(Ok(read)) => read,
        std::task::Poll::Ready(Err(never)) => match never {},
        std::task::Poll::Pending => panic!("a store in memory does not wait"),
    }
}

#[test]
fn the_way_reads_in_its_order_and_builds_the_ready_policy() {
    let bytes = content(4, 5, 2, 5);
    let mut store = Store::pinned(4, 1, bytes.clone());
    let ready = compose_now(&mut store, Some(service())).unwrap();
    assert_eq!(
        (
            ready.service(),
            ready.pin_sequence(),
            ready.policy(),
            ready.version(),
            ready.hash()
        ),
        (7, 1, 4, 2, hash(&bytes))
    );
    assert_eq!(ready.policies().policies().len(), 1);
    assert_eq!(
        store.asked,
        ["entry", "pin", "pin seen", "head", "head seen", "content"]
    );
    assert_eq!(store.cataloged, 1);

    // Wpis znany z wcześniejszego dowodu i treść z pamięci: bez nowych odczytów tych dwóch.
    store.asked.clear();
    let again = compose_now(&mut store, Some(service())).unwrap();
    assert_eq!(again, ready);
    assert_eq!(store.asked, ["pin", "pin seen", "head", "head seen"]);
    assert_eq!(store.cataloged, 1);

    // Numer usługi w polityce gotowej to numer tożsamości, której przypięcie droga czytała.
    let pin = store.get(catalog::STORE_KEY, &catalog::pin_key(7)).unwrap();
    store.put(catalog::STORE_KEY, catalog::pin_key(9).to_vec(), pin);
    let nine = Service {
        number: 9,
        ..service()
    };
    assert_eq!(compose_now(&mut store, Some(nine)).unwrap().service(), 9);
}

/// Jedno źródło dla usług różnych typów (jak `x`): zachowany dowód wpisu jednego typu albo
/// wersji nie zastępuje wpisu innego, droga czyta go z dowodem.
#[test]
fn a_kept_catalog_entry_counts_only_for_its_type_and_version() {
    const OTHER: &str = "xboards.other.v1.Other";
    let other = Asked {
        r#type: OTHER,
        ..ASKED
    };
    let mut store = Store::pinned(4, 1, content(4, 5, 2, 5));
    compose_now(&mut store, Some(service())).unwrap();
    assert_eq!(
        store
            .known
            .as_ref()
            .map(|known| (known.r#type(), known.version())),
        Some((ECHO, 1))
    );

    store.asked.clear();
    assert_eq!(
        compose_asked(&mut store, &other, Some(service())),
        Err(Unready::NoCatalogEntry)
    );
    assert_eq!(store.asked, ["entry"]);
    let second = Asked {
        version: 2,
        ..ASKED
    };
    assert_eq!(
        compose_asked(&mut store, &second, Some(service())),
        Err(Unready::NoCatalogEntry)
    );

    let entry = CatalogEntry {
        r#type: OTHER.to_owned(),
        version: 1,
        publisher: "akash1publisher".to_owned(),
        ..Default::default()
    };
    store.put(
        catalog::STORE_KEY,
        catalog::entry_key(OTHER, 1).to_vec(),
        entry.encode_to_vec(),
    );
    compose_asked(&mut store, &other, Some(service())).unwrap();
    store.asked.clear();
    compose_now(&mut store, Some(service())).unwrap();
    assert_eq!(store.asked[0], "entry");
    assert_eq!(store.cataloged, 3);
}

#[test]
fn the_catalog_entry_comes_before_the_service_and_its_namespace() {
    let mut store = Store::pinned(4, 1, content(4, 5, 2, 5));
    store
        .entries
        .remove(&(catalog::STORE_KEY, catalog::entry_key(ECHO, 1).to_vec()));
    assert_eq!(compose_now(&mut store, None), Err(Unready::NoCatalogEntry));
    assert_eq!(store.cataloged, 0);

    let mut store = Store::pinned(4, 1, content(4, 5, 2, 5));
    assert_eq!(compose_now(&mut store, None), Err(Unready::ServiceUnknown));
    assert_eq!(store.asked, ["entry"]);

    let mut store = Store::pinned(4, 1, content(4, 5, 2, 5));
    let top = Service {
        owner: 0,
        ..service()
    };
    assert_eq!(
        compose_now(&mut store, Some(top)),
        Err(Unready::TopLevelService)
    );
    assert_eq!(store.asked, ["entry"]);
}

#[test]
fn the_ratchet_judges_a_pin_before_its_chain_and_a_head_before_its_content() {
    // Przypięcie innego klienta, ale zapadka odmawia pierwsza.
    let mut store = Store::pinned(4, 1, content(4, 5, 2, 5));
    let mut other = pin(4, 1);
    other.client_id = "07-tendermint-1".to_owned();
    store.put(
        catalog::STORE_KEY,
        catalog::pin_key(7).to_vec(),
        other.encode_to_vec(),
    );
    store.pin_seen = Some(Unready::OlderPin);
    assert_eq!(
        compose_now(&mut store, Some(service())),
        Err(Unready::OlderPin)
    );
    store.pin_seen = None;
    assert_eq!(
        compose_now(&mut store, Some(service())),
        Err(Unready::PinOfAnotherClient)
    );

    let mut store = Store::pinned(4, 1, content(4, 5, 2, 5));
    store.head_seen = Some(Unready::OlderVersion);
    assert_eq!(
        compose_now(&mut store, Some(service())),
        Err(Unready::OlderVersion)
    );
    assert_eq!(
        store.asked,
        ["entry", "pin", "pin seen", "head", "head seen"]
    );
}

#[test]
fn a_content_that_is_not_ready_is_remembered_too() {
    let mut store = Store::pinned(4, 1, content(4, 5, 2, 5));
    store.put(
        policy::STORE_KEY,
        policy::content_key(4).to_vec(),
        content(4, 5, 2, 6),
    );
    assert_eq!(
        compose_now(&mut store, Some(service())),
        Err(Unready::ContentOfAnotherHash)
    );
    store.asked.clear();
    assert_eq!(
        compose_now(&mut store, Some(service())),
        Err(Unready::ContentOfAnotherHash)
    );
    assert!(!store.asked.contains(&"content"));
}

/// Stany aury z wektorów `testdata/mirrorlink/readers.json`, te same, które czyta test bramki
/// strażnika: usługa 7 (`mania/echo`, przestrzeń 5, klucz 02 07…07) przy rekordzie „current”.
#[derive(Deserialize)]
struct Readers {
    states: Vec<ReaderState>,
}

#[derive(Deserialize)]
struct ReaderState {
    name: String,
    entries: Vec<GateEntry>,
}

#[derive(Deserialize)]
struct GateEntry {
    store: String,
    key: String,
    value: Option<String>,
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// Wynik drogi bez zapadki na wpisach bramki stanu `name` z `readers.json`.
fn of_reader_state(name: &str) -> Result<Ready, Unready> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/mirrorlink/readers.json"
    );
    let readers: Readers = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let state = readers
        .states
        .into_iter()
        .find(|state| state.name == name)
        .unwrap_or_else(|| panic!("no aura state {name:?}"));
    let mut store = Store::default();
    for entry in state.entries {
        let store_key = match entry.store.as_str() {
            "catalog" => catalog::STORE_KEY,
            "policy" => policy::STORE_KEY,
            other => panic!("a gate entry of store {other}"),
        };
        if let Some(value) = entry.value {
            store.put(store_key, unhex(&entry.key), unhex(&value));
        }
    }
    let key = [[2].as_slice(), &[7; 32]].concat();
    let service = Service {
        number: 7,
        owner: 5,
        key: &key,
    };
    compose_now(&mut store, Some(service))
}

/// Ten sam wynik, który strażnik ma dla tych stanów z pustą zapadką (test bramki w strażniku
/// porównuje swój wynik z drogą na tych samych bajtach).
#[test]
fn the_way_gives_each_state_of_the_reader_vectors() {
    let ready = |name| {
        let ready = of_reader_state(name).unwrap();
        (
            ready.service(),
            ready.pin_sequence(),
            ready.policy(),
            ready.version(),
        )
    };
    assert_eq!(of_reader_state("current"), Err(Unready::NotPinned));
    assert_eq!(ready("pinned"), (7, 1, 1, 1));
    assert_eq!(ready("pinned version 2"), (7, 1, 1, 2));
    assert_eq!(ready("repinned"), (7, 2, 2, 1));
    assert_eq!(
        of_reader_state("unpinned"),
        Err(Unready::Unpinned { sequence: 3 })
    );
    assert_eq!(
        of_reader_state("pinned with another key"),
        Err(Unready::PinOfAnotherKey)
    );
    // Bez zapadki starsze przypięcie i starsza wersja to zwykła gotowa polityka.
    assert_eq!(ready("older pin"), (7, 1, 1, 2));
    assert_eq!(
        of_reader_state("content of another hash"),
        Err(Unready::ContentOfAnotherHash)
    );
    assert_eq!(ready("older version"), (7, 6, 1, 2));
    assert_eq!(
        of_reader_state("no catalog entry"),
        Err(Unready::NoCatalogEntry)
    );
}
