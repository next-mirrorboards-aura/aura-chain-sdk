use aura_chain_sdk::class::{self, Class, Gpu, NoClass, Resources, UnknownClass};
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Vectors {
    overhead: ByConnector<VectorOverhead>,
    localnet_prices: BTreeMap<String, ByConnector<u64>>,
    classes: Vec<VectorClass>,
    smallest: BTreeMap<String, String>,
    refused: Vec<String>,
    matches: Vec<MatchCase>,
}

#[derive(Deserialize)]
struct ByConnector<T> {
    without_connector: T,
    with_connector: T,
}

#[derive(Deserialize)]
struct VectorOverhead {
    milli_cpu: u64,
    memory: u64,
    ephemeral: u64,
}

#[derive(Deserialize)]
struct MatchCase {
    resources: VectorResources,
    class: String,
}

#[derive(Deserialize)]
struct VectorResources {
    milli_cpu: u64,
    memory: u64,
    ephemeral: u64,
    #[serde(default)]
    gpu_model: String,
    #[serde(default)]
    gpu_cards: u64,
}

#[derive(Deserialize)]
struct VectorClass {
    name: String,
    family: String,
    milli_cpu: u64,
    memory: u64,
    ephemeral: u64,
    dedicated_cpu: bool,
    gpu: Option<VectorGpu>,
}

#[derive(Deserialize)]
struct VectorGpu {
    model: String,
    cards: u64,
    card_memory: u64,
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/class/vectors.json"
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[test]
fn the_classes_are_the_vectors_in_order() {
    let want: Vec<Class> = vectors()
        .classes
        .into_iter()
        .map(|c| Class {
            name: c.name,
            family: c.family,
            milli_cpu: c.milli_cpu,
            memory: c.memory,
            ephemeral: c.ephemeral,
            dedicated_cpu: c.dedicated_cpu,
            gpu: c.gpu.map(|g| Gpu {
                model: g.model,
                cards: g.cards,
                card_memory: g.card_memory,
            }),
        })
        .collect();

    assert_eq!(class::all(), want.as_slice());
    for c in &want {
        assert_eq!(class::parse(&c.name), Ok(c));
    }
}

#[test]
fn names_outside_the_list_are_refused() {
    let refused = vectors().refused;
    assert!(!refused.is_empty());

    for name in refused {
        assert_eq!(class::parse(&name), Err(UnknownClass(name.clone())));
    }
}

#[test]
fn each_family_wakes_in_its_smallest_class_and_grows_within_it() {
    let smallest = vectors().smallest;
    assert_eq!(smallest.len(), 6);

    for (family, name) in &smallest {
        assert_eq!(class::smallest(family).map(|c| &c.name), Some(name));
    }
    assert_eq!(class::smallest("x"), None);

    for c in class::all() {
        for other in class::all() {
            assert_eq!(
                class::within(other, c),
                other.family == c.family && other.milli_cpu <= c.milli_cpu,
                "{} within {}",
                other.name,
                c.name
            );
        }
    }
}

#[test]
fn matching_gives_the_class_of_exactly_its_resources() {
    let matches = vectors().matches;
    assert!(matches.iter().any(|m| m.class.is_empty()));

    for m in matches {
        let r = Resources {
            milli_cpu: m.resources.milli_cpu,
            memory: m.resources.memory,
            ephemeral: m.resources.ephemeral,
            gpu_model: (!m.resources.gpu_model.is_empty()).then_some(m.resources.gpu_model),
            gpu_cards: m.resources.gpu_cards,
        };
        let got = class::matching(&r);
        if m.class.is_empty() {
            assert_eq!(got, Err(NoClass(r)));
        } else {
            assert_eq!(got.map(|c| c.name.as_str()), Ok(m.class.as_str()));
        }
    }
}

/// Go and Rust count the same overhead and prices; a class with a card has no price on a localnet.
#[test]
fn the_overhead_and_the_localnet_prices_are_the_vectors() {
    let vectors = vectors();
    let over = &vectors.overhead;
    for (connector, want) in [
        (false, &over.without_connector),
        (true, &over.with_connector),
    ] {
        let got = class::overhead(connector);
        assert_eq!(
            (got.milli_cpu, got.memory, got.ephemeral),
            (want.milli_cpu, want.memory, want.ephemeral)
        );
    }
    for class in class::all() {
        let want = vectors.localnet_prices.get(&class.name);
        assert_eq!(want.is_none(), class.gpu.is_some(), "{}", class.name);
        for (connector, want) in [
            (false, want.map(|price| price.without_connector)),
            (true, want.map(|price| price.with_connector)),
        ] {
            assert_eq!(class.localnet_price(connector), want, "{}", class.name);
        }
    }
    assert_eq!(
        vectors.localnet_prices["s-0.25vcpu-256mb"].with_connector,
        2114
    );
}
