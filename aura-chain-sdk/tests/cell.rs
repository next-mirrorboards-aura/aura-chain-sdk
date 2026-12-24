//! Najem, `report_data` i sprawdzenie raportu komórki na wektorach
//! `aura/attestation/testdata/report-data.json` (generator `testdata/gen/report_data.py`), tych
//! samych, które sprawdzają aura-cell i pakiet Go `attestation`, oraz koperta strażnika na wektorach
//! `testdata/cell/guard-envelope.json`, wspólnych z `ServiceGuard.Envelope` w Go.

use aura_chain_sdk::cell::guard_envelope::Envelope;
use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::cell::quote::{self, Isolation, Quote, QuoteError};
use aura_chain_sdk::cell::report_data::{self, Service};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use mirrorboards_chain_sdk::envelope::Suite;
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../aura/attestation/testdata/report-data.json"
    );
    serde_json::from_slice(&std::fs::read(path).expect("wektory report_data"))
        .expect("wektory report_data w JSON")
}

fn unhex<const N: usize>(text: &Value) -> [u8; N] {
    hex::decode(text.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn the_report_data_of_every_domain_is_that_of_the_vectors() {
    let vectors = vectors();
    let vectors = vectors["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 9);

    for vector in vectors {
        let text = vector["lease_text"].as_str().unwrap();
        let lease = Lease::parse(text).unwrap();
        assert_eq!(lease.to_string(), text);
        assert_eq!(
            hex::encode(lease.encode()),
            vector["lease_bytes"].as_str().unwrap()
        );

        let nonce = unhex::<64>(&vector["nonce"]);
        let got = match vector["kind"].as_str().unwrap() {
            "nonce" => report_data::nonce_data(&lease, &nonce),
            "tls" => report_data::tls_data(&lease, &unhex(&vector["spki"]), &nonce),
            "secrets" => report_data::secrets_data(
                &lease,
                &Service::parse(vector["service"].as_str().unwrap()).unwrap(),
                Suite::from_number(vector["suite"].as_u64().unwrap()).unwrap(),
                &unhex(&vector["hpke_key"]),
                &nonce,
            ),
            kind => panic!("a vector of kind {kind}"),
        };
        assert_eq!(got, unhex::<64>(&vector["report_data"]), "{vector}");
    }
}

#[test]
fn the_envelope_of_a_guard_is_that_of_the_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/cell/guard-envelope.json"
    );
    let vectors: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let guard = &case["guard"];
        let text = |name: &str| guard[name].as_str().unwrap();
        let number = |name: &str| guard[name].as_u64().unwrap();
        let envelope = Envelope {
            service_identity: text("service_identity"),
            service_type: text("service_type"),
            catalog_version: number("catalog_version"),
            workload_digest: unhex(&guard["workload_digest"]),
            port: number("port").try_into().unwrap(),
            installation: text("installation"),
            mirrorboards_chain_id: text("mirrorboards_chain_id"),
            checkpoint: (
                number("checkpoint_height"),
                unhex(&guard["checkpoint_hash"]),
            ),
            sender: unhex(&guard["sender"]),
            epoch: number("epoch"),
        };
        let expected: Vec<(String, String)> =
            serde_json::from_value(case["envelope"].clone()).unwrap();
        assert_eq!(envelope.environment(), expected, "{}", case["name"]);
    }
}

#[test]
fn the_rejected_leases_of_the_vectors_are_refused() {
    let vectors = vectors();
    let rejected = vectors["rejected"].as_array().unwrap();
    assert!(rejected.len() >= 20, "{} rejected vectors", rejected.len());
    for vector in rejected {
        let text = vector["lease_text"].as_str().unwrap();
        assert!(
            Lease::parse(text).is_err(),
            "{}: {text:?} parsed",
            vector["why"]
        );
    }
}

#[test]
fn a_service_is_only_a_name_of_the_chain() {
    for name in ["mania/echo", "echo", "acme/billing-api"] {
        assert_eq!(Service::parse(name).unwrap().as_str(), name);
    }
    for text in [
        "",
        "ma/echo",
        "mania/",
        "mania/echo/x",
        "Mania/echo",
        "mania/-echo",
    ] {
        assert!(Service::parse(text).is_err(), "{text:?} taken as a service");
    }
}

/// Raporty tej samej komórki w różnych domenach, najmach, usługach, zestawach i kluczach są
/// różne.
#[test]
fn every_input_of_the_secrets_domain_changes_the_report_data() {
    let vectors = vectors();
    let one = Lease::parse(vectors["vectors"][0]["lease_text"].as_str().unwrap()).unwrap();
    let other = Lease::parse(vectors["vectors"][5]["lease_text"].as_str().unwrap()).unwrap();
    let echo = Service::parse("mania/echo").unwrap();
    let nonce = [9; 64];
    let base = report_data::secrets_data(&one, &echo, Suite::One, &[7; 32], &nonce);

    assert_ne!(
        base,
        report_data::secrets_data(&other, &echo, Suite::One, &[7; 32], &nonce)
    );
    assert_ne!(
        base,
        report_data::secrets_data(
            &one,
            &Service::parse("mania/echo2").unwrap(),
            Suite::One,
            &[7; 32],
            &nonce
        )
    );
    assert_ne!(
        base,
        report_data::secrets_data(&one, &echo, Suite::One, &[8; 32], &nonce)
    );
    assert_ne!(
        base,
        report_data::secrets_data(&one, &echo, Suite::One, &[7; 32], &[8; 64])
    );
    assert_ne!(base, report_data::nonce_data(&one, &nonce));
}

fn quote(platform: &str, magic: &[u8], data: &[u8]) -> Quote {
    Quote {
        report: STANDARD.encode([magic, data].concat()),
        cert_chain: String::new(),
        tee_platform: platform.to_owned(),
        auxblob: String::new(),
        tls_bound: false,
    }
}

const WANT: [u8; 64] = [5; 64];
const LOCALNET: &str = quote::LOCALNET_CHAIN_ID;

#[test]
fn a_dev_quote_passes_only_for_a_tee_lease_on_the_localnet() {
    let dev = quote("dev", &quote::DEV_MAGIC, &WANT);
    assert_eq!(quote::verify(&dev, LOCALNET, Isolation::Tee, &WANT), Ok(()));
    assert_eq!(
        quote::verify(&dev, "aura-1", Isolation::Tee, &WANT),
        Err(QuoteError::DevOffLocalnet("aura-1".to_owned()))
    );
    assert!(matches!(
        quote::verify(&dev, LOCALNET, Isolation::Plain, &WANT),
        Err(QuoteError::Isolation { .. })
    ));
}

#[test]
fn a_none_quote_passes_only_for_a_plain_lease() {
    let none = quote("none", &quote::NONE_MAGIC, &WANT);
    assert_eq!(
        quote::verify(&none, "aura-1", Isolation::Plain, &WANT),
        Ok(())
    );
    assert_eq!(
        quote::verify(&none, LOCALNET, Isolation::Plain, &WANT),
        Ok(())
    );
    assert_eq!(
        quote::verify(&none, "aura-1", Isolation::Tee, &WANT),
        Err(QuoteError::Isolation {
            platform: "none".to_owned(),
            isolation: Isolation::Tee
        })
    );
}

#[test]
fn a_hardware_or_unknown_platform_is_refused() {
    for platform in ["snp", "tdx"] {
        assert_eq!(
            quote::verify(
                &quote(platform, b"", &WANT),
                LOCALNET,
                Isolation::Tee,
                &WANT
            ),
            Err(QuoteError::Unsupported(platform.to_owned()))
        );
    }
    for platform in ["", "DEV", "sev", "none "] {
        assert_eq!(
            quote::verify(
                &quote(platform, &quote::NONE_MAGIC, &WANT),
                LOCALNET,
                Isolation::Plain,
                &WANT
            ),
            Err(QuoteError::UnknownPlatform(platform.to_owned()))
        );
    }
}

#[test]
fn a_quote_for_something_else_or_of_another_shape_is_refused() {
    let wrong = quote("none", &quote::NONE_MAGIC, &[6; 64]);
    assert_eq!(
        quote::verify(&wrong, LOCALNET, Isolation::Plain, &WANT),
        Err(QuoteError::ReportData)
    );

    let malformed = [
        quote("none", &quote::DEV_MAGIC, &WANT),
        quote("dev", &quote::NONE_MAGIC, &WANT),
        quote("none", &quote::NONE_MAGIC, &WANT[..63]),
        quote(
            "none",
            &quote::NONE_MAGIC,
            &[WANT.as_slice(), &[0]].concat(),
        ),
        Quote {
            report: "not base64!".to_owned(),
            ..quote("none", b"", &[])
        },
        Quote {
            cert_chain: "x".to_owned(),
            ..quote("none", &quote::NONE_MAGIC, &WANT)
        },
        Quote {
            auxblob: "x".to_owned(),
            ..quote("none", &quote::NONE_MAGIC, &WANT)
        },
        Quote {
            tls_bound: true,
            ..quote("none", &quote::NONE_MAGIC, &WANT)
        },
    ];
    for quote in malformed {
        let isolation = if quote.tee_platform == "dev" {
            Isolation::Tee
        } else {
            Isolation::Plain
        };
        assert!(
            matches!(
                quote::verify(&quote, LOCALNET, isolation, &WANT),
                Err(QuoteError::Malformed(_))
            ),
            "{quote:?}"
        );
    }
}

#[test]
fn the_vectors_come_from_the_generator() {
    let sdk = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let status = std::process::Command::new("python3")
        .args(["-B", "testdata/gen/report_data.py", "--check"])
        .current_dir(sdk)
        .status()
        .expect("python3 uruchamia generator wektorów");
    assert!(
        status.success(),
        "aura/attestation/testdata/report-data.json różni się od generatora"
    );
}

/// Skrót jawnej konfiguracji strażnika: tylko podane zmienne z przedrostkami strażnika, kolejność
/// podania bez znaczenia, każda zmiana nazwy albo wartości to inny skrót.
#[test]
fn the_guard_config_hashes_only_the_given_variables_of_the_guard() {
    use aura_chain_sdk::cell::guard_config::{GuardConfig, GuardOf};

    let given = [
        ("AURA_GUARD_UPSTREAM", "127.0.0.1:8091"),
        ("KOREA_SERVER_LISTEN", "0.0.0.0:8791"),
        ("KOREA_CALLER_GUARD_TOKEN_FILE", "/run/aura-guard/token"),
        ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
    ];
    let config = GuardConfig::from_pairs(
        GuardOf::Cell,
        given.iter().copied().chain([("PATH", "/bin")]),
    )
    .unwrap();
    let names: Vec<_> = config.variables().map(|(name, _)| name).collect();
    assert_eq!(
        names,
        [
            "AURA_GUARD_SERVICE_TYPE",
            "AURA_GUARD_UPSTREAM",
            "KOREA_CALLER_GUARD_TOKEN_FILE",
            "KOREA_SERVER_LISTEN"
        ]
    );
    assert_eq!(
        GuardConfig::from_pairs(GuardOf::Cell, given.iter().rev().copied())
            .unwrap()
            .hash(),
        config.hash()
    );

    // Kanoniczny CBOR: mapa 4 par, klucze rosnąco po bajtach kodowania (krótsze najpierw).
    let encoded = config.encode();
    assert_eq!(encoded[0], 0xa4);
    assert_eq!(&encoded[1..21], b"\x73AURA_GUARD_UPSTREAM");

    let mut changed = given;
    changed[0].1 = "127.0.0.1:8092";
    assert_ne!(
        GuardConfig::from_pairs(GuardOf::Cell, changed)
            .unwrap()
            .hash(),
        config.hash()
    );
    let mut renamed = given;
    renamed[1].0 = "AURA_GUARD_SERVICE_TYPO";
    assert_ne!(
        GuardConfig::from_pairs(GuardOf::Cell, renamed)
            .unwrap()
            .hash(),
        config.hash()
    );
    assert_ne!(
        GuardConfig::from_pairs(
            GuardOf::Cell,
            given.iter().copied().chain([("AURA_GUARD_EXTRA", "")])
        )
        .unwrap()
        .hash(),
        config.hash()
    );

    // Złoty skrót, policzony niezależnie (Python: hashlib i ręczny CBOR): zmiana kodowania albo
    // znacznika musi być świadoma, bo x deploy, nadawca i komórka liczą go w różnych wersjach.
    assert_eq!(
        hex::encode(config.hash()),
        "940f3ae4d22406ef36d23dce99d5ff54432f488c9c343fd2929da0eef6e26036"
    );
}
