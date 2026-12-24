//! Żądanie nadawcy na wspólnych wektorach `testdata/cell/sender-request.json`: te same bajty
//! podpisu, cel i odmowy co w Go.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aura_chain_sdk::secrets::MOST_PACKAGE_BYTES;
use aura_chain_sdk::sender::{
    self, Aimed, BeforeEpoch, Call, CellsEnd, GatewayRefusal, Method, Request, RequestError, Route,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_consensus::{Signature, SigningKey};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[serde(rename = "about")]
    _about: String,
    tags: Vec<String>,
    refusals: Vec<String>,
    ends: Ends,
    limits: Limits,
    cases: Vec<Case>,
    /// Zdarzenia strumienia komórek: sprawdza je Go.
    #[serde(rename = "events")]
    _events: serde::de::IgnoredAny,
    refused: Vec<Refused>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ends {
    code: u16,
    reasons: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    ahead_seconds: u64,
    skew_seconds: u64,
    guard_answer_bytes: usize,
    cells_message_bytes: usize,
    cell_answer_bytes: usize,
    cells_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    request: Asked,
    method: String,
    target: String,
    signed: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Refused {
    name: String,
    field: String,
    request: Asked,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Asked {
    chain_id: String,
    lease: String,
    service: String,
    route: String,
    pod: String,
    run: String,
    body: String,
    expires: u64,
}

impl Asked {
    /// Trasa z celem, jeśli ma ją kształt, który Rust umie wyrazić; trasa bez celu nie bierze go
    /// z samego typu.
    fn call(&self) -> Option<Call<'_>> {
        let aimed = Aimed {
            pod: &self.pod,
            run: &self.run,
            body: self.body.as_bytes(),
        };
        let none = self.pod.is_empty() && self.run.is_empty() && self.body.is_empty();
        match self.route.as_str() {
            "guard" if none => Some(Call::Guard),
            "cells" if none => Some(Call::Cells),
            "quote" => Some(Call::Quote(aimed)),
            "secrets" => Some(Call::Secrets(aimed)),
            _ => None,
        }
    }

    fn request(&self) -> Result<Request<'_>, RequestError> {
        Request::new(
            &self.chain_id,
            &self.lease,
            &self.service,
            self.call().expect("a route Rust can express"),
        )
    }
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("../../testdata/cell/sender-request.json")).unwrap()
}

fn key() -> SigningKey {
    SigningKey::from([1; 32])
}

/// Termin z nagłówka i podpis, bez sprawdzania.
fn read(header: &str) -> (u64, Signature) {
    let encoded = header.strip_prefix("Aura-Sender ").unwrap();
    let raw = STANDARD.decode(encoded).unwrap();
    assert_eq!(raw.len(), 72);
    let expires = u64::from_be_bytes(raw[..8].try_into().unwrap());
    let signature: [u8; 64] = raw[8..].try_into().unwrap();
    (expires, Signature::from(signature))
}

/// The sender signs the bytes of the vectors of an independent generator, the header carries the
/// time and the signature, and the request goes where the vectors say.
#[test]
fn the_sender_signs_the_bytes_of_the_vectors() {
    let vectors = vectors();
    assert!(
        vectors
            .tags
            .contains(&"aura-cell/v1/sender-request".to_owned())
    );
    assert_eq!(
        sender::SENDER_REQUEST_TAG,
        b"aura-cell/v1/sender-request".as_slice()
    );
    assert_eq!(vectors.cases.len(), 6);
    let key = key();
    for case in &vectors.cases {
        let request = case.request.request().unwrap();
        let signed = UNIX_EPOCH + Duration::from_secs(case.request.expires) - sender::REQUEST_AHEAD;
        let header = request.authorize(&key, signed).unwrap();
        let (expires, signature) = read(&header);
        assert_eq!(expires, case.request.expires, "{}", case.name);
        let bytes = hex::decode(&case.signed).unwrap();
        assert_eq!(
            key.verification_key().verify(&signature, &bytes),
            Ok(()),
            "{}",
            case.name
        );
        assert_eq!(
            header,
            format!(
                "Aura-Sender {}",
                STANDARD
                    .encode([&expires.to_be_bytes()[..], &key.sign(&bytes).to_bytes()].concat())
            ),
            "{}",
            case.name
        );
        assert_eq!(request.target(), case.target, "{}", case.name);
        assert_eq!(request.method().as_str(), case.method, "{}", case.name);
        assert_eq!(
            request.route().as_str(),
            case.request.route,
            "{}",
            case.name
        );
        assert_eq!(
            request.body(),
            case.request.body.as_bytes(),
            "{}",
            case.name
        );
    }
}

/// A request the vectors refuse is refused for the field they name; a route that takes no target
/// cannot carry one at all.
#[test]
fn the_sender_refuses_the_requests_of_the_vectors() {
    let vectors = vectors();
    assert!(!vectors.refused.is_empty());
    for refused in &vectors.refused {
        let asked = &refused.request;
        let Some(call) = asked.call() else {
            assert_eq!(refused.field, "route", "{}", refused.name);
            continue;
        };
        let want = match refused.field.as_str() {
            "chain" => RequestError::NoChain,
            "lease" => RequestError::NotALease,
            "service" => RequestError::NotAService,
            "pod" => RequestError::NotAPod,
            "run" => RequestError::NotARun,
            "body" => RequestError::Body,
            field => panic!("{}: {field}", refused.name),
        };
        assert_eq!(
            Request::new(&asked.chain_id, &asked.lease, &asked.service, call),
            Err(want),
            "{}",
            refused.name
        );
    }
}

#[test]
fn the_vectors_come_from_the_generator() {
    let sdk = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let status = std::process::Command::new("python3")
        .args(["-B", "testdata/gen/sender_request.py", "--check"])
        .current_dir(sdk)
        .status()
        .expect("python3 uruchamia generator wektorów");
    assert!(
        status.success(),
        "testdata/cell/sender-request.json różni się od generatora"
    );
}

/// The names and limits the gateway shares with the sender are those of the file.
#[test]
fn the_names_and_limits_of_the_gateway_are_those_of_the_file() {
    let vectors = vectors();
    let refusals: Vec<_> = [
        GatewayRefusal::Sender,
        GatewayRefusal::Expired,
        GatewayRefusal::Rate,
    ]
    .map(GatewayRefusal::as_str)
    .into();
    assert_eq!(vectors.refusals, refusals);
    let ends: Vec<_> = [CellsEnd::Renew, CellsEnd::GuardChanged]
        .map(CellsEnd::as_str)
        .into();
    assert_eq!(vectors.ends.reasons, ends);
    assert_eq!(vectors.ends.code, sender::CELLS_CLOSE_CODE);
    let limits = &vectors.limits;
    assert_eq!(limits.ahead_seconds, sender::REQUEST_AHEAD.as_secs());
    assert_eq!(limits.skew_seconds, sender::CLOCK_SKEW.as_secs());
    assert_eq!(limits.guard_answer_bytes, sender::MOST_GUARD_ANSWER_BYTES);
    assert_eq!(limits.cells_message_bytes, sender::MOST_CELLS_MESSAGE_BYTES);
    assert_eq!(limits.cell_answer_bytes, sender::MOST_CELL_ANSWER_BYTES);
    assert_eq!(limits.cells_seconds, sender::CELLS_LONGEST.as_secs());
}

const LEASE: &str = "akash1owner/7/1/1/akash1provider";
const RUN: &str = "00112233445566778899aabbccddeeff";

fn aimed(body: &[u8]) -> Aimed<'_> {
    Aimed {
        pod: "cell-0",
        run: RUN,
        body,
    }
}

/// A signature is for one request of one key: every field, the time and the key change it.
#[test]
fn a_signature_is_for_one_request_only() {
    let now = UNIX_EPOCH + Duration::from_secs(1_766_416_000);
    let key = key();
    let body = b"b".as_slice();
    let header = |chain, lease, service, call| {
        Request::new(chain, lease, service, call)
            .unwrap()
            .authorize(&key, now)
            .unwrap()
    };
    let first = header("c", LEASE, "s", Call::Quote(aimed(body)));
    let others = [
        header("d", LEASE, "s", Call::Quote(aimed(body))),
        header(
            "c",
            "akash1owner/7/1/2/akash1provider",
            "s",
            Call::Quote(aimed(body)),
        ),
        header("c", LEASE, "t", Call::Quote(aimed(body))),
        header("c", LEASE, "s", Call::Secrets(aimed(body))),
        header(
            "c",
            LEASE,
            "s",
            Call::Quote(Aimed {
                pod: "cell-1",
                ..aimed(body)
            }),
        ),
        header(
            "c",
            LEASE,
            "s",
            Call::Quote(Aimed {
                run: "00112233445566778899aabbccddeef0",
                ..aimed(body)
            }),
        ),
        header("c", LEASE, "s", Call::Quote(aimed(b"c"))),
    ];
    for other in &others {
        assert_eq!(read(other).0, read(&first).0);
        assert_ne!(read(other).1, read(&first).1);
    }
    let later = Request::new("c", LEASE, "s", Call::Quote(aimed(body)))
        .unwrap()
        .authorize(&key, now + Duration::from_secs(1))
        .unwrap();
    assert_eq!(read(&later).0, read(&first).0 + 1);
    let stranger = Request::new("c", LEASE, "s", Call::Quote(aimed(body)))
        .unwrap()
        .authorize(&SigningKey::from([2; 32]), now)
        .unwrap();
    assert_ne!(stranger, first);
}

/// The time is the moment of signing plus 60 s in whole seconds; a clock before 1970 has none.
#[test]
fn the_time_of_a_request_is_a_minute_ahead() {
    let request = Request::new("c", LEASE, "s", Call::Guard).unwrap();
    let key = key();
    let at = |nanos: u64| {
        let now = UNIX_EPOCH + Duration::from_nanos(nanos);
        read(&request.authorize(&key, now).unwrap()).0
    };
    assert_eq!(at(1_766_416_000_999_999_999), 1_766_416_060);
    assert_eq!(at(0), 60);
    assert_eq!(
        request.authorize(&key, UNIX_EPOCH - Duration::from_secs(61)),
        Err(BeforeEpoch)
    );
    assert_eq!(
        read(
            &request
                .authorize(&key, UNIX_EPOCH - Duration::from_secs(60))
                .unwrap()
        )
        .0,
        0
    );
    assert!(request.authorize(&key, SystemTime::now()).is_ok());
}

/// The shape of a request follows the Go rules at their edges.
#[test]
fn a_request_has_the_shape_the_gateway_takes() {
    fn new<'a>(
        lease: &'a str,
        service: &'a str,
        call: Call<'a>,
    ) -> Result<Request<'a>, RequestError> {
        Request::new("c", lease, service, call)
    }
    let most = vec![1; MOST_PACKAGE_BYTES];
    assert!(new(LEASE, "s", Call::Secrets(aimed(&most))).is_ok());
    assert_eq!(
        new(
            LEASE,
            "s",
            Call::Secrets(aimed(&[1; MOST_PACKAGE_BYTES + 1]))
        ),
        Err(RequestError::Body)
    );
    assert_eq!(
        new(LEASE, "s", Call::Quote(aimed(&[]))),
        Err(RequestError::Body)
    );
    // Etykieta DNS-1123 może zaczynać się cyfrą, a pod mieć etykiety dłuższe niż 63.
    assert!(new(LEASE, "1cell", Call::Guard).is_ok());
    assert!(new(LEASE, "a-b", Call::Guard).is_ok());
    assert_eq!(
        new(LEASE, "-a", Call::Guard),
        Err(RequestError::NotAService)
    );
    let long = "p".repeat(100) + "." + &"q".repeat(100);
    assert!(
        new(
            LEASE,
            "s",
            Call::Quote(Aimed {
                pod: &long,
                ..aimed(b"b")
            })
        )
        .is_ok()
    );
    assert_eq!(
        new(
            LEASE,
            "s",
            Call::Quote(Aimed {
                pod: "p.",
                ..aimed(b"b")
            })
        ),
        Err(RequestError::NotAPod)
    );
    assert_eq!(
        new(
            LEASE,
            "s",
            Call::Quote(Aimed {
                pod: ".p",
                ..aimed(b"b")
            })
        ),
        Err(RequestError::NotAPod)
    );
    assert!(new(&format!("a/{}/1/1/b", "9".repeat(20)), "s", Call::Guard).is_ok());
    assert!(
        new(
            &format!("a/1/{}/{}/b", "9".repeat(10), "9".repeat(10)),
            "s",
            Call::Guard
        )
        .is_ok()
    );
    assert_eq!(
        new(&format!("a/1/1/{}/b", "9".repeat(11)), "s", Call::Guard),
        Err(RequestError::NotALease)
    );
    for lease in [
        "a/1/1/1/",
        "/1/1/1/b",
        "a/1/1/0/b",
        "a/1/0/1/b",
        "a/0/1/1/b",
        "a/1/1/1/B",
        "a/1/1/1/b/",
    ] {
        assert_eq!(
            new(lease, "s", Call::Guard),
            Err(RequestError::NotALease),
            "{lease}"
        );
    }
    assert_eq!(
        new(
            LEASE,
            "s",
            Call::Quote(Aimed {
                run: "0011223344556677889gaabbccddeeff",
                ..aimed(b"b")
            })
        ),
        Err(RequestError::NotARun)
    );
    assert_eq!(Route::Guard.method(), Method::Get);
    assert_eq!(Route::Secrets.method(), Method::Post);
}

/// The debug form of a request does not repeat its body.
#[test]
fn a_request_does_not_print_its_body() {
    let body = b"a package of secrets".as_slice();
    let call = Call::Secrets(aimed(body));
    let request = Request::new("c", LEASE, "s", call).unwrap();
    for printed in [
        format!("{request:?}"),
        format!("{call:?}"),
        format!("{:?}", aimed(body)),
    ] {
        assert!(!printed.contains("package"), "{printed}");
        assert!(printed.contains("cell-0"), "{printed}");
    }
}

/// The header carries the time and the signature, never the key of the sender.
#[test]
fn a_header_does_not_carry_the_key() {
    let key = key();
    let request = Request::new("c", LEASE, "s", Call::Guard).unwrap();
    let header = request
        .authorize(&key, UNIX_EPOCH + Duration::from_secs(1_766_416_000))
        .unwrap();
    let raw = STANDARD
        .decode(header.strip_prefix("Aura-Sender ").unwrap())
        .unwrap();
    for secret in [key.as_bytes().as_slice(), key.verification_key().as_bytes()] {
        assert!(!raw.windows(secret.len()).any(|window| window == secret));
        assert!(!header.contains(&hex::encode(secret)));
        assert!(!header.contains(&STANDARD.encode(secret)));
    }
    assert!(!format!("{request:?}").contains(&hex::encode(key.as_bytes())));
}
