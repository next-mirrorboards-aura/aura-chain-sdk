//! `aura-seal` jako proces: pakiet na stdout otwiera komórka, sekret nie wycieka do wyjść,
//! a każdy zły argument albo zła linia stdin kończy się nazwanym błędem bez wartości.

use std::io::{ErrorKind, Write};
use std::process::{Child, Command, Output, Stdio};

use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::cell::quote::DEV_MAGIC;
use aura_chain_sdk::cell::report_data::{self, Service};
use aura_chain_sdk::proto::aura::catalog::v1 as proto;
use aura_chain_sdk::secrets::{self, HpkeSecret, Recipient};
use aura_chain_sdk::sender_key::SenderKey;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use buffa::Message as _;
use ed25519_consensus::SigningKey;
use hpke::rand_core::{CryptoRng, RngCore};
use mirrorboards_chain_sdk::envelope::Suite;

const LEASE: &str = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr/1/1/1/akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f";
const SECRET: &[u8] = b"the-state-key-of-the-guard-0123456789";
const SEED: [u8; 32] = [9; 32];

/// Bieżący klucz tożsamości usługi w testach.
const IDENTITY_KEY: [u8; 33] = [2; 33];

/// Wiązanie usługi, jak je zapisuje łańcuch, w hex, z polami `edit` zmienionymi.
fn binding(edit: impl FnOnce(&mut proto::Binding)) -> String {
    let mut entry = proto::Binding {
        lease: LEASE.to_owned(),
        manifest_service: "echo".to_owned(),
        guard_config_hash: vec![4; 32],
        sequence: 1,
        mirrorboards_chain_id: "mirrorboards-localnet".to_owned(),
        key: IDENTITY_KEY.to_vec(),
        ..Default::default()
    };
    edit(&mut entry);
    hex::encode(entry.encode_to_vec())
}

struct TestRng(u8);

impl RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }
    fn fill_bytes(&mut self, destination: &mut [u8]) {
        for byte in destination {
            self.0 = self.0.wrapping_mul(31).wrapping_add(7);
            *byte = self.0;
        }
    }
}

impl CryptoRng for TestRng {}

fn write_key(path: &std::path::Path, text: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

struct Fixture {
    dir: tempfile::TempDir,
    hpke: HpkeSecret,
}

fn fixture() -> Fixture {
    let hpke = HpkeSecret::generate(&mut TestRng(1));
    let dir = tempfile::tempdir().unwrap();
    let lease = Lease::parse(LEASE).unwrap();
    let service = Service::parse("mania/echo").unwrap();
    let data = report_data::secrets_data(&lease, &service, Suite::One, hpke.public(), &[3; 64]);
    let offer = serde_json::json!({
        "report": STANDARD.encode([&DEV_MAGIC[..], &data[..]].concat()),
        "cert_chain": "",
        "tee_platform": "dev",
        "auxblob": "",
        "tls_bound": false,
        "hpke_key": STANDARD.encode(hpke.public()),
        "expires_in": 300,
    });
    std::fs::write(dir.path().join("offer.json"), offer.to_string()).unwrap();
    write_key(
        &dir.path().join("sender.key"),
        &format!("{}\n", hex::encode(SEED)),
        0o600,
    );
    Fixture { dir, hpke }
}

fn seal(fixture: &Fixture, extra: &[(&str, &str)], stdin: &[u8]) -> Output {
    let mut args = vec![
        ("--lease", LEASE.to_owned()),
        ("--service", "mania/echo".to_owned()),
        ("--isolation", "tee".to_owned()),
        ("--chain-id", "aura-localnet".to_owned()),
        ("--manifest-service", "echo".to_owned()),
        ("--binding-service", "12".to_owned()),
        ("--binding", binding(|_| {})),
        (
            "--mirrorboards-chain-id",
            "mirrorboards-localnet".to_owned(),
        ),
        ("--identity-key", hex::encode(IDENTITY_KEY)),
        ("--nonce", hex::encode([3; 64])),
        (
            "--offer",
            fixture.dir.path().join("offer.json").display().to_string(),
        ),
        ("--epoch", "1".to_owned()),
        ("--issued-at", "1766300000".to_owned()),
        ("--min-height", "3".to_owned()),
        ("--config-hash", hex::encode([4; 32])),
        (
            "--sender-key",
            fixture.dir.path().join("sender.key").display().to_string(),
        ),
    ];
    for (name, value) in extra {
        args.iter_mut().find(|(n, _)| n == name).unwrap().1 = (*value).to_owned();
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_aura-seal"))
        .arg("seal")
        .args(args.iter().flat_map(|(n, v)| [n.to_string(), v.clone()]))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    give(&mut child, stdin);
    child.wait_with_output().unwrap()
}

/// Daje programowi `stdin` i zamyka je. Program, który odmówił po samych argumentach, mógł się już
/// skończyć: wtedy rozstrzyga jego wynik, a nie zapis.
fn give(child: &mut Child, stdin: &[u8]) {
    match child.stdin.take().unwrap().write_all(stdin) {
        Err(error) if error.kind() == ErrorKind::BrokenPipe => {}
        written => written.unwrap(),
    }
}

fn line(name: &str, value: &[u8]) -> Vec<u8> {
    format!("{name}={}\n", STANDARD.encode(value)).into_bytes()
}

fn leaks(output: &Output) -> bool {
    let encoded = STANDARD.encode(SECRET);
    [&output.stdout, &output.stderr].iter().any(|out| {
        out.windows(SECRET.len()).any(|w| w == SECRET)
            || out.windows(encoded.len()).any(|w| w == encoded.as_bytes())
    })
}

#[test]
fn the_package_on_stdout_opens_in_the_cell_and_holds_no_secret_in_the_clear() {
    let fixture = fixture();
    let output = seal(
        &fixture,
        &[],
        &[line("state-key", SECRET), line("token", b"x")].concat(),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    assert!(!leaks(&output));

    let lease = Lease::parse(LEASE).unwrap();
    let service = Service::parse("mania/echo").unwrap();
    let delivered = secrets::open_in_cell(
        &output.stdout,
        &Recipient {
            lease: &lease,
            service: &service,
            epoch: 1,
            config: [4; 32],
            sender: SenderKey::from_bytes(SigningKey::from(SEED).verification_key().to_bytes())
                .unwrap(),
        },
        fixture.hpke,
    )
    .unwrap();
    assert_eq!(delivered.secrets.get("state-key"), Some(SECRET));
    assert_eq!(delivered.secrets.get("token"), Some(&b"x"[..]));
    assert_eq!(
        (delivered.terms.issued_at, delivered.terms.min_height),
        (1_766_300_000, 3)
    );
}

/// Przypadek odmowy: zmienione argumenty, stdin i fragment błędu.
type Refusal<'a> = (Vec<(&'a str, &'a str)>, Vec<u8>, &'a str);

#[test]
fn every_refusal_is_named_and_never_shows_the_secret() {
    let fixture = fixture();
    let good = line("state-key", SECRET);
    let zeros = "00".repeat(64);
    let other_config = hex::encode([5; 32]);
    let other_lease = binding(|entry| entry.lease = LEASE.replace("/1/1/1/", "/2/1/1/"));
    let revoked = binding(|entry| {
        entry.lease.clear();
        entry.manifest_service.clear();
        entry.guard_config_hash.clear();
    });
    let other_key = hex::encode([3; 33]);
    let cases: Vec<Refusal> = vec![
        (
            vec![("--nonce", zeros.as_str())],
            good.clone(),
            "the report is not for what was asked",
        ),
        (
            vec![("--chain-id", "aura-1")],
            good.clone(),
            "a binding without a proof only on the aura-localnet chain",
        ),
        (vec![("--isolation", "plain")], good.clone(), "isolation"),
        (
            vec![("--service", "mania/other")],
            good.clone(),
            "the report is not for what was asked",
        ),
        (vec![("--lease", "x")], good.clone(), "not a lease"),
        // Wiązanie daje nadawca: każda niezgodność z tym, dla kogo pieczętuje, to jego błąd.
        (
            vec![("--manifest-service", "web")],
            good.clone(),
            "the binding of the service names another place, lease",
        ),
        (
            vec![("--config-hash", other_config.as_str())],
            good.clone(),
            "the binding of the service names another place, lease",
        ),
        (
            vec![("--binding", other_lease.as_str())],
            good.clone(),
            "the binding of the service names another place, lease",
        ),
        (
            vec![("--binding", revoked.as_str())],
            good.clone(),
            "the binding of the service is revoked",
        ),
        (
            vec![("--identity-key", other_key.as_str())],
            good.clone(),
            "signed by another key",
        ),
        (
            vec![("--mirrorboards-chain-id", "mirrorboards-1")],
            good.clone(),
            "another Mirrorboards chain",
        ),
        (
            vec![("--binding", "0a")],
            good.clone(),
            "--binding is not a binding the chain stores",
        ),
        (
            vec![("--manifest-service", "Echo")],
            good.clone(),
            "manifest service",
        ),
        (vec![("--config-hash", "zz")], good.clone(), "--config-hash"),
        (
            vec![],
            [good.clone(), good.clone()].concat(),
            "line 2: the secret state-key is there already",
        ),
        (
            vec![],
            format!("state-key {}\n", STANDARD.encode(SECRET)).into_bytes(),
            "line 1: the name is not a label of FW-101",
        ),
        (
            vec![],
            format!("State={}\n", STANDARD.encode(SECRET)).into_bytes(),
            "line 1: ",
        ),
        (
            vec![],
            [&good[..good.len() - 2], b"!\n"].concat(),
            "line 1: the value is not base64",
        ),
        (
            vec![],
            good[..good.len() - 1].to_vec(),
            "does not end with a new line",
        ),
        (vec![], Vec::new(), "does not end with a new line"),
        (vec![], vec![b'a'; 64 * 1024 + 1], "longer than"),
    ];
    // Raport, którego nadawca nie przyjmuje, ma swój kod wyjścia; reszta to błąd nadawcy.
    let of_the_report = ["the report is not for what was asked", "isolation"];
    for (extra, stdin, want) in cases {
        let output = seal(&fixture, &extra, &stdin);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let code = if of_the_report.contains(&want) { 3 } else { 1 };
        assert_eq!(
            output.status.code(),
            Some(code),
            "{extra:?} {want}: {stderr}"
        );
        assert!(
            output.stdout.is_empty(),
            "{extra:?}: a package on a refusal"
        );
        assert!(stderr.contains(want), "{extra:?} {want}: {stderr}");
        assert!(!leaks(&output), "{extra:?}: the secret in the output");
    }

    // An answer of a cell that is not one comes from the cell or the provider: a refusal, not a
    // fault of the sender. A file that is not there is the sender's.
    let answer: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture.dir.path().join("offer.json")).unwrap())
            .unwrap();
    let mut unknown = answer.clone();
    unknown["more"] = serde_json::json!(1);
    let mut short = answer.clone();
    short["hpke_key"] = serde_json::json!(STANDARD.encode([0u8; 31]));
    for (name, text, want) in [
        (
            "unknown.json",
            unknown.to_string(),
            "--offer is not the answer of a cell",
        ),
        ("short.json", short.to_string(), "hpke_key is not 32 bytes"),
        (
            "text.json",
            "no_offer".to_owned(),
            "--offer is not the answer of a cell",
        ),
        ("long.json", "x".repeat(1 << 20), "--offer is longer than"),
    ] {
        let path = fixture.dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        let output = seal(&fixture, &[("--offer", path.to_str().unwrap())], &good);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(3), "{name}: {stderr}");
        assert!(stderr.contains(want), "{name} {want}: {stderr}");
        assert!(output.stdout.is_empty() && !leaks(&output), "{name}");
    }
    let missing = fixture.dir.path().join("missing.json");
    let output = seal(&fixture, &[("--offer", missing.to_str().unwrap())], &good);
    assert_eq!(output.status.code(), Some(1));

    let key = fixture.dir.path().join("sender.key");
    let dir = fixture.dir.path().display().to_string();
    let refused = |extra: &[(&str, &str)], want: &str| {
        let output = seal(&fixture, extra, &good);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains(want),
            "{want}: {stderr}"
        );
        assert!(output.stdout.is_empty());
    };
    write_key(&key, &format!("{}\n", hex::encode(SEED)), 0o640);
    refused(&[], "--sender-key can be read by others than its owner");
    write_key(&key, &format!("{}\n", hex::encode(SEED)), 0o604);
    refused(&[], "--sender-key can be read by others than its owner");
    write_key(&key, "nothex\n", 0o600);
    refused(&[], "--sender-key is not 64 hex characters");
    refused(
        &[("--sender-key", dir.as_str())],
        "--sender-key is not a regular file",
    );
}

/// Sekret w argumentach nie jest drogą: nie ma takiego argumentu.
#[test]
fn there_is_no_argument_for_a_secret() {
    for (command, named) in [("seal", "--sender-key"), ("held", "--proof")] {
        let help = Command::new(env!("CARGO_BIN_EXE_aura-seal"))
            .args([command, "--help"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&help.stdout);
        assert!(text.contains(named), "{command}: {text}");
        assert!(!text.to_lowercase().contains("--secret"), "{command}");
        assert!(!text.to_lowercase().contains("--state-key"), "{command}");
    }
}

fn held(hpke: &[u8; 32], proof: &[u8], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_aura-seal"))
        .args([
            "held",
            "--hpke-key",
            &hex::encode(hpke),
            "--proof",
            &STANDARD.encode(proof),
        ])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    give(&mut child, stdin);
    child.wait_with_output().unwrap()
}

/// Dowód trzymania klucza przechodzi tylko dla tego klucza stanu i tej oferty; zły dowód ma kod
/// odmowy, a zły stdin to błąd nadawcy. Klucz stanu nie wychodzi w żadnym wyjściu.
#[test]
fn the_proof_holds_only_for_its_state_key_and_offer() {
    let key = [0x5e; 32];
    let offer = [0x11; 32];
    let proof = secrets::held_proof(&key, &offer);
    let stdin = line("state-key", &key);
    let quiet = |output: &Output| {
        let encoded = STANDARD.encode(key);
        [&output.stdout, &output.stderr]
            .iter()
            .all(|out| !out.windows(encoded.len()).any(|w| w == encoded.as_bytes()))
    };

    let output = held(&offer, &proof, &stdin);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(quiet(&output));

    for (hpke, proof, stdin, code) in [
        (
            offer,
            secrets::held_proof(&[0x5f; 32], &offer).to_vec(),
            stdin.clone(),
            3,
        ),
        ([0x12; 32], proof.to_vec(), stdin.clone(), 3),
        (offer, proof.to_vec(), line("state-key", &[0x5e; 31]), 1),
        (
            offer,
            proof.to_vec(),
            [stdin.clone(), line("token", b"x")].concat(),
            1,
        ),
        // A proof of another shape comes from the cell too: a refusal, not a fault of the sender.
        (offer, proof[..31].to_vec(), stdin.clone(), 3),
    ] {
        let output = held(&hpke, &proof, &stdin);
        assert_eq!(
            output.status.code(),
            Some(code),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
        assert!(quiet(&output));
    }
}
