//! `aura-seal`: nadawca sekretów komórki (FW-304; K17 Z2). Pieczętuje sekrety funkcją
//! `seal_for_cell` SDK aury, tą samą, której użyje usługa kluczy, i nic poza tym: sieć (żądanie
//! `/quote` z nonce, dostawa pakietu) robi ten, kto go uruchamia.
//!
//! - Argumenty mówią tylko to, co jawne: komórkę (najem, usługa, izolacja z zamówienia, łańcuch),
//!   usługę manifestu, z której trasy przyszła odpowiedź, wiązanie usługi z łańcucha z bieżącym
//!   kluczem jej tożsamości, nonce żądania `/quote`, plik z odpowiedzią komórki, warunki pakietu
//!   i plik klucza nadawcy.
//! - Pieczętuje tylko dla najmu, usługi manifestu i skrótu konfiguracji strażnika z wiązania
//!   (FW-316). Wiązanie przychodzi bez dowodu, jak podał je węzeł nadawcy, więc tylko na localnecie
//!   (K18.6 §5); poza nim dowód jest warunkiem wyjścia.
//! - Sekrety przychodzą wyłącznie na stdin, po jednym w linii `nazwa=wartość w base64`; nigdy
//!   w argumentach ani w zmiennych środowiska, które widać w `/proc/<pid>/cmdline` i `environ`.
//! - Klucz nadawcy (ziarno Ed25519, 64 znaki szesnastkowe) przychodzi ze zwykłego pliku, którego
//!   nie czyta nikt poza właścicielem (bez praw grupy i innych).
//! - Pakiet idzie na stdout; błąd na stderr nazywa przyczynę i nigdy nie powtarza wartości.
//! - `aura-seal held` sprawdza dowód trzymania klucza z odpowiedzi komórki na pakiet: klucz stanu
//!   na stdin w tej samej linii co przy pieczęci, klucz HPKE oferty i dowód w argumentach.
//! - Kod wyjścia: 0 to pakiet albo dowód, który się zgadza; [`REFUSED`] to raport komórki, którego
//!   nadawca nie przyjmuje, albo dowód, który się nie zgadza (odpowiedź komórki lub providera);
//!   1 to każdy inny błąd, czyli błąd nadawcy.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use aura_chain_sdk::binding::{self, ManifestService};
use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::cell::quote::{Isolation, LOCALNET_CHAIN_ID, Quote};
use aura_chain_sdk::cell::report_data::{HPKE_KEY_BYTES, Service};
use aura_chain_sdk::secrets::{
    self, Cell, Offer, STATE_KEY_BYTES, STATE_KEY_SECRET, SealError, Secrets, SystemRandom, Terms,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use clap::{Parser, ValueEnum};
use ed25519_consensus::SigningKey;
use mirrorboards_chain_sdk::names;
use serde::Deserialize;
use zeroize::Zeroizing;

/// Najwięcej bajtów stdin: sekrety w base64 z nazwami.
const MOST_INPUT_BYTES: usize = 64 * 1024;

/// Najwięcej bajtów pliku z odpowiedzią komórki.
const MOST_OFFER_BYTES: u64 = 64 * 1024;

/// Kod wyjścia przy raporcie, którego nadawca nie przyjmuje, i przy dowodzie, który się nie
/// zgadza.
const REFUSED: u8 = 3;

#[derive(Parser)]
#[command(about = "Seal a state key for a cell and check the proof that the cell holds it.")]
enum Command {
    /// Seal the secrets on stdin for a cell whose report it checks; the package goes to stdout.
    Seal(Box<SealArgs>),
    /// Check the proof of the cell that it holds the state key on stdin.
    Held(HeldArgs),
}

#[derive(Parser)]
struct HeldArgs {
    /// The HPKE key of the offer the package was sealed to, 32 bytes in hex.
    #[arg(long)]
    hpke_key: String,
    /// The proof of the cell, `held` of its answer, 32 bytes in base64.
    #[arg(long)]
    proof: String,
}

#[derive(Parser)]
struct SealArgs {
    /// The lease of the cell: owner/dseq/gseq/oseq/provider.
    #[arg(long)]
    lease: String,
    /// The service of the cell, a name of the Mirrorboards chain.
    #[arg(long)]
    service: String,
    /// The isolation of the lease in its order on the chain.
    #[arg(long, value_enum)]
    isolation: IsolationArg,
    /// The chain id of aura as the sender's node reports it.
    #[arg(long)]
    chain_id: String,
    /// The manifest service whose route of the gateway gave the offer.
    #[arg(long)]
    manifest_service: String,
    /// The number of the identity of the service.
    #[arg(long)]
    binding_service: u64,
    /// The binding of the service as the aura node stores it (`aura.catalog.v1.Binding`), in hex,
    /// without a proof: only on the localnet.
    #[arg(long)]
    binding: String,
    /// The chain id of Mirrorboards the identity of the service is proven on.
    #[arg(long)]
    mirrorboards_chain_id: String,
    /// The current key of the identity of the service on Mirrorboards, 33 bytes in hex.
    #[arg(long)]
    identity_key: String,
    /// The nonce of the /quote request, 64 bytes in hex.
    #[arg(long)]
    nonce: String,
    /// The answer of the cell to /quote in the secrets domain (JSON).
    #[arg(long)]
    offer: PathBuf,
    /// The key epoch of the package.
    #[arg(long)]
    epoch: u64,
    /// The exact time of signing in Unix seconds, not rounded down: the guard tolerates a cell
    /// clock up to 120 s behind it.
    #[arg(long)]
    issued_at: u64,
    /// The least aura height the guard must trust.
    #[arg(long)]
    min_height: u64,
    /// The hash of the explicit configuration of the guard (`cell::guard_config::GuardConfig`),
    /// 32 bytes in hex.
    #[arg(long)]
    config_hash: String,
    /// The file with the sender's Ed25519 seed, 64 hex characters.
    #[arg(long)]
    sender_key: PathBuf,
}

#[derive(Clone, Copy, ValueEnum)]
enum IsolationArg {
    Tee,
    Plain,
}

/// Odpowiedź komórki na `/quote` w domenie sekretów.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OfferJson {
    report: String,
    cert_chain: String,
    tee_platform: String,
    auxblob: String,
    tls_bound: bool,
    /// Klucz HPKE komórki w base64.
    hpke_key: String,
    /// Sekundy życia klucza HPKE; czas nadawca liczy sam, przed wywołaniem.
    #[allow(dead_code)]
    expires_in: u64,
}

/// Błąd z rodzajem: odmowa (raport, dowód) albo błąd nadawcy.
enum Failure {
    Refused(String),
    Sender(String),
}

impl From<String> for Failure {
    fn from(why: String) -> Self {
        Self::Sender(why)
    }
}

impl From<&str> for Failure {
    fn from(why: &str) -> Self {
        Self::Sender(why.to_owned())
    }
}

fn main() -> ExitCode {
    let done = match Command::parse() {
        Command::Seal(args) => seal(&args).and_then(|package| {
            std::io::stdout()
                .lock()
                .write_all(&package)
                .map_err(|error| Failure::Sender(format!("stdout: {error}")))
        }),
        Command::Held(args) => held(&args),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Refused(why)) => {
            eprintln!("aura-seal: {why}");
            ExitCode::from(REFUSED)
        }
        Err(Failure::Sender(why)) => {
            eprintln!("aura-seal: {why}");
            ExitCode::FAILURE
        }
    }
}

fn held(args: &HeldArgs) -> Result<(), Failure> {
    let hpke_key: [u8; HPKE_KEY_BYTES] = hex::decode(&args.hpke_key)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("--hpke-key is not 32 bytes in hex")?;
    // Dowód przychodzi od komórki przez providera: dowód złego kształtu to odmowa, nie błąd nadawcy.
    let proof: [u8; 32] = STANDARD
        .decode(&args.proof)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| Failure::Refused("--proof is not 32 bytes in base64".to_owned()))?;
    let secrets = secrets_from_stdin()?;
    let key: &[u8; STATE_KEY_BYTES] = secrets
        .get(STATE_KEY_SECRET)
        .filter(|_| secrets.len() == 1)
        .and_then(|key| key.try_into().ok())
        .ok_or_else(|| {
            format!("stdin is not exactly the secret {STATE_KEY_SECRET} of {STATE_KEY_BYTES} bytes")
        })?;
    if secrets::verify_held(key, &hpke_key, &proof) {
        Ok(())
    } else {
        Err(Failure::Refused(
            "the proof does not hold for this state key and offer".to_owned(),
        ))
    }
}

fn seal(args: &SealArgs) -> Result<Vec<u8>, Failure> {
    let lease = Lease::parse(&args.lease).map_err(|error| error.to_string())?;
    let service = Service::parse(&args.service).map_err(|error| error.to_string())?;
    let nonce: [u8; 64] = hex::decode(&args.nonce)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("--nonce is not 64 bytes in hex")?;
    let config: [u8; 32] = hex::decode(&args.config_hash)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("--config-hash is not 32 bytes in hex")?;
    let manifest_service =
        ManifestService::parse(&args.manifest_service).map_err(|error| error.to_string())?;
    // Wiązanie bez dowodu tylko tam, gdzie nadawca ufa swojemu węzłowi aury (K18.6 §5).
    if args.chain_id != LOCALNET_CHAIN_ID {
        return Err(Failure::Sender(format!(
            "a binding without a proof only on the {LOCALNET_CHAIN_ID} chain"
        )));
    }
    let entry = hex::decode(&args.binding).map_err(|_| "--binding is not hex")?;
    let identity_key = hex::decode(&args.identity_key).map_err(|_| "--identity-key is not hex")?;
    let serving = binding::unproven(args.binding_service, &entry)
        .ok_or("--binding is not a binding the chain stores")?
        .serving(&args.mirrorboards_chain_id, &identity_key)
        .map_err(|error| error.to_string())?;
    let offer = offer(&args.offer)?;
    let sender = sender(&args.sender_key)?;
    let secrets = secrets_from_stdin()?;

    let cell = Cell {
        lease: &lease,
        service: &service,
        isolation: match args.isolation {
            IsolationArg::Tee => Isolation::Tee,
            IsolationArg::Plain => Isolation::Plain,
        },
        chain_id: &args.chain_id,
    };
    let terms = Terms {
        epoch: args.epoch,
        issued_at: args.issued_at,
        min_height: args.min_height,
        config,
    };
    secrets::seal_for_cell(
        &cell,
        &manifest_service,
        &serving,
        &nonce,
        &offer,
        &terms,
        &secrets,
        &sender,
        &mut SystemRandom,
    )
    .map_err(|error| match error {
        // Wiązanie, najem i warunki daje nadawca, a nie komórka: niezgodność to jego błąd.
        SealError::Quote(_) => Failure::Refused(error.to_string()),
        SealError::Binding | SealError::Empty | SealError::Hpke(_) => {
            Failure::Sender(error.to_string())
        }
    })
}

/// Odpowiedź komórki z pliku `path`. Plik, którego nie da się przeczytać, to błąd nadawcy, a treść,
/// która nie jest odpowiedzią komórki, to odmowa: przychodzi od komórki przez providera.
fn offer(path: &PathBuf) -> Result<Offer, Failure> {
    let file = std::fs::File::open(path).map_err(|error| format!("--offer: {error}"))?;
    let mut data = Vec::new();
    file.take(MOST_OFFER_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|error| format!("--offer: {error}"))?;
    if data.len() as u64 > MOST_OFFER_BYTES {
        return Err(Failure::Refused(format!(
            "--offer is longer than {MOST_OFFER_BYTES} bytes"
        )));
    }
    let json: OfferJson = serde_json::from_slice(&data).map_err(|error| {
        Failure::Refused(format!("--offer is not the answer of a cell: {error}"))
    })?;
    let hpke_key: [u8; HPKE_KEY_BYTES] = STANDARD
        .decode(&json.hpke_key)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| {
            Failure::Refused("--offer: hpke_key is not 32 bytes in base64".to_owned())
        })?;

    Ok(Offer {
        quote: Quote {
            report: json.report,
            cert_chain: json.cert_chain,
            tee_platform: json.tee_platform,
            auxblob: json.auxblob,
            tls_bound: json.tls_bound,
        },
        hpke_key,
    })
}

fn sender(path: &PathBuf) -> Result<Zeroizing<SigningKey>, String> {
    let metadata = std::fs::metadata(path).map_err(|error| format!("--sender-key: {error}"))?;
    if !metadata.is_file() {
        return Err("--sender-key is not a regular file".to_owned());
    }
    if std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o077 != 0 {
        return Err("--sender-key can be read by others than its owner".to_owned());
    }
    let text = Zeroizing::new(
        std::fs::read_to_string(path).map_err(|error| format!("--sender-key: {error}"))?,
    );
    let mut seed = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(text.trim_end_matches('\n'), seed.as_mut_slice())
        .map_err(|_| "--sender-key is not 64 hex characters".to_owned())?;
    Ok(Zeroizing::new(SigningKey::from(*seed)))
}

/// Sekrety z stdin: linie `nazwa=base64`, każda zakończona `\n`, najwyżej
/// [`MOST_INPUT_BYTES`] bajtów w sumie. Błąd podaje numer linii, nigdy jej treść.
fn secrets_from_stdin() -> Result<Secrets, String> {
    // Bufor od razu na cały limit: bez realokacji, które zostawiłyby kopie, i z odczytami większymi
    // od bufora stdin, więc wartości omijają jego wewnętrzną kopię.
    let mut input = Zeroizing::new(Vec::with_capacity(MOST_INPUT_BYTES + 1));
    std::io::stdin()
        .lock()
        .take(MOST_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|error| format!("stdin: {error}"))?;
    if input.len() > MOST_INPUT_BYTES {
        return Err(format!("stdin is longer than {MOST_INPUT_BYTES} bytes"));
    }
    parse(&input)
}

fn parse(input: &[u8]) -> Result<Secrets, String> {
    let Some(body) = input.strip_suffix(b"\n") else {
        return Err("stdin does not end with a new line".to_owned());
    };
    let mut secrets = Secrets::new();
    for (index, line) in body.split(|byte| *byte == b'\n').enumerate() {
        let number = index + 1;
        let Some(at) = line.iter().position(|byte| *byte == b'=') else {
            return Err(format!("line {number} is not name=base64"));
        };
        let name = std::str::from_utf8(&line[..at])
            .ok()
            .filter(|name| names::is_label(name))
            .ok_or_else(|| format!("line {number}: the name is not a label of FW-101"))?;
        let mut value = Zeroizing::new(vec![0u8; line.len() - at]);
        let length = STANDARD
            .decode_slice(&line[at + 1..], value.as_mut_slice())
            .map_err(|_| format!("line {number}: the value is not base64"))?;
        value.truncate(length);
        secrets
            .insert(name, value)
            .map_err(|error| format!("line {number}: {error}"))?;
    }
    Ok(secrets)
}
