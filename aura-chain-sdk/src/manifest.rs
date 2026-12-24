//! Zlecenie najmu jednej komórki poufnej: grupa, którą licytują providerzy, i manifest, który
//! dostaje wybrany provider. Skrót manifestu stoi na łańcuchu we wdrożeniu, więc `x` składa
//! manifest sam, z pól, na które osoba się zgodziła, w jednym stałym kształcie: jedna usługa,
//! jedna replika klasy, jeden port HTTP, bez własnych hostów, poleceń, wolumenów i danych do
//! rejestru.
//!
//! Skrót to SHA-256 z JSON-a, który z manifestu robi Go w kształcie i kolejności biblioteki Akasha
//! (`manifest.Version`), więc te same bajty wychodzą tutaj i u providera. W tej samej postaci
//! jest skrót programu ([`Service::workload_digest`]): sam wpis usługi bez koperty strażnika.
//! Wektory `testdata/manifest/vectors.json` zapisuje test Go z prawdziwych typów Akasha.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::account;
use crate::class::{self, Class};
use crate::proto::akash::base::attributes::v1::{Attribute, PlacementRequirements, SignedBy};
use crate::proto::akash::base::resources::v1beta4::{
    CPU, Endpoint, GPU, Memory, ResourceValue, Resources, Storage, endpoint,
};
use crate::proto::akash::deployment::v1beta4::{GroupSpec, ResourceUnit};
use crate::proto::cosmos::base::v1beta1::DecCoin;

/// Nazwa jedynej grupy zlecenia.
pub const GROUP: &str = "aura";

/// Nazwa jedynej usługi manifestu; ją niesie wiązanie usługi z najmem (FW-316).
pub const SERVICE: &str = "service";

/// Atrybut grupy z rodzajem TEE; Akash wpisuje go z manifestu, a provider licytuje według niego.
pub const TEE_ATTRIBUTE: &str = "tee/type";

/// Atrybut grupy usługi z łącznikiem (`ConnectorAttribute` w Go); zlecenie bez łącznika go nie ma. Provider
/// poznaje z niego narzut komórki ([`class::overhead`]), zanim zobaczy manifest, a łańcuch przyjmuje ofertę
/// tylko od providera, który ten atrybut ogłasza.
pub const CONNECTOR_ATTRIBUTE: &str = "aura/connector";

/// Jedyna wartość [`CONNECTOR_ATTRIBUTE`].
pub const CONNECTOR_ORDERED: &str = "true";

/// Rodzaj TEE komórki poufnej bez kart: to provider wybiera SNP albo TDX.
const TEE: &str = "cpu";

/// Porty usługi komórki poufnej: niższe wymagałyby uprawnień roota, których komórka nie ma.
pub const PORTS: RangeInclusive<u16> = 1024..=u16::MAX;

/// Port usługi komórki (`aura/cell/v1alpha1`, `CellPort`): stoi obok usługi na tym samym adresie.
pub const CELL_PORT: u16 = 8790;

/// Moneta ceny najmu; innej łańcuch nie przyjmuje.
pub const DENOM: &str = "uact";

/// Najwyższa cena za blok, którą przyjmuje łańcuch (`maxUnitPrice` Akasha).
pub const MOST_PER_BLOCK: u64 = 10_000_000;

/// Najdłuższy manifest, który czyta provider.
pub const MOST_BYTES: usize = 1 << 20;

/// Najdłuższa zmienna `NAZWA=wartość`: dłuższej Linux nie przekaże procesowi (`MAX_ARG_STRLEN`
/// z bajtem zerowym na końcu).
pub const MOST_VARIABLE_BYTES: usize = 128 * 1024 - 1;

/// Przedrostek zmiennych, którymi runtime NVIDIA daje kontenerowi karty węzła; odmawia ich
/// provider i operator (`aura/cell/v1alpha1`, `CheckEnv`).
const GPU_VARIABLES: &str = "NVIDIA_";

/// Przedrostek zmiennych, które aura-cell dostaje od operatora; najemca ich nie ustawia
/// (`aura/cell/v1alpha1`, `CheckEnv`).
const CELL_VARIABLES: &str = "AURA_CELL_";

/// Zmienna ze ścieżką tokenu strażnika, którą w komórce ze strażnikiem ustawia operator
/// (`GuardTokenEnv`).
const GUARD_TOKEN_VARIABLE: &str = "KOREA_CALLER_GUARD_TOKEN_FILE";

/// Zmienne z katalogiem tymczasowym programu, które w każdej komórce ustawia operator
/// (`ProgramEnvironment`).
const PROGRAM_TEMP_VARIABLES: [&str; 2] = ["HOME", "TMPDIR"];

/// Najdłuższa nazwa repozytorium obrazu z rejestrem.
const MAX_REPOSITORY_BYTES: usize = 255;

/// Numer jedynej jednostki zasobów, wspólny dla grupy i manifestu.
const RESOURCES: u32 = 1;

/// Ułamek monety w `DecCoin`: Cosmos SDK zapisuje kwotę razy 10^18.
const DECIMALS: &str = "000000000000000000";

/// Usługa w komórce.
#[derive(Debug, Clone, Copy)]
pub struct Service<'a> {
    /// Obraz przypięty skrótem ([`is_pinned`]).
    pub image: &'a str,
    /// Klasa najmu, bez kart GPU: `aura-cell` nie poświadcza kart (FW-271).
    pub class: &'a Class,
    /// Port HTTP usługi; na zewnątrz jest zawsze 80 wejścia providera.
    pub port: u16,
    /// Zmienne środowiska w kolejności manifestu.
    pub environment: &'a [(String, String)],
}

/// Zlecenie najmu jednej komórki: jaka, kto może ją licytować i za ile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    /// Klasa najmu, bez kart GPU.
    pub class: &'static Class,
    /// Audytor instalacji, który poświadczył atrybuty providera (FW-319).
    pub auditor: String,
    /// Czy usługa ma łącznik ([`crate::cell::guard_envelope::has_connector`] jej zmiennych).
    pub connector: bool,
    /// Atrybuty, których zlecenie wymaga, poza rodzajem TEE i łącznikiem.
    pub attributes: BTreeMap<String, String>,
    /// Najwyższa cena za blok w [`DENOM`], do [`MOST_PER_BLOCK`].
    pub most_per_block: u64,
}

/// Manifest gotowy do wysłania i jego skrót.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// JSON, który dostaje provider.
    pub json: String,
    /// Skrót JSON-a, który stoi we wdrożeniu na łańcuchu.
    pub hash: [u8; 32],
}

/// Powód odmowy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    /// Klasa ma karty GPU.
    #[error("a confidential cell has no GPU, and the class {0} has")]
    Cards(String),
    /// Obraz nie jest przypięty skrótem ([`is_pinned`]).
    #[error("the image is not pinned by its digest")]
    Image,
    /// Port poza [`PORTS`] albo port usługi komórki ([`CELL_PORT`]).
    #[error(
        "the port {0} of the service is not from 1024 to 65535, or is {CELL_PORT}, which the cell takes"
    )]
    Port(u16),
    /// Nazwa zmiennej nie jest z liter, cyfr i `_`, zaczyna się cyfrą albo należy do runtime'u GPU.
    #[error("{0:?} is not a name of an environment variable a cell can have")]
    Variable(String),
    /// Zmienną ustawia operator albo provider, nie najemca: zmienna aura-cell, ścieżka tokenu
    /// strażnika, punkt łańcucha strażnika albo zmienna z przedrostkiem koperty spoza jej nazw.
    /// Provider odmówiłby takiego manifestu dopiero po wpłacie depozytu.
    #[error("the environment variable {0} is not one a tenant sets")]
    NotTheTenants(String),
    /// Wartość zmiennej koperty strażnika, której provider nie przyjmie, albo brak zmiennej, którą
    /// koperta musi mieć ([`crate::cell::guard_envelope::check_tenant`]).
    #[error("the guard envelope has no {0} the provider takes")]
    Envelope(String),
    /// Zmienna stoi dwa razy.
    #[error("the environment variable {0} stands twice")]
    Repeated(String),
    /// Wartość ma znak spoza drukowalnego ASCII albo `$`, które Kubernetes rozwija.
    #[error(
        "the value of the environment variable {0} has a character that would change on the way"
    )]
    Value(String),
    /// Zmienna jest dłuższa niż [`MOST_VARIABLE_BYTES`].
    #[error("the environment variable {0} is longer than {MOST_VARIABLE_BYTES} bytes")]
    LongVariable(String),
    /// Manifest jest dłuższy niż [`MOST_BYTES`].
    #[error("the manifest has {0} bytes, more than {MOST_BYTES}")]
    Long(usize),
    /// Nazwy atrybutu Akash nie przyjmuje od providera.
    #[error("{0:?} is not a name of an attribute")]
    Attribute(String),
    /// Zlecenie podaje rodzaj TEE wśród atrybutów.
    #[error("the attribute {TEE_ATTRIBUTE} comes from the cell itself")]
    Tee,
    /// Zlecenie podaje łącznik wśród atrybutów.
    #[error("the attribute {CONNECTOR_ATTRIBUTE} comes from the connections of the service")]
    Connector,
    /// Audytor nie jest adresem konta aury.
    #[error("the auditor is not an aura account address")]
    Auditor,
    /// Cena to 0 albo więcej niż [`MOST_PER_BLOCK`].
    #[error("the price is not from 1 to {MOST_PER_BLOCK}{DENOM} for a block")]
    Price,
}

impl Service<'_> {
    /// Manifest usługi.
    ///
    /// # Errors
    ///
    /// [`ManifestError`] pierwszego pola, którego manifest nie przeniesie bez zmiany znaczenia.
    pub fn manifest(&self) -> Result<Manifest, ManifestError> {
        cards(self.class)?;
        if !is_pinned(self.image) {
            return Err(ManifestError::Image);
        }
        if !PORTS.contains(&self.port) || self.port == CELL_PORT {
            return Err(ManifestError::Port(self.port));
        }
        let mut names = BTreeSet::new();
        for (name, value) in self.environment {
            if !is_variable(name) {
                return Err(ManifestError::Variable(name.clone()));
            }
            if name.starts_with(CELL_VARIABLES)
                || name == GUARD_TOKEN_VARIABLE
                || PROGRAM_TEMP_VARIABLES.contains(&name.as_str())
                || (crate::cell::guard_envelope::is_envelope_name(name)
                    && !crate::cell::guard_envelope::is_tenant_name(name))
            {
                return Err(ManifestError::NotTheTenants(name.clone()));
            }
            if !names.insert(name) {
                return Err(ManifestError::Repeated(name.clone()));
            }
            if !value
                .bytes()
                .all(|byte| matches!(byte, b' '..=b'~') && byte != b'$')
            {
                return Err(ManifestError::Value(name.clone()));
            }
            if name.len() + 1 + value.len() > MOST_VARIABLE_BYTES {
                return Err(ManifestError::LongVariable(name.clone()));
            }
        }

        crate::cell::guard_envelope::check_tenant(self.environment, self.port)
            .map_err(ManifestError::Envelope)?;

        let json = escaped(&self.document().to_string());
        if json.len() > MOST_BYTES {
            return Err(ManifestError::Long(json.len()));
        }
        let hash = Sha256::digest(&json).into();
        Ok(Manifest { json, hash })
    }

    /// Skrót programu i jego ustawień (`AURA_GUARD_WORKLOAD_DIGEST`, FW-306): SHA-256 wpisu usługi
    /// z manifestu bez zmiennych koperty strażnika i łącznika
    /// ([`crate::cell::guard_envelope::is_envelope_name`]), w postaci skrótu manifestu. Pozostałe zmienne
    /// zostają w swojej kolejności. Ten sam skrót liczy provider (Go, `aura/cell/workload`)
    /// z manifestu, który dostał.
    ///
    /// # Errors
    ///
    /// [`ManifestError`] usługi, której manifestu provider nie przyjmie: skrót zgadza się z Go
    /// tylko dla manifestu, który przechodzi [`Service::manifest`].
    pub fn workload_digest(&self) -> Result<[u8; 32], ManifestError> {
        self.manifest()?;
        let environment: Vec<(String, String)> = self
            .environment
            .iter()
            .filter(|(name, _)| !crate::cell::guard_envelope::is_envelope_name(name))
            .cloned()
            .collect();
        let workload = Service {
            environment: &environment,
            ..*self
        };
        let service = &workload.document()[0]["services"][0];
        Ok(Sha256::digest(escaped(&service.to_string())).into())
    }

    /// Dokument manifestu. Klucze stoją alfabetycznie, tak jak układa je `SortJSON` Cosmosa, więc
    /// kolejność nie zależy od cechy `preserve_order` serde_json.
    fn document(&self) -> Value {
        let environment: Vec<String> = self
            .environment
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        let quantity = |amount: u64| json!({ "val": amount.to_string() });
        json!([{
            "name": GROUP,
            "services": [{
                "args": null,
                "command": null,
                "count": 1,
                "credentials": null,
                "env": environment,
                "expose": [{
                    "endpointSequenceNumber": 0,
                    "externalPort": 80,
                    "global": true,
                    "hosts": null,
                    // Wartości domyślne SDL Akasha.
                    "httpOptions": {
                        "maxBodySize": 1_048_576,
                        "nextCases": ["error", "timeout"],
                        "nextTimeout": 0,
                        "nextTries": 3,
                        "readTimeout": 60_000,
                        "sendTimeout": 60_000,
                    },
                    "ip": "",
                    "port": self.port,
                    "proto": "TCP",
                    "service": "",
                }],
                "image": self.image,
                "name": SERVICE,
                "params": { "storage": null, "tee": { "attestation": true, "type": TEE } },
                "resources": {
                    "cpu": { "units": quantity(self.class.milli_cpu) },
                    "endpoints": [{ "sequence_number": 0 }],
                    "gpu": { "units": quantity(0) },
                    "id": RESOURCES,
                    "memory": { "size": quantity(self.class.memory) },
                    "storage": [{ "name": "default", "size": quantity(self.class.ephemeral) }],
                },
            }],
        }])
    }
}

impl Order {
    /// Grupa zlecenia na łańcuchu; atrybuty stoją według kluczy.
    ///
    /// # Errors
    ///
    /// [`ManifestError`], gdy klasa ma karty albo zlecenie nie mówi, kto i za ile może je wziąć.
    pub fn group(&self) -> Result<GroupSpec, ManifestError> {
        cards(self.class)?;
        if !account::is_address(&self.auditor) {
            return Err(ManifestError::Auditor);
        }
        if !(1..=MOST_PER_BLOCK).contains(&self.most_per_block) {
            return Err(ManifestError::Price);
        }
        if let Some(name) = self.attributes.keys().find(|name| !is_attribute(name)) {
            return Err(ManifestError::Attribute(name.clone()));
        }
        let mut attributes = self.attributes.clone();
        if attributes
            .insert(TEE_ATTRIBUTE.to_owned(), TEE.to_owned())
            .is_some()
        {
            return Err(ManifestError::Tee);
        }
        if attributes.contains_key(CONNECTOR_ATTRIBUTE) {
            return Err(ManifestError::Connector);
        }
        if self.connector {
            attributes.insert(CONNECTOR_ATTRIBUTE.to_owned(), CONNECTOR_ORDERED.to_owned());
        }

        Ok(GroupSpec {
            name: GROUP.to_owned(),
            requirements: PlacementRequirements {
                signed_by: SignedBy {
                    all_of: vec![self.auditor.clone()],
                    ..Default::default()
                }
                .into(),
                attributes: attributes
                    .into_iter()
                    .map(|(key, value)| Attribute {
                        key,
                        value,
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            }
            .into(),
            resources: vec![ResourceUnit {
                resource: resources(self.class).into(),
                count: 1,
                price: DecCoin {
                    denom: DENOM.to_owned(),
                    amount: format!("{}{DECIMALS}", self.most_per_block),
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            }],
            ..Default::default()
        })
    }

    /// Zlecenie, z którego [`Order::group`] robi dokładnie `group`; `None` dla każdej innej grupy,
    /// także z polem spoza schematu na dowolnym poziomie.
    pub fn of(group: &GroupSpec) -> Option<Self> {
        let requirements = group.requirements.as_option()?;
        let unit = group.resources.first()?;
        let order = Self {
            class: class::all()
                .iter()
                .find(|class| unit.resource.as_option() == Some(&resources(class)))?,
            auditor: requirements.signed_by.as_option()?.all_of.first()?.clone(),
            connector: requirements
                .attributes
                .iter()
                .any(|attribute| attribute.key == CONNECTOR_ATTRIBUTE),
            attributes: requirements
                .attributes
                .iter()
                .filter(|attribute| {
                    attribute.key != TEE_ATTRIBUTE && attribute.key != CONNECTOR_ATTRIBUTE
                })
                .map(|attribute| (attribute.key.clone(), attribute.value.clone()))
                .collect(),
            most_per_block: unit
                .price
                .as_option()?
                .amount
                .strip_suffix(DECIMALS)?
                .parse()
                .ok()?,
        };
        (order.group().as_ref() == Ok(group)).then_some(order)
    }
}

fn resources(class: &Class) -> Resources {
    let quantity = |amount: u64| ResourceValue {
        val: amount.to_string().into_bytes(),
        ..Default::default()
    };
    Resources {
        id: RESOURCES,
        cpu: CPU {
            units: quantity(class.milli_cpu).into(),
            ..Default::default()
        }
        .into(),
        memory: Memory {
            quantity: quantity(class.memory).into(),
            ..Default::default()
        }
        .into(),
        storage: vec![Storage {
            name: "default".to_owned(),
            quantity: quantity(class.ephemeral).into(),
            ..Default::default()
        }],
        gpu: GPU {
            units: quantity(0).into(),
            ..Default::default()
        }
        .into(),
        endpoints: vec![Endpoint {
            kind: endpoint::Kind::SHARED_HTTP.into(),
            sequence_number: 0,
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn cards(class: &Class) -> Result<(), ManifestError> {
    match class.gpu {
        Some(_) => Err(ManifestError::Cards(class.name.clone())),
        None => Ok(()),
    }
}

fn is_variable(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(GPU_VARIABLES)
        && !name.starts_with(|first: char| first.is_ascii_digit())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Nazwa atrybutu według Akasha: litera, potem od 1 do 126 znaków z liter, cyfr i `_/.-`.
fn is_attribute(name: &str) -> bool {
    (2..=127).contains(&name.len())
        && name.starts_with(|first: char| first.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_/.-".contains(&byte))
}

/// Czy `image` to `<rejestr>/<repozytorium>@sha256:<64 cyfry szesnastkowe>` bez tagu: tag obok
/// skrótu nic nie zmienia, a mówiłby osobie o innej wersji.
pub fn is_pinned(image: &str) -> bool {
    let Some((repository, digest)) = image.split_once("@sha256:") else {
        return false;
    };
    let hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    if digest.len() != 64 || !digest.bytes().all(hex) || repository.len() > MAX_REPOSITORY_BYTES {
        return false;
    }
    let Some((registry, path)) = repository.split_once('/') else {
        return false;
    };
    is_registry(registry) && path.split('/').all(is_component)
}

/// Host rejestru z opcjonalnym portem; ma kropkę, port albo jest `localhost`, bo inaczej
/// narzędzia kontenerów dopisują przed nim docker.io.
fn is_registry(registry: &str) -> bool {
    let (host, port) = match registry.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (registry, None),
    };
    let label = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    host.split('.').all(label)
        && port.is_none_or(is_port)
        && (host == "localhost" || host.contains('.') || port.is_some())
}

/// Port od 1 w jedynym zapisie, bez zera wiodącego.
fn is_port(text: &str) -> bool {
    text.parse()
        .is_ok_and(|port: u16| port != 0 && port.to_string() == text)
}

/// Składnik nazwy repozytorium: małe litery i cyfry, a między nimi `.`, `_`, `__` albo myślniki.
fn is_component(component: &str) -> bool {
    let word = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let bytes = component.as_bytes();
    bytes.first().is_some_and(word)
        && bytes.last().is_some_and(word)
        && bytes
            .split(word)
            .all(|between| matches!(between, b"" | b"." | b"_" | b"__") || dashes(between))
}

fn dashes(between: &[u8]) -> bool {
    between.iter().all(|byte| *byte == b'-')
}

/// `json` z ucieczkami, które robi `encoding/json` w Go, a serde nie: `<`, `>` i `&` stoją tylko
/// w napisach, więc zamiana w całym tekście jest bezpieczna.
fn escaped(json: &str) -> String {
    json.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

#[cfg(test)]
mod tests {
    use buffa::Message as _;
    use serde::Deserialize;

    use super::*;
    use crate::class;

    #[derive(Deserialize)]
    struct Vectors {
        limits: Limits,
        cases: Vec<Case>,
    }

    #[derive(Deserialize)]
    struct Limits {
        most_per_block: u64,
        variables: Vec<String>,
        refused_variables: Vec<String>,
        attributes: Vec<String>,
        refused_attributes: Vec<String>,
        not_the_tenants: Vec<String>,
        envelopes: Vec<EnvelopeChange>,
        refused_envelopes: Vec<EnvelopeChange>,
        images: Vec<String>,
        refused_images: Vec<String>,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!("../../testdata/manifest/vectors.json")).unwrap()
    }

    /// An image pinned by its digest.
    const IMAGE: &str = "ghcr.io/mania/echo@sha256:\
                         aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    const AUDITOR: &str = "akash1365yvmc4s7awdyj3n2sav7xfx76adc6dnmlx63";

    #[derive(Deserialize)]
    struct Case {
        name: String,
        order: Asked,
        manifest: String,
        hash: String,
        workload: String,
        group: String,
    }

    #[derive(Deserialize)]
    struct Asked {
        image: String,
        class: String,
        port: u16,
        environment: Vec<(String, String)>,
        auditor: String,
        connector: bool,
        attributes: BTreeMap<String, String>,
        most_per_block: u64,
    }

    /// The manifest, its hash and the group are byte for byte what Akash makes of the same order.
    #[test]
    fn the_order_has_the_bytes_of_akash() {
        let vectors = vectors();
        assert!(!vectors.cases.is_empty());

        for Case {
            name,
            order,
            manifest,
            hash,
            workload,
            group: encoded,
        } in vectors.cases
        {
            let class = class::parse(&order.class).unwrap();
            let service = Service {
                image: &order.image,
                class,
                port: order.port,
                environment: &order.environment,
            };
            let got = service.manifest().unwrap();
            assert_eq!(got.json, manifest, "{name}");
            assert_eq!(hex::encode(got.hash), hash, "{name}");
            assert_eq!(
                hex::encode(service.workload_digest().unwrap()),
                workload,
                "{name}"
            );

            assert_eq!(
                crate::cell::guard_envelope::has_connector(&order.environment),
                order.connector,
                "{name}"
            );

            let order = Order {
                class,
                auditor: order.auditor,
                connector: order.connector,
                attributes: order.attributes,
                most_per_block: order.most_per_block,
            };
            let got = order.group().unwrap();
            assert_eq!(hex::encode(got.encode_to_vec()), encoded, "{name}");
            assert_eq!(Order::of(&got), Some(order), "{name}");
        }
    }

    /// The digest of a workload is only of a service whose manifest the provider takes: for any
    /// other it is the refusal of the manifest, since Go computes it only for such a manifest.
    #[test]
    fn a_workload_digest_is_only_of_a_manifest_the_provider_takes() {
        let case = vectors().cases.remove(0);
        let class = class::parse(&case.order.class).unwrap();
        for (image, environment) in [
            ("localhost:5000/echo:1", case.order.environment.clone()),
            (
                case.order.image.as_str(),
                vec![("AURA_CELL_LEASE".to_owned(), "a".to_owned())],
            ),
        ] {
            let service = Service {
                image,
                class,
                port: case.order.port,
                environment: &environment,
            };
            let refused = service.manifest().unwrap_err();
            assert_eq!(service.workload_digest(), Err(refused), "{image}");
        }
    }

    /// The images Go takes and refuses as pinned (`workload.PinnedImage`, at the provider) are the
    /// ones taken and refused here.
    #[derive(Deserialize)]
    struct EnvelopeChange {
        name: String,
        value: Option<String>,
    }

    /// A whole envelope of a tenant with one variable changed, which Go says the provider takes
    /// or refuses: the manifest takes or refuses it the same, before any transaction.
    #[test]
    fn the_envelope_has_the_values_the_provider_takes() {
        let limits = vectors().limits;
        let envelope = crate::cell::guard_envelope::Envelope {
            service_identity: "mania/echo",
            service_type: "xboards.echo.v1.Echo",
            catalog_version: 1,
            workload_digest: [0x5e; 32],
            port: 8091,
            installation: "aura-localnet",
            mirrorboards_chain_id: "mirrorboards-localnet",
            checkpoint: (7, [0xab; 32]),
            sender: [0xcd; 32],
            epoch: 1,
        }
        .environment();
        let changed = |change: &EnvelopeChange| -> Vec<(String, String)> {
            let mut environment: Vec<_> = envelope
                .iter()
                .filter(|(name, _)| *name != change.name)
                .cloned()
                .collect();
            if let Some(value) = &change.value {
                environment.push((change.name.clone(), value.clone()));
            }
            environment
        };
        let manifest = |environment: &[(String, String)]| {
            Service {
                image: IMAGE,
                class: class::parse("c-2vcpu-4gb").unwrap(),
                port: 8091,
                environment,
            }
            .manifest()
        };

        assert!(manifest(&envelope).is_ok());
        assert!(limits.envelopes.len() >= 5 && limits.refused_envelopes.len() >= 15);
        for change in &limits.envelopes {
            let got = manifest(&changed(change));
            assert!(got.is_ok(), "{} {:?}: {got:?}", change.name, change.value);
        }
        for change in &limits.refused_envelopes {
            assert_eq!(
                manifest(&changed(change)).err(),
                Some(ManifestError::Envelope(change.name.clone())),
                "{} {:?}",
                change.name,
                change.value
            );
        }
    }

    /// A variable the provider takes only from the operator or from itself is refused before any
    /// transaction, as Go refuses it at the provider.
    #[test]
    fn a_variable_of_the_operator_is_refused() {
        let limits = vectors().limits;
        assert!(limits.not_the_tenants.len() >= 5);
        for name in limits.not_the_tenants {
            let environment = [(name.clone(), "192.0.2.7:9090".to_owned())];
            let service = Service {
                image: IMAGE,
                class: class::parse("c-2vcpu-4gb").unwrap(),
                port: 8091,
                environment: &environment,
            };
            assert_eq!(service.manifest(), Err(ManifestError::NotTheTenants(name)));
        }
    }

    #[test]
    fn an_image_is_pinned_by_its_digest() {
        let limits = vectors().limits;
        assert!(limits.images.len() >= 5 && limits.refused_images.len() >= 30);
        for image in &limits.images {
            assert!(is_pinned(image), "{image:?}");
        }
        for image in &limits.refused_images {
            assert!(!is_pinned(image), "{image:?}");
        }
    }

    fn manifest(change: impl FnOnce(&mut Service<'_>)) -> Result<Manifest, ManifestError> {
        let mut service = Service {
            image: IMAGE,
            class: class::parse("c-2vcpu-4gb").unwrap(),
            port: 8091,
            environment: &[],
        };
        change(&mut service);
        service.manifest()
    }

    /// What a manifest would carry with another meaning, or a provider would refuse after the
    /// money is already locked, is refused here.
    #[test]
    fn a_service_a_manifest_does_not_carry_is_refused() {
        assert!(manifest(|_| ()).is_ok());

        let cards = class::parse("gpu-l4x1-24gb").unwrap();
        assert_eq!(
            manifest(|service| service.class = cards),
            Err(ManifestError::Cards("gpu-l4x1-24gb".into()))
        );
        for image in [
            "",
            "ghcr.io/mania/echo:latest",
            "ghcr.io/mania/echo@sha256:00",
        ] {
            assert_eq!(
                manifest(|service| service.image = image),
                Err(ManifestError::Image),
                "{image:?}"
            );
        }
        for port in [0, 80, 1023, CELL_PORT] {
            assert_eq!(
                manifest(|service| service.port = port),
                Err(ManifestError::Port(port))
            );
        }

        let environment = |variables: &[(&str, &str)]| {
            let variables: Vec<_> = variables
                .iter()
                .map(|&(name, value)| (name.to_owned(), value.to_owned()))
                .collect();
            Service {
                environment: &variables,
                image: IMAGE,
                class: class::parse("c-2vcpu-4gb").unwrap(),
                port: 8091,
            }
            .manifest()
        };
        assert!(environment(&[("_a1", " ~"), ("A", "")]).is_ok());
        for name in ["", "1A", "A=B", "A-B", "A B", "Ż"] {
            assert_eq!(
                environment(&[(name, "1")]),
                Err(ManifestError::Variable(name.into())),
                "{name:?}"
            );
        }
        assert_eq!(
            environment(&[("A", "1"), ("B", "1"), ("A", "2")]),
            Err(ManifestError::Repeated("A".into()))
        );
        for value in ["$(B)", "a$", "a\0", "a\tb", "a\u{7f}", "ż"] {
            assert_eq!(
                environment(&[("A", value)]),
                Err(ManifestError::Value("A".into())),
                "{value:?}"
            );
        }

        // `A=` i wartość; `<` zajmuje w JSON-ie sześć bajtów.
        let long = "a".repeat(MOST_VARIABLE_BYTES - 1);
        assert_eq!(
            environment(&[("A", &long)]),
            Err(ManifestError::LongVariable("A".into()))
        );
        assert!(environment(&[("A", &long[1..])]).is_ok());
        let wide = "<".repeat(100_000);
        assert!(environment(&[("A", &wide)]).is_ok());
        assert!(matches!(
            environment(&[("A", &wide), ("B", &wide)]),
            Err(ManifestError::Long(bytes)) if bytes > MOST_BYTES
        ));
    }

    /// The limits the chain, Akash and the provider refuse an order by, from their own functions.
    #[test]
    fn the_limits_are_the_ones_of_the_chain_and_of_the_provider() {
        let limits = vectors().limits;
        assert_eq!(limits.most_per_block, MOST_PER_BLOCK);
        for (names, taken) in [
            (&limits.variables, true),
            (&limits.refused_variables, false),
        ] {
            for name in names {
                assert_eq!(is_variable(name), taken, "{name}");
            }
        }
        for (names, taken) in [
            (&limits.attributes, true),
            (&limits.refused_attributes, false),
        ] {
            for name in names {
                assert_eq!(is_attribute(name), taken, "{name}");
            }
        }
    }

    fn order() -> Order {
        Order {
            class: class::parse("c-2vcpu-4gb").unwrap(),
            auditor: AUDITOR.into(),
            connector: false,
            attributes: BTreeMap::from([("region".into(), "eu".into())]),
            most_per_block: 1,
        }
    }

    /// An order never leaves without the auditor of the installation and a price, and the type of
    /// TEE is never the choice of a program.
    #[test]
    fn an_order_without_its_limits_is_refused() {
        assert!(order().group().is_ok());

        let refused = |change: &dyn Fn(&mut Order)| {
            let mut order = order();
            change(&mut order);
            order.group().unwrap_err()
        };
        for auditor in [
            "",
            "akash1auditor",
            "cosmos1365yvmc4s7awdyj3n2sav7xfx76adc6dnmlx63",
        ] {
            assert_eq!(
                refused(&|order| order.auditor = auditor.into()),
                ManifestError::Auditor
            );
        }
        for most_per_block in [0, MOST_PER_BLOCK + 1, u64::MAX] {
            assert_eq!(
                refused(&|order| order.most_per_block = most_per_block),
                ManifestError::Price
            );
        }
        let attribute = |order: &mut Order, name: &str| {
            order.attributes.insert(name.to_owned(), "none".to_owned());
        };
        assert_eq!(
            refused(&|order| attribute(order, "two words")),
            ManifestError::Attribute("two words".into())
        );
        assert_eq!(
            refused(&|order| attribute(order, TEE_ATTRIBUTE)),
            ManifestError::Tee
        );
        assert_eq!(
            refused(&|order| attribute(order, CONNECTOR_ATTRIBUTE)),
            ManifestError::Connector
        );
        assert_eq!(
            refused(&|order| order.class = class::parse("gpu-l4x1-24gb").unwrap()),
            ManifestError::Cards("gpu-l4x1-24gb".into())
        );
    }

    /// A group that says anything else than an order, on any of its levels, is not an order.
    #[test]
    fn a_group_with_anything_more_is_not_an_order() {
        use buffa::{UnknownField, UnknownFieldData};

        type Change = fn(&mut GroupSpec);
        let unknown = || UnknownField {
            number: 99,
            data: UnknownFieldData::Varint(1),
        };
        let changes: [(&str, Change); 12] = [
            ("another name", |group| group.name = "other".into()),
            ("two units", |group| {
                group.resources.push(group.resources[0].clone());
            }),
            ("no unit", |group| group.resources.clear()),
            ("two cells", |group| group.resources[0].count = 2),
            ("another coin", |group| {
                group.resources[0].price.get_or_insert_default().denom = "uakt".into();
            }),
            ("a part of a coin", |group| {
                group.resources[0].price.get_or_insert_default().amount = "1".into();
            }),
            ("a price with a zero in front", |group| {
                group.resources[0]
                    .price
                    .get_or_insert_default()
                    .amount
                    .insert(0, '0');
            }),
            ("another auditor beside", |group| {
                let requirements = group.requirements.get_or_insert_default();
                let signed_by = requirements.signed_by.get_or_insert_default();
                signed_by.all_of.push(AUDITOR.into());
            }),
            ("any of", |group| {
                let requirements = group.requirements.get_or_insert_default();
                let signed_by = requirements.signed_by.get_or_insert_default();
                signed_by.any_of.push(AUDITOR.into());
            }),
            ("another order of the attributes", |group| {
                group
                    .requirements
                    .get_or_insert_default()
                    .attributes
                    .reverse();
            }),
            ("another type of TEE", |group| {
                let requirements = group.requirements.get_or_insert_default();
                requirements.attributes.last_mut().unwrap().value = "none".into();
            }),
            ("resources of no class", |group| {
                let resource = group.resources[0].resource.get_or_insert_default();
                resource.memory.get_or_insert_default().quantity = ResourceValue {
                    val: b"1".to_vec(),
                    ..Default::default()
                }
                .into();
            }),
        ];
        let good = order().group().unwrap();
        assert_eq!(Order::of(&good), Some(order()));
        for (name, change) in changes {
            let mut group = good.clone();
            change(&mut group);
            assert_ne!(group, good, "{name}");
            assert_eq!(Order::of(&group), None, "{name}");
        }

        let mut deep = good.clone();
        let resource = deep.resources[0].resource.get_or_insert_default();
        resource
            .cpu
            .get_or_insert_default()
            .units
            .get_or_insert_default()
            .__buffa_unknown_fields
            .push(unknown());
        assert_eq!(Order::of(&deep), None);
        let mut top = good;
        top.__buffa_unknown_fields.push(unknown());
        assert_eq!(Order::of(&top), None);
    }
}
