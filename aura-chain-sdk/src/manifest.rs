//! Zlecenie najmu jednej komórki poufnej: grupa, którą licytują providerzy, i manifest, który
//! dostaje wybrany provider. Skrót manifestu stoi na łańcuchu we wdrożeniu, więc `x` składa
//! manifest sam, z pól, na które osoba się zgodziła, w jednym stałym kształcie: jedna usługa,
//! jedna replika klasy, jeden port HTTP, bez własnych hostów, poleceń, wolumenów i danych do
//! rejestru.
//!
//! Skrót to SHA-256 z JSON-a, który z manifestu robi Go w kształcie i kolejności biblioteki Akasha
//! (`manifest.Version`), więc te same bajty wychodzą tutaj i u providera. Wektory
//! `testdata/manifest/vectors.json` zapisuje test Go z prawdziwych typów Akasha.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

use mirrorboards_chain_sdk::tx;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::class::Class;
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

/// Rodzaj TEE komórki poufnej bez kart: to provider wybiera SNP albo TDX.
const TEE: &str = "cpu";

/// Porty usługi komórki poufnej, które przyjmuje provider: niższe wymagałyby uprawnień roota.
pub const PORTS: RangeInclusive<u16> = 1024..=u16::MAX;

/// Port usługi komórki (`aura/cell/v1alpha1`, `CellPort`): stoi obok usługi na tym samym adresie.
pub const CELL_PORT: u16 = 8790;

/// Numer jedynej jednostki zasobów, wspólny dla grupy i manifestu.
const RESOURCES: u32 = 1;

/// Ułamek monety w `DecCoin`: Cosmos SDK zapisuje kwotę razy 10^18.
const DECIMALS: &str = "000000000000000000";

/// Usługa w komórce.
#[derive(Debug, Clone, Copy)]
pub struct Service<'a> {
    /// Obraz przypięty skrótem.
    pub image: &'a str,
    /// Klasa najmu, bez kart GPU: `aura-cell` nie poświadcza kart (FW-271).
    pub class: &'a Class,
    /// Port HTTP usługi; na zewnątrz jest zawsze 80 wejścia providera.
    pub port: u16,
    /// Zmienne środowiska w kolejności manifestu.
    pub environment: &'a [(String, String)],
}

/// Kogo zlecenie dopuszcza do licytacji i za ile.
#[derive(Debug, Clone, Copy)]
pub struct Placement<'a> {
    /// Audytor instalacji, który poświadczył atrybuty providera (FW-319).
    pub auditor: &'a str,
    /// Atrybuty, których zlecenie wymaga, poza rodzajem TEE.
    pub attributes: &'a BTreeMap<String, String>,
    /// Moneta ceny.
    pub denom: &'a str,
    /// Najwyższa cena za blok w najmniejszych jednostkach monety.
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
    /// Obrazu nie ma albo ma znak spoza drukowalnego ASCII.
    #[error("the image is not a reference")]
    Image,
    /// Port poza [`PORTS`] albo port usługi komórki ([`CELL_PORT`]).
    #[error(
        "the port {0} of the service is not from 1024 to 65535, or is {CELL_PORT}, which the cell takes"
    )]
    Port(u16),
    /// Nazwa zmiennej nie jest z liter, cyfr i `_` albo zaczyna się cyfrą.
    #[error("{0:?} is not a name of an environment variable")]
    Variable(String),
    /// Zmienna stoi dwa razy.
    #[error("the environment variable {0} stands twice")]
    Repeated(String),
    /// Wartość ma znak spoza drukowalnego ASCII albo `$`, które Kubernetes rozwija.
    #[error(
        "the value of the environment variable {0} has a character that would change on the way"
    )]
    Value(String),
    /// Zlecenie podaje rodzaj TEE wśród atrybutów.
    #[error("the attribute {TEE_ATTRIBUTE} comes from the cell itself")]
    Tee,
    /// Adres audytora jest pusty.
    #[error("the order names no auditor")]
    Auditor,
    /// Moneta ceny jest zła albo cena to 0.
    #[error("the order has no price")]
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
        if self.image.is_empty() || !self.image.bytes().all(|byte| byte.is_ascii_graphic()) {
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
            if !names.insert(name) {
                return Err(ManifestError::Repeated(name.clone()));
            }
            if !value
                .bytes()
                .all(|byte| matches!(byte, b' '..=b'~') && byte != b'$')
            {
                return Err(ManifestError::Value(name.clone()));
            }
        }

        let json = escaped(&self.document().to_string());
        let hash = Sha256::digest(&json).into();
        Ok(Manifest { json, hash })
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

/// Grupa zlecenia na jedną komórkę poufną klasy `class`; atrybuty stoją według kluczy.
///
/// # Errors
///
/// [`ManifestError`], gdy klasa ma karty albo zlecenie nie mówi, kto i za ile może je wziąć.
pub fn group(class: &Class, placement: &Placement<'_>) -> Result<GroupSpec, ManifestError> {
    cards(class)?;
    if placement.auditor.is_empty() {
        return Err(ManifestError::Auditor);
    }
    if placement.most_per_block == 0 || !tx::is_denom(placement.denom) {
        return Err(ManifestError::Price);
    }
    let mut attributes = placement.attributes.clone();
    if attributes
        .insert(TEE_ATTRIBUTE.to_owned(), TEE.to_owned())
        .is_some()
    {
        return Err(ManifestError::Tee);
    }

    Ok(GroupSpec {
        name: GROUP.to_owned(),
        requirements: PlacementRequirements {
            signed_by: SignedBy {
                all_of: vec![placement.auditor.to_owned()],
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
            resource: resources(class).into(),
            count: 1,
            price: DecCoin {
                denom: placement.denom.to_owned(),
                amount: format!("{}{DECIMALS}", placement.most_per_block),
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }],
        ..Default::default()
    })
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
        && !name.starts_with(|first: char| first.is_ascii_digit())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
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
        cases: Vec<Case>,
    }

    #[derive(Deserialize)]
    struct Case {
        name: String,
        order: Order,
        manifest: String,
        hash: String,
        group: String,
    }

    #[derive(Deserialize)]
    struct Order {
        image: String,
        class: String,
        port: u16,
        environment: Vec<(String, String)>,
        auditor: String,
        attributes: BTreeMap<String, String>,
        denom: String,
        most_per_block: u64,
    }

    /// The manifest, its hash and the group are byte for byte what Akash makes of the same order.
    #[test]
    fn the_order_has_the_bytes_of_akash() {
        let vectors: Vectors =
            serde_json::from_str(include_str!("../../testdata/manifest/vectors.json")).unwrap();
        assert!(!vectors.cases.is_empty());

        for Case {
            name,
            order,
            manifest,
            hash,
            group: encoded,
        } in vectors.cases
        {
            let class = class::parse(&order.class).unwrap();
            let got = Service {
                image: &order.image,
                class,
                port: order.port,
                environment: &order.environment,
            }
            .manifest()
            .unwrap();
            assert_eq!(got.json, manifest, "{name}");
            assert_eq!(hex::encode(got.hash), hash, "{name}");

            let got = group(
                class,
                &Placement {
                    auditor: &order.auditor,
                    attributes: &order.attributes,
                    denom: &order.denom,
                    most_per_block: order.most_per_block,
                },
            )
            .unwrap();
            assert_eq!(hex::encode(got.encode_to_vec()), encoded, "{name}");
        }
    }

    fn manifest(change: impl FnOnce(&mut Service<'_>)) -> Result<Manifest, ManifestError> {
        let mut service = Service {
            image: "ghcr.io/mania/echo@sha256:00",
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
        for image in ["", "a b", "a\n", "obraz-ż"] {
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
                image: "ghcr.io/mania/echo@sha256:00",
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
    }

    /// An order never leaves without the auditor of the installation and a price, and the type of
    /// TEE is never the choice of a program.
    #[test]
    fn an_order_without_its_limits_is_refused() {
        let none = BTreeMap::new();
        let class = class::parse("c-2vcpu-4gb").unwrap();
        let placement = Placement {
            auditor: "akash1auditor",
            attributes: &none,
            denom: "uact",
            most_per_block: 1,
        };
        assert!(group(class, &placement).is_ok());

        let refused = |placement: Placement<'_>| group(class, &placement).unwrap_err();
        let tee = BTreeMap::from([(TEE_ATTRIBUTE.to_owned(), "none".to_owned())]);
        assert_eq!(
            refused(Placement {
                auditor: "",
                ..placement
            }),
            ManifestError::Auditor
        );
        assert_eq!(
            refused(Placement {
                most_per_block: 0,
                ..placement
            }),
            ManifestError::Price
        );
        assert_eq!(
            refused(Placement {
                denom: "u",
                ..placement
            }),
            ManifestError::Price
        );
        assert_eq!(
            refused(Placement {
                attributes: &tee,
                ..placement
            }),
            ManifestError::Tee
        );
        assert_eq!(
            group(class::parse("gpu-l4x1-24gb").unwrap(), &placement),
            Err(ManifestError::Cards("gpu-l4x1-24gb".into()))
        );
    }
}
