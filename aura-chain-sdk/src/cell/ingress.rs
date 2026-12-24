//! Host, pod którym provider wystawia usługę: na najmie za swoim wejściem albo na miejscu obok niego
//! ([`Ingress::place_host`]). Host usługi najmu wynika z najmu i nazwy usługi, więc
//! provider i dzwoniący, który czyta wiązanie usługi (FW-316), liczą ten sam, nie pytając się
//! nawzajem. Provider bierze go z pakietu Go `ingress`; oba czytają `testdata/ingress`
//! z niezależnego generatora.

use std::collections::BTreeMap;

use sha2::{Digest as _, Sha256};

use crate::binding::{Leased, Place};

/// Atrybut providera z domeną jego wejścia (`ingress.DomainAttribute`).
pub const DOMAIN_ATTRIBUTE: &str = "aura-ingress/domain";

/// Atrybut providera z portem jego wejścia, dziesiętnie (`ingress.PortAttribute`).
pub const PORT_ATTRIBUTE: &str = "aura-ingress/port";

/// Początek bajtów, z których powstaje host.
const HOST_DOMAIN: &str = "aura/ingress/host/v1/";

/// Długość pierwszej etykiety hosta: cały skrót w base32, poniżej [`MAX_LABEL_BYTES`].
const LABEL_BYTES: usize = 52;

/// Najdłuższa nazwa DNS i jej etykieta (`validation.DNS1123SubdomainMaxLength`).
const MAX_NAME_BYTES: usize = 253;
const MAX_LABEL_BYTES: usize = 63;

/// Znaki base32hex (RFC 4648 §7), małe.
const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

/// Wejście jednego providera: domena jego hostów i port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ingress {
    domain: String,
    port: u16,
}

/// Atrybuty providera nie mówią, gdzie jest jego wejście.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the attribute {0} of the provider does not name its ingress")]
pub struct NotAnIngress(pub &'static str);

impl Ingress {
    /// Wejście z atrybutów providera, które poświadczył audytor.
    ///
    /// # Errors
    ///
    /// [`NotAnIngress`] z pierwszym atrybutem, którego brakuje albo który nie ma jedynego zapisu.
    pub fn of(attributes: &BTreeMap<String, String>) -> Result<Self, NotAnIngress> {
        let domain = attributes
            .get(DOMAIN_ATTRIBUTE)
            .filter(|domain| is_domain(domain))
            .ok_or(NotAnIngress(DOMAIN_ATTRIBUTE))?;
        let port = attributes
            .get(PORT_ATTRIBUTE)
            .and_then(|text| port(text))
            .ok_or(NotAnIngress(PORT_ATTRIBUTE))?;
        Ok(Self {
            domain: domain.clone(),
            port,
        })
    }

    /// Domena, małymi literami.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Host usługi na najmie (`ingress.Domain.Host`).
    pub fn host(&self, leased: &Leased) -> String {
        // Pięć pól najmu nie ma ukośnika, więc bajty nazywają jeden najem i jedną usługę.
        let named = format!(
            "{HOST_DOMAIN}{}/{}",
            leased.lease,
            leased.manifest_service.as_str()
        );
        let digest = Sha256::digest(named.as_bytes());
        format!("{}.{}", base32(&digest), self.domain)
    }

    /// Host wspólnej usługi na miejscu tego providera (`ingress.Domain.PlaceHost`): nazwa miejsca pod
    /// domeną. Host w tej samej domenie ma każdy najemca providera, więc wiązanie z miejscem
    /// przyjmuje się tylko z dokładnie tym hostem. Nazwa miejsca jest krótsza niż etykieta hosta
    /// najmu, więc żaden najem go nie ma.
    pub fn place_host(&self, place: &Place) -> String {
        format!("{}.{}", place.name(), self.domain)
    }
}

/// Czy `text` to nazwa DNS małymi literami, przed którą zmieści się host (`ingress.ParseDomain`).
/// Ostatnia etykieta zaczyna się literą: nazwę z liczbą na końcu klienci czytają jako adres IPv4.
fn is_domain(text: &str) -> bool {
    let labels = text.split('.').all(|label| {
        let bytes = label.as_bytes();
        (1..=MAX_LABEL_BYTES).contains(&bytes.len())
            && bytes.first() != Some(&b'-')
            && bytes.last() != Some(&b'-')
            && bytes
                .iter()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    });
    let named = text
        .rsplit('.')
        .next()
        .is_some_and(|last| last.starts_with(|first: char| first.is_ascii_lowercase()));
    labels && named && LABEL_BYTES + 1 + text.len() <= MAX_NAME_BYTES
}

/// Port dziesiętnie, od 1, bez znaku i zera wiodącego.
fn port(text: &str) -> Option<u16> {
    let port: u16 = text.parse().ok()?;
    (port != 0 && port.to_string() == text).then_some(port)
}

/// Base32hex małymi literami, bez dopełnienia.
fn base32(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(LABEL_BYTES);
    let (mut held, mut bits) = (0u32, 0);
    for byte in bytes {
        held = held << 8 | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(ALPHABET[(held >> bits & 31) as usize]));
        }
    }
    if bits > 0 {
        text.push(char::from(ALPHABET[(held << (5 - bits) & 31) as usize]));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::super::lease::Lease;
    use super::*;
    use crate::binding::{MAX_MANIFEST_SERVICE_BYTES, ManifestService};

    #[derive(serde::Deserialize)]
    struct Vectors {
        hosts: Vec<Host>,
        places: Vec<Placed>,
        refused_places: Vec<RefusedPlace>,
        refused_domains: Vec<Refused>,
        ports: Vec<Port>,
        refused_ports: Vec<String>,
    }

    #[derive(serde::Deserialize)]
    struct Port {
        text: String,
        port: u16,
    }

    #[derive(serde::Deserialize)]
    struct Host {
        lease: String,
        service: String,
        domain: String,
        host: String,
    }

    #[derive(serde::Deserialize)]
    struct Placed {
        place: String,
        domain: String,
        host: String,
    }

    #[derive(serde::Deserialize)]
    struct RefusedPlace {
        name: String,
        place: String,
    }

    #[derive(serde::Deserialize)]
    struct Refused {
        name: String,
        domain: String,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!("../../../testdata/ingress/vectors.json")).unwrap()
    }

    fn attributes(domain: &str, port: &str) -> BTreeMap<String, String> {
        [
            (DOMAIN_ATTRIBUTE, domain),
            (PORT_ATTRIBUTE, port),
            ("region", "eu"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .into()
    }

    #[test]
    fn the_hosts_and_domains_of_the_vectors() {
        let vectors = vectors();
        assert!(!vectors.hosts.is_empty() && !vectors.refused_domains.is_empty());
        let mut longest = 0;
        for vector in vectors.hosts {
            let ingress = Ingress::of(&attributes(&vector.domain, "443")).unwrap();
            assert_eq!(
                (ingress.domain(), ingress.port()),
                (vector.domain.as_str(), 443)
            );
            let leased = Leased {
                lease: Lease::parse(&vector.lease).unwrap(),
                manifest_service: ManifestService::parse(&vector.service).unwrap(),
            };
            let host = ingress.host(&leased);
            assert_eq!(host, vector.host);
            assert_eq!(host.split('.').next().unwrap().len(), LABEL_BYTES);
            if vector.service.len() == MAX_MANIFEST_SERVICE_BYTES {
                longest = longest.max(host.len());
            }
        }
        // Najdłuższa nazwa usługi pod najdłuższą domeną.
        assert_eq!(longest, MAX_NAME_BYTES);
        for vector in vectors.refused_domains {
            assert_eq!(
                Ingress::of(&attributes(&vector.domain, "443")),
                Err(NotAnIngress(DOMAIN_ATTRIBUTE)),
                "{}",
                vector.name
            );
        }
    }

    #[test]
    fn the_hosts_of_the_places_of_the_vectors() {
        let vectors = vectors();
        assert!(!vectors.places.is_empty() && !vectors.refused_places.is_empty());
        let mut longest = 0;
        for vector in vectors.places {
            let ingress = Ingress::of(&attributes(&vector.domain, "443")).unwrap();
            let host = ingress.place_host(&Place::parse(&vector.place).unwrap());
            assert_eq!(host, vector.host);
            assert!(host.split('.').next().unwrap().len() < LABEL_BYTES);
            longest = longest.max(host.len());
        }
        // Najdłuższa nazwa pod najdłuższą domeną ma jeszcze miejsce.
        assert_eq!(longest, MAX_NAME_BYTES - 1);
        for vector in vectors.refused_places {
            assert!(Place::parse(&vector.place).is_err(), "{}", vector.name);
        }
    }

    #[test]
    fn the_ports_of_the_vectors() {
        let vectors = vectors();
        assert!(!vectors.ports.is_empty() && !vectors.refused_ports.is_empty());
        for vector in vectors.ports {
            let ingress = Ingress::of(&attributes("localhost", &vector.text)).unwrap();
            assert_eq!(ingress.port(), vector.port);
        }
        for text in vectors.refused_ports {
            assert_eq!(
                Ingress::of(&attributes("localhost", &text)),
                Err(NotAnIngress(PORT_ATTRIBUTE)),
                "{text:?}"
            );
        }
        let mut without = attributes("localhost", "80");
        without.remove(PORT_ATTRIBUTE);
        assert_eq!(Ingress::of(&without), Err(NotAnIngress(PORT_ATTRIBUTE)));
        without.remove(DOMAIN_ATTRIBUTE);
        assert_eq!(Ingress::of(&without), Err(NotAnIngress(DOMAIN_ATTRIBUTE)));
    }
}
