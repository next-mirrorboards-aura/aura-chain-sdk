//! Adres providera, z którym łączy się dzwoniący: `x` woła usługę pod hostem wejścia jej najmu,
//! a nadawca sekretów bramę providera; oba biorą host i jego adres tylko przez [`dial`]. Te same wyniki
//! daje pakiet Go `aura/address`; oba czytają `testdata/address` z niezależnego generatora.
//!
//! Wołający:
//! - bierze [`Reach`] tylko z konfiguracji aury, z którą pracuje, nigdy z hosta, najmu ani węzła;
//! - sprawdza host URI w zapisie z łańcucha i bierze tylko jedyny zapis (bez kodowania procentowego, bez
//!   użytkownika, ścieżki i zapytania); nazwą TLS usługi jest ten sam napis, a nazwą TLS bramy providera
//!   `mtls.` i ten napis;
//! - pyta DNS tylko, gdy [`Reach::resolves`], raz na odczyt adresu providera z łańcucha, o host z kropką
//!   na końcu (bez domeny wyszukiwania), o adresy obu rodzin, i każde połączenie zaczyna z jednym adresem,
//!   który da [`dial`], nigdy z nazwą ani z innym adresem z odpowiedzi, bez `scope_id` z resolvera: ten
//!   adres zależy tylko od zbioru adresów odpowiedzi, nie od ich kolejności, którą resolver wołającego
//!   układa według własnych tras. Z cechą `gateway` robi to `Answer`;
//! - nie wysyła ani bajtu danych przed sprawdzeniem certyfikatu providera w uzgadnianiu: poza
//!   `aura-localnet` tylko TLS, bez wznowienia sesji, bez 0-RTT;
//! - nie bierze proxy ze środowiska i nie idzie za przekierowaniem;
//! - kończy szukanie providera, które się nie udało, po stałym czasie od jego startu i jedną klasą błędu,
//!   cokolwiek zawiodło (odpowiedź DNS, reguły [`dial`], TCP, TLS); jego ponowienia i przerwy też od tego
//!   nie zależą, a różnica zostaje najwyżej w jego logu. Samo połączenie kończy się porażką od razu:
//!   terminu pilnuje ten, kto szuka.
//!
//! Żadna tabela nie odróżni wewnętrznego celu z adresem publicznym od publicznego: czy pod adresem jest
//! provider, mówi dopiero jego certyfikat.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[cfg(feature = "gateway")]
mod answer;
#[cfg(feature = "gateway")]
pub use answer::{Answer, Dns, NoAddress};

/// Gdzie jest provider: wołający podaje to z aury, z którą pracuje, nigdy nie zgaduje z hosta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Każda aura poza `aura-localnet`: nazwa DNS, której wszystkie adresy są publiczne.
    Public,
    /// `aura-localnet`: `localhost` albo nazwa pod nim, pod 127.0.0.1, bez DNS.
    Localnet,
}

/// Chain-id aury, która działa na jednym komputerze.
pub const LOCALNET: &str = "aura-localnet";

impl Reach {
    /// Gdzie są hosty aury `aura_chain_id`: wynika tylko z niej, a nie z hosta.
    pub fn of(aura_chain_id: &str) -> Self {
        if aura_chain_id == LOCALNET {
            Self::Localnet
        } else {
            Self::Public
        }
    }

    /// Czy wołający pyta DNS o adresy hosta: nigdy na `aura-localnet`.
    pub fn resolves(self) -> bool {
        self == Self::Public
    }
}

/// Odmowa adresu.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// Host nie jest nazwą DNS w jedynym zapisie albo nie jest hostem tej aury.
    #[error("the host {0:?} is not a name a caller connects to on this aura")]
    Host(String),
    /// DNS nie dał hostowi żadnego adresu.
    #[error("the host {0:?} has no address")]
    NoAddress(String),
    /// Adres podany dla hosta na `aura-localnet`, gdzie nikt nie pyta DNS.
    #[error("an address of a host on aura-localnet, where the caller asks no DNS")]
    Resolved,
    /// Adres hosta nie jest publiczny.
    #[error("the address {address} of the host {host:?} is not public")]
    Address {
        /// Host.
        host: String,
        /// Pierwszy adres, który nie jest publiczny.
        address: IpAddr,
    },
    /// DNS dał hostowi więcej niż [`MOST_ADDRESSES`] różnych adresów.
    #[error("the host {0:?} has more addresses than a caller takes")]
    TooMany(String),
}

/// Tekst, który nie jest adresem `host:port` w jedynym zapisie.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not host:port in its one form")]
pub struct NotAnEndpoint(String);

/// Host i port strażnika wspólnej usługi, tak jak podaje je jej wiązanie. Zasięgu hosta tu nie ma:
/// wołający bierze go tylko przez [`dial`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    host: String,
    port: u16,
}

impl Endpoint {
    /// Adres z tekstu `host:port` w jedynym zapisie (`address.ParseEndpoint`): nazwa DNS według
    /// [`check_host`] bez zasięgu, dwukropek i port od 1 do 65535 dziesiętnie bez zera na początku;
    /// bez schematu i ścieżki, nigdy adres IP.
    ///
    /// # Errors
    ///
    /// [`NotAnEndpoint`].
    pub fn parse(text: &str) -> Result<Self, NotAnEndpoint> {
        let refused = || NotAnEndpoint(text.to_owned());
        let (host, port) = text.split_once(':').ok_or_else(refused)?;
        if !is_name(host) {
            return Err(refused());
        }
        Ok(Self {
            host: host.to_owned(),
            port: self::port(port).ok_or_else(refused)?,
        })
    }

    /// Host: nazwa DNS małymi literami.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Port, od 1.
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Adres w jedynym zapisie, który czyta [`Endpoint::parse`].
impl std::fmt::Display for Endpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}:{}", self.host, self.port)
    }
}

/// Port od 1 do 65535 zapisany dziesiętnie bez zera na początku.
pub(crate) fn port(text: &str) -> Option<u16> {
    // Pierwsza cyfra od 1 odrzuca znak i zero wiodące; `parse` każdy inny znak.
    text.starts_with(|first| matches!(first, '1'..='9'))
        .then(|| text.parse().ok())?
}

/// Adres `IP:port` w jedynym zapisie: bez nazwy, strefy, portu 0 i IPv4 zapisanego jako IPv6.
pub(crate) fn socket(text: &str) -> Option<SocketAddr> {
    let address: SocketAddr = text.parse().ok()?;
    let plain = match address {
        SocketAddr::V4(_) => true,
        SocketAddr::V6(six) => six.scope_id() == 0 && six.ip().to_ipv4_mapped().is_none(),
    };
    (plain && address.port() != 0 && address.to_string() == text).then_some(address)
}

/// Najwięcej różnych adresów hosta, każdy w zapisie do połączenia: odpowiedź DNS z większą liczbą
/// odrzuca całość.
pub const MOST_ADDRESSES: usize = 16;

/// Najdłuższa nazwa DNS i jej etykieta.
const MOST_NAME_BYTES: usize = 253;
const MOST_LABEL_BYTES: usize = 63;

/// Bloki IPv4, z którymi nie łączy się żaden wołający: ta sieć, prywatne, wspólne (CGNAT), pętla
/// zwrotna, lokalne łącza, przydziały protokołów IETF, dokumentacja, przekaźnik 6to4, testy
/// wydajności, multicast, zarezerwowane i rozgłoszeniowy.
const NOT_PUBLIC_V4: [(Ipv4Addr, u8); 15] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// Bloki 2000::/3, z którymi nie łączy się żaden wołający: przydziały protokołów IETF (w nich
/// Teredo), dokumentacja, 6to4 i drugi blok dokumentacji.
const NOT_PUBLIC_V6: [(Ipv6Addr, u8); 4] = [
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

const GLOBAL_V6: (Ipv6Addr, u8) = (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
const NAT64: (Ipv6Addr, u8) = (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96);

/// Adres pod 127.0.0.1, jedyny adres każdego hosta na `aura-localnet`.
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn in_v4(address: Ipv4Addr, (block, length): (Ipv4Addr, u8)) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0);
    u32::from(address) & mask == u32::from(block)
}

fn in_v6(address: Ipv6Addr, (block, length): (Ipv6Addr, u8)) -> bool {
    let mask = u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0);
    u128::from(address) & mask == u128::from(block)
}

/// Czy `host` jest nazwą DNS małymi literami, z którą wołający łączy się przy `reach`: etykiety
/// z liter, cyfr i łączników, bez łącznika na brzegu, najwyżej 63 bajty każda i 253 razem, bez
/// kropki na końcu, ostatnia etykieta zaczyna się od litery (więc nigdy adres w żadnym zapisie);
/// na `aura-localnet` `localhost` albo nazwa pod nim, gdzie indziej każda inna nazwa z co najmniej
/// dwiema etykietami (po jednej resolver dopisałby domenę wyszukiwania).
///
/// # Errors
///
/// [`Refused::Host`].
pub fn check_host(host: &str, reach: Reach) -> Result<(), Refused> {
    let refused = || Refused::Host(host.to_owned());
    if !is_name(host) {
        return Err(refused());
    }
    let local = host == "localhost" || host.ends_with(".localhost");
    if local != (reach == Reach::Localnet) || (reach == Reach::Public && !host.contains('.')) {
        return Err(refused());
    }
    Ok(())
}

/// Czy `host` jest nazwą DNS w jedynym zapisie, bez względu na zasięg.
fn is_name(host: &str) -> bool {
    (1..=MOST_NAME_BYTES).contains(&host.len())
        && host.split('.').all(is_label)
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| last.starts_with(|first: char| first.is_ascii_lowercase()))
}

fn is_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MOST_LABEL_BYTES
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Jedyny adres, z którym wołający łączy się dla `host` przy `reach`, gdy `resolved` to odpowiedź
/// DNS: 127.0.0.1 na `aura-localnet`, gdzie `resolved` musi być puste, a gdzie indziej najmniejszy
/// adres z `resolved` w zapisie do połączenia (IPv4 mapowany w IPv6 jako IPv4), gdy każdy jest
/// publiczny, a różnych jest najwyżej [`MOST_ADDRESSES`]. Jeden adres, który nie jest publiczny,
/// odrzuca wszystkie; za dużo adresów też.
///
/// Najmniejszy według [`Ord`] dla [`IpAddr`]: każdy IPv4 przed każdym IPv6, a w rodzinie według
/// bajtów adresu, ten sam porządek co `netip.Addr.Compare` w Go. Zależy tylko od zbioru adresów
/// z `resolved`, nigdy od ich kolejności.
///
/// # Errors
///
/// [`Refused`] z pierwszą regułą, której host albo adres nie spełnia, w kolejności: host, brak
/// adresu, pierwszy adres, który nie jest publiczny, za dużo adresów.
pub fn dial(host: &str, reach: Reach, resolved: &[IpAddr]) -> Result<IpAddr, Refused> {
    check_host(host, reach)?;
    if reach == Reach::Localnet {
        if !resolved.is_empty() {
            return Err(Refused::Resolved);
        }
        return Ok(LOOPBACK);
    }
    if resolved.is_empty() {
        return Err(Refused::NoAddress(host.to_owned()));
    }
    let distinct = resolved
        .iter()
        .map(|address| {
            public_address(*address).ok_or_else(|| Refused::Address {
                host: host.to_owned(),
                address: *address,
            })
        })
        .collect::<Result<BTreeSet<IpAddr>, Refused>>()?;
    if distinct.len() > MOST_ADDRESSES {
        return Err(Refused::TooMany(host.to_owned()));
    }
    distinct
        .first()
        .copied()
        .ok_or_else(|| Refused::NoAddress(host.to_owned()))
}

/// Czy `address` niesie IPv4 pod przedrostkiem NAT64 64:ff9b::/96.
pub(crate) fn is_nat64(address: Ipv6Addr) -> bool {
    in_v6(address, NAT64)
}

/// `address` w zapisie do połączenia, gdy jest publiczny: IPv4 spoza [`NOT_PUBLIC_V4`], IPv6
/// w 2000::/3 spoza [`NOT_PUBLIC_V6`] albo IPv4 zapisany w IPv6, mapowany (łączy się jako IPv4)
/// lub pod przedrostkiem NAT64 64:ff9b::/96 (łączy się tak, jak jest), którego IPv4 jest publiczny.
pub fn public_address(address: IpAddr) -> Option<IpAddr> {
    match address {
        IpAddr::V4(v4) => {
            (!NOT_PUBLIC_V4.iter().any(|block| in_v4(v4, *block))).then_some(IpAddr::V4(v4))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return public_address(IpAddr::V4(v4));
            }
            if is_nat64(v6) {
                let inside = Ipv4Addr::from(u128::from(v6) as u32);
                return public_address(IpAddr::V4(inside)).map(|_| address);
            }
            (in_v6(v6, GLOBAL_V6) && !NOT_PUBLIC_V6.iter().any(|block| in_v6(v6, *block)))
                .then_some(address)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vectors {
        addresses: Vec<AddressCase>,
        hosts: Vec<HostCase>,
        dials: Vec<DialCase>,
        endpoints: Vec<EndpointCase>,
    }

    #[derive(serde::Deserialize)]
    struct EndpointCase {
        endpoint: String,
        accepted: bool,
    }

    #[derive(serde::Deserialize)]
    struct AddressCase {
        address: IpAddr,
        dial: Option<IpAddr>,
    }

    #[derive(serde::Deserialize)]
    struct HostCase {
        host: String,
        localnet: bool,
        public: bool,
    }

    #[derive(serde::Deserialize, Debug)]
    struct DialCase {
        host: String,
        reach: String,
        resolved: Vec<IpAddr>,
        refused: Option<String>,
        dial: Option<IpAddr>,
    }

    fn vectors() -> Vectors {
        let file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/address/vectors.json"
        );
        let vectors: Vectors =
            serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
        assert!(!vectors.addresses.is_empty() && !vectors.hosts.is_empty());
        assert!(!vectors.dials.is_empty() && !vectors.endpoints.is_empty());
        vectors
    }

    /// Each address of the vectors is public, in its form to dial, or not, as the generator says.
    #[test]
    fn the_addresses_of_the_vectors() {
        for case in vectors().addresses {
            assert_eq!(public_address(case.address), case.dial, "{}", case.address);
        }
    }

    /// Each host of the vectors is a host of the localnet, of every other aura, or of neither.
    #[test]
    fn the_hosts_of_the_vectors() {
        for case in vectors().hosts {
            for (reach, want) in [
                (Reach::Localnet, case.localnet),
                (Reach::Public, case.public),
            ] {
                let got = check_host(&case.host, reach);
                assert_eq!(got.is_ok(), want, "{:?} {reach:?}", case.host);
                if let Err(refused) = got {
                    assert_eq!(refused, Refused::Host(case.host.clone()));
                }
            }
        }
    }

    /// An endpoint of the vectors is host:port in its one form, which its text gives again.
    #[test]
    fn the_endpoints_of_the_vectors() {
        for case in vectors().endpoints {
            let got = Endpoint::parse(&case.endpoint);
            assert_eq!(got.is_ok(), case.accepted, "{:?}", case.endpoint);
            if let Ok(endpoint) = got {
                assert_eq!(endpoint.to_string(), case.endpoint);
                assert_eq!(
                    format!("{}:{}", endpoint.host(), endpoint.port()),
                    case.endpoint
                );
            }
        }
    }

    #[test]
    fn a_socket_address_has_one_writing() {
        for good in [
            "127.0.0.1:8080",
            "203.0.113.9:65535",
            "[2001:db8::1]:9090",
            "[::1]:1",
        ] {
            assert!(socket(good).is_some(), "{good}");
        }
        for bad in [
            "127.0.0.1:08080",
            "127.0.0.1",
            "localhost:8080",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "127.000.0.1:1",
            " 127.0.0.1:1",
            "127.0.0.1:1 ",
            "[::ffff:10.0.0.1]:9090",
            "[fe80::1%eth0]:1",
            "[fe80::1%1]:1",
            "[2001:DB8::1]:9090",
            "[2001:db8:0::1]:9090",
            "2001:db8::1:9090",
            "[2001:db8::1]",
            "",
            ":1",
        ] {
            assert!(socket(bad).is_none(), "{bad:?}");
        }
    }

    /// [`dial`] gives the one address of the vectors, or refuses with the refusal they name, and
    /// the same for the answer of DNS in every order it is turned to.
    #[test]
    fn the_dials_of_the_vectors() {
        for case in vectors().dials {
            let reach = match case.reach.as_str() {
                "localnet" => Reach::Localnet,
                "public" => Reach::Public,
                other => panic!("reach {other}"),
            };
            let got = dial(&case.host, reach, &case.resolved);
            let name = got.as_ref().err().map(|refused| match refused {
                Refused::Host(_) => "host",
                Refused::NoAddress(_) => "no_address",
                Refused::Resolved => "resolved",
                Refused::Address { .. } => "address",
                Refused::TooMany(_) => "too_many",
            });
            assert_eq!(name, case.refused.as_deref(), "{case:?}");
            assert_eq!(got.clone().ok(), case.dial, "{case:?}");
            if got.is_err() {
                continue;
            }
            for turn in 0..case.resolved.len() {
                let mut order = case.resolved.clone();
                order.rotate_left(turn);
                assert_eq!(dial(&case.host, reach, &order), got, "{order:?}");
                order.reverse();
                assert_eq!(dial(&case.host, reach, &order), got, "{order:?}");
            }
        }
    }

    /// Only the localnet keeps DNS out, a refused address is the first one that is not public, and
    /// no answer of DNS passes with more than [`MOST_ADDRESSES`] distinct addresses.
    #[test]
    fn the_reach_the_first_address_refused_and_the_most_addresses() {
        assert!(Reach::Public.resolves());
        assert!(!Reach::Localnet.resolves());
        let resolved = ["8.8.8.8", "10.0.0.1", "127.0.0.1"].map(|text| text.parse().unwrap());
        assert_eq!(
            dial("provider.example", Reach::Public, &resolved),
            Err(Refused::Address {
                host: "provider.example".to_owned(),
                address: resolved[1],
            })
        );
        let many: Vec<IpAddr> = (1..=MOST_ADDRESSES + 1)
            .map(|n| IpAddr::V4(Ipv4Addr::new(8, 8, u8::try_from(n).unwrap(), 8)))
            .collect();
        assert!(dial("provider.example", Reach::Public, &many[..MOST_ADDRESSES]).is_ok());
        assert_eq!(
            dial("provider.example", Reach::Public, &many),
            Err(Refused::TooMany("provider.example".to_owned()))
        );
    }
}
