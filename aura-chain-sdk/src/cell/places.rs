//! Lista miejsc, do których łącznik komórki wysyła wywołania: pod jakim adresem stoi miejsce wspólnej
//! usługi u tego samego providera ([`crate::binding::Place`]). Provider ogłasza swoje miejsca atrybutem
//! [`PLACES_ATTRIBUTE`], a `x` wpisuje miejsca celów usługi do koperty komórki jako [`CONNECTOR_PLACES`],
//! więc obejmuje je skrót konfiguracji, który wiąże usługę.
//!
//! Adres mówi tylko, dokąd się połączyć, nigdy kto odpowiada: podał go provider.
//!
//! Zapis jest jeden, ten sam w atrybucie i w zmiennej: wpisy `nazwa=IP:port` po przecinku, bez
//! odstępów, ściśle rosnąco po nazwie. Inny zapis tej samej listy to odmowa, a pustej nie ma: brak miejsc to
//! brak zmiennej. Te same reguły ma pakiet Go `aura/cell/places`; oba czytają `testdata/cell/places.json`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use thiserror::Error;

use crate::address::{self, Reach};
use crate::binding;

/// Zmienna koperty z listą miejsc; stoi tylko obok [`super::connections::CONNECTOR_LIST`].
pub const CONNECTOR_PLACES: &str = "AURA_CONNECTOR_PLACES";

/// Atrybut providera z adresami jego miejsc, poświadczony przez audytora.
pub const PLACES_ATTRIBUTE: &str = "aura/places";

/// Najwięcej miejsc: tyle, ile połączeń może mieć usługa ([`super::connections::MOST_CONNECTIONS`]).
pub const MOST_PLACES: usize = 32;

/// Najwięcej bajtów listy.
pub const MOST_PLACES_BYTES: usize = 4096;

/// Adresy metadanych chmur w zakresach, które na `aura-localnet` przechodzą: miejsce nigdy pod nimi nie stoi.
const METADATA: [IpAddr; 3] = [
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)),
    IpAddr::V6(Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254)),
];

/// Miejsce i jego adres.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceAddress {
    /// Nazwa miejsca u providera ([`crate::binding::Place::name`]).
    pub name: String,
    /// Adres, pod którym stoi strażnik miejsca.
    pub address: SocketAddr,
}

/// Lista miejsc, sprawdzona: od jednego do [`MOST_PLACES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places(Vec<PlaceAddress>);

/// Powód, dla którego lista miejsc nie jest poprawna.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlacesError {
    #[error("the list of places is empty: without places there is no list")]
    Empty,
    #[error("the list of places has {0} bytes, more than {MOST_PLACES_BYTES}")]
    TooLong(usize),
    #[error("the list has {0} places, more than {MOST_PLACES}")]
    TooMany(usize),
    #[error("{0:?} is not name=IP:port in its one form")]
    Form(String),
    #[error("the place {0:?} stands after its own name or a later one")]
    Order(String),
    #[error("{0:?} names an address where no place of this aura stands")]
    Address(String),
}

/// Nagłówek odpowiedzi bramy providera z nazwą jej odmowy (`HeaderGateway` w Go).
pub const REFUSAL_HEADER: &str = "aura-gateway";

/// Odmowa manifestu, którego listy miejsc provider nie przyjmuje, z [`REFUSAL_HEADER`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Provider nie ma na tej aurze żadnego miejsca, do którego otwiera sieć.
    None,
    /// Wpisu manifestu nie ma wśród miejsc, które provider ogłasza.
    Unlisted,
}

impl Refusal {
    /// Nazwa odmowy w nagłówku.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "places_none",
            Self::Unlisted => "places_unlisted",
        }
    }

    /// Odmowa o nazwie `name`.
    pub fn of(name: &str) -> Option<Self> {
        [Self::None, Self::Unlisted]
            .into_iter()
            .find(|refusal| refusal.as_str() == name)
    }
}

impl Places {
    /// Lista z `places` w dowolnej kolejności, co najmniej jednego, na aurze `aura_chain_id`; układa sama.
    ///
    /// # Errors
    ///
    /// [`PlacesError`] z pierwszą regułą, której lista nie spełnia.
    pub fn new(mut places: Vec<PlaceAddress>, aura_chain_id: &str) -> Result<Self, PlacesError> {
        places.sort_by(|a, b| a.name.cmp(&b.name));
        Self::checked(places, aura_chain_id)
    }

    /// Lista z wartości zmiennej albo atrybutu na aurze `aura_chain_id`; tylko jej jedyny zapis.
    ///
    /// # Errors
    ///
    /// Jak w [`Self::new`].
    pub fn decode(text: &str, aura_chain_id: &str) -> Result<Self, PlacesError> {
        if text.is_empty() {
            return Err(PlacesError::Empty);
        }
        if text.len() > MOST_PLACES_BYTES {
            return Err(PlacesError::TooLong(text.len()));
        }
        let places = text
            .split(',')
            .map(|entry| {
                entry
                    .split_once('=')
                    .and_then(|(name, address)| {
                        Some(PlaceAddress {
                            name: name.to_owned(),
                            address: address::socket(address)?,
                        })
                    })
                    .ok_or_else(|| PlacesError::Form(entry.to_owned()))
            })
            .collect::<Result<_, _>>()?;
        Self::checked(places, aura_chain_id)
    }

    /// Jedyny zapis listy.
    pub fn encode(&self) -> String {
        let entries: Vec<_> = self.0.iter().map(ToString::to_string).collect();
        entries.join(",")
    }

    /// Miejsca rosnąco po nazwie.
    pub fn iter(&self) -> impl Iterator<Item = &PlaceAddress> {
        self.0.iter()
    }

    /// Adres miejsca `name`, dokładnie tej nazwy.
    pub fn address(&self, name: &str) -> Option<SocketAddr> {
        self.0
            .iter()
            .find(|place| place.name == name)
            .map(|place| place.address)
    }

    fn checked(places: Vec<PlaceAddress>, aura_chain_id: &str) -> Result<Self, PlacesError> {
        if places.is_empty() {
            return Err(PlacesError::Empty);
        }
        if places.len() > MOST_PLACES {
            return Err(PlacesError::TooMany(places.len()));
        }
        let reach = Reach::of(aura_chain_id);
        for (index, place) in places.iter().enumerate() {
            if !place.is_in_form() {
                return Err(PlacesError::Form(place.to_string()));
            }
            if index > 0 && places[index - 1].name >= place.name {
                return Err(PlacesError::Order(place.name.clone()));
            }
            if !is_of_a_place(place.address.ip(), reach) {
                return Err(PlacesError::Address(place.to_string()));
            }
        }
        Ok(Self(places))
    }
}

impl PlaceAddress {
    /// Czy nazwa jest nazwą miejsca, a zapis adresu czyta się z powrotem jako ten sam adres.
    fn is_in_form(&self) -> bool {
        binding::is_place_name(&self.name)
            && address::socket(&self.address.to_string()) == Some(self.address)
    }
}

/// Wpis listy, `nazwa=IP:port`.
impl std::fmt::Display for PlaceAddress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}={}", self.name, self.address)
    }
}

/// Czy pod `ip` może stać miejsce providera na aurze o zasięgu `reach`: pod każdym adresem publicznym
/// ([`address::public_address`]), a na `aura-localnet` także prywatnym. Nigdy pod adresem metadanych chmury
/// ani pod IPv4 zapisanym w IPv6.
fn is_of_a_place(ip: IpAddr, reach: Reach) -> bool {
    let holds_ipv4 = matches!(ip, IpAddr::V6(v6) if address::is_nat64(v6));
    !holds_ipv4
        && !METADATA.contains(&ip)
        && (address::public_address(ip).is_some() || reach == Reach::Localnet && is_private(ip))
}

/// Czy `ip` jest prywatny: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 albo fc00::/7.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [first, second, ..] = v4.octets();
            v4.is_private() || first == 100 && second & 0b1100_0000 == 64
        }
        IpAddr::V6(v6) => v6.is_unique_local(),
    }
}
