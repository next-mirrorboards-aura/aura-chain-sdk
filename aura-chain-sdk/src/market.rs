//! Stan rynku najmów aury z dowodem względem zaufanego nagłówka (FW-296): wdrożenie, najem, konto
//! z depozytem, adres i certyfikat providera oraz atrybuty, które poświadczył audytor instalacji
//! (FW-319).
//!
//! Klucze i wpisy są z modułów węzła Akasha w wersjach, z którymi stoi aura. Wektory
//! `testdata/market/vectors.json` zapisuje test Go, a test węzła aury czyta te same wpisy
//! prawdziwymi keeperami.
//!
//! Każda funkcja `proven_*` bierze wpis z zapytania o klucz obok niej na wysokości h−1 i AppHash
//! zaufanego nagłówka h; `None` znaczy, że dowód dowodzi braku wpisu. Liczą skróty dowodu, więc
//! wołający robi to poza wątkami asynchronicznymi.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use buffa::Message;
use mirrorboards_chain_sdk::proof::{self, InvalidProof, Proven};
use mirrorboards_chain_sdk::{address, tx};

use crate::account;
use crate::cell::lease::Lease;
use crate::proto::akash::audit::v1::AuditedAttributesStore;
use crate::proto::akash::base::deposit::v1::Source;
use crate::proto::akash::cert::v1::{Certificate, State as CertificateState};
use crate::proto::akash::deployment::v1::{self as deploymentv1, DeploymentID, deployment};
use crate::proto::akash::escrow::types::v1 as escrowv1;
use crate::proto::akash::market::v1::{self as marketv1, LeaseID, lease};
use crate::proto::akash::provider::v1beta4::Provider;

/// Magazyn wdrożeń.
pub const DEPLOYMENT_STORE: &str = "deployment";
/// Magazyn najmów.
pub const MARKET_STORE: &str = "market";
/// Magazyn kont z depozytami.
pub const ESCROW_STORE: &str = "escrow";
/// Magazyn poświadczeń audytorów.
pub const AUDIT_STORE: &str = "audit";
/// Magazyn providerów.
pub const PROVIDER_STORE: &str = "provider";
/// Magazyn certyfikatów kont.
pub const CERTIFICATE_STORE: &str = "cert";

/// Najdłuższy numer certyfikatu, który przyjmuje łańcuch.
const MOST_SERIAL_BYTES: usize = 40;

/// Części całej monety w kwocie dziesiętnej Cosmos SDK (`LegacyDec`): 10^18.
pub const DECIMAL: u128 = 1_000_000_000_000_000_000;

/// Wpisu rynku nie da się przeczytać z dowodem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MarketError {
    /// Adres nie jest adresem konta aury.
    #[error("the text is not an aura account address")]
    NotAnAddress,
    /// Numer certyfikatu nie jest liczbą od 1 w najkrótszym zapisie.
    #[error("the text is not a serial number of a certificate")]
    NotASerial,
    /// Dowód nie dowodzi wpisu (ani jego braku) względem AppHash.
    #[error(transparent)]
    Proof(#[from] InvalidProof),
    /// Udowodnione bajty nie są wpisem, który da się rozumieć na jeden sposób.
    #[error("a proven entry of the market that does not decode")]
    Undecodable,
    /// Udowodniony wpis mówi o czym innym niż klucz, pod którym leży.
    #[error("a proven entry of the market under the key of another one")]
    AnotherEntry,
}

/// Wdrożenie najemcy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deployment {
    /// Czy wdrożenie trwa; zamknięte nie otwiera się drugi raz.
    pub active: bool,
    /// Skrót manifestu, który provider przyjmie.
    pub manifest_hash: [u8; 32],
}

/// Cena w częściach monety na blok.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Price {
    /// Moneta.
    pub denom: String,
    /// Kwota razy [`DECIMAL`].
    pub amount: u128,
}

/// Stan najmu przy ostatniej transakcji, która go dotyczyła. Łańcuch rozlicza najem dopiero przy
/// takiej transakcji, więc trwający może już nie mieć środków: mówi o tym [`Escrow::pays_at`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    /// Nikt go nie zamknął ani nie wypowiedział.
    Active,
    /// Provider wypowiedział najem i może go zamknąć od czasu bloku `deadline`.
    Reclaiming {
        /// Koniec okresu wypowiedzenia w sekundach Unixa.
        deadline: u64,
    },
    /// Rozliczenie nie znalazło środków.
    InsufficientFunds,
    /// Zamknięty.
    Closed {
        /// Kto go zamknął.
        by: ClosedBy,
    },
}

/// Kto zamknął najem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedBy {
    /// Najemca zamknął najem albo zamknął lub wstrzymał jego grupę.
    Tenant,
    /// Provider.
    Provider,
    /// Nie wiadomo: łańcuch zapisuje ten sam powód, gdy najemca zamyka całe wdrożenie i gdy
    /// provider zamyka najem bez podania powodu.
    Unknown,
}

impl ClosedBy {
    /// Z `LeaseClosedReason` Akasha: 1 to najemca, a 10000–19999 provider, poza 10002
    /// („unspecified”).
    fn of(reason: i32) -> Self {
        match reason {
            1 => Self::Tenant,
            10_002 => Self::Unknown,
            10_000..20_000 => Self::Provider,
            _ => Self::Unknown,
        }
    }
}

/// Najem na rynku.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leased {
    /// Stan.
    pub state: LeaseState,
    /// Cena, na którą zgodziły się obie strony.
    pub price: Price,
}

/// Otwarte konto z depozytem wdrożenia.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Escrow {
    /// Wysokość ostatniego rozliczenia: od niej `funds` maleje o cenę co blok.
    pub settled_at: u64,
    /// Środki po ostatnim rozliczeniu według monet, razy [`DECIMAL`]; dług to 0, tak jak liczy go
    /// łańcuch przy następnej wpłacie.
    pub funds: BTreeMap<String, u128>,
    /// Wpłaty, z których zostały środki, w kolejności łańcucha: zwrot trafia do tych kont.
    pub deposits: Vec<Deposited>,
}

/// Wpłata na konto z depozytem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deposited {
    /// Kto wpłacił: najemca albo ten, kto dał mu przydział.
    pub owner: String,
    /// Czy środki wzięto z przydziału.
    pub granted: bool,
    /// Ile z wpłaty zostało po ostatnim rozliczeniu, razy [`DECIMAL`].
    pub left: Price,
}

impl Escrow {
    /// Wysokość, do której środki starczają co najmniej na jedyny najem wdrożenia w cenie `price`,
    /// gdy nikt konta nie doładuje. Łańcuch obcina należność do całych monet, więc przy cenie
    /// ułamkowej najem może potrwać kilka bloków dłużej.
    pub fn paid_until(&self, price: &Price) -> u64 {
        let funds = self.funds.get(&price.denom).copied().unwrap_or(0);
        // Cena zerowa nie zużywa środków.
        let blocks = funds.checked_div(price.amount).unwrap_or(u128::MAX);
        self.settled_at
            .saturating_add(u64::try_from(blocks).unwrap_or(u64::MAX))
    }

    /// Czy jedyny najem wdrożenia w cenie `price` ma środki na wysokości `height`. Konto otwarte
    /// i najem trwający tego nie mówią: bez transakcji łańcuch nie zauważa, że środki się skończyły.
    pub fn pays_at(&self, price: &Price, height: u64) -> bool {
        self.paid_until(price) >= height
    }
}

/// Klucz wdrożenia `dseq` najemcy `owner` w [`DEPLOYMENT_STORE`].
pub fn deployment_key(owner: &str, dseq: u64) -> Result<Vec<u8>, MarketError> {
    let mut key = vec![0x11, 0x01];
    text(&mut key, tenant(owner)?);
    key.extend(dseq.to_be_bytes());
    Ok(key)
}

/// Klucz najmu `lease` w [`MARKET_STORE`].
pub fn lease_key(lease: &Lease) -> Vec<u8> {
    let mut key = vec![0x13, 0x02];
    text(&mut key, lease.owner());
    key.extend(lease.dseq().to_be_bytes());
    key.extend(lease.gseq().to_be_bytes());
    key.extend(lease.oseq().to_be_bytes());
    text(&mut key, lease.provider());
    // `bseq`: łańcuch przyjmuje tylko 0.
    key.extend(0u32.to_be_bytes());
    key
}

/// Klucz otwartego konta z depozytem wdrożenia `dseq` najemcy `owner` w [`ESCROW_STORE`]. Konto
/// zamknięte albo rozliczone bez środków leży pod innym kluczem.
pub fn escrow_key(owner: &str, dseq: u64) -> Result<Vec<u8>, MarketError> {
    let mut key = vec![0x11, 0x00, 0x01];
    key.extend_from_slice(format!("/deployment/{}/{dseq}", tenant(owner)?).as_bytes());
    Ok(key)
}

/// Klucz providera `provider` w [`PROVIDER_STORE`].
pub fn provider_key(provider: &str) -> Result<Vec<u8>, MarketError> {
    let mut key = vec![0x01];
    account_bytes(&mut key, provider)?;
    Ok(key)
}

/// Klucz atrybutów providera `provider`, które poświadczył `auditor`, w [`AUDIT_STORE`].
pub fn attributes_key(provider: &str, auditor: &str) -> Result<Vec<u8>, MarketError> {
    let mut key = provider_key(provider)?;
    account_bytes(&mut key, auditor)?;
    Ok(key)
}

/// Klucz ważnego certyfikatu `serial` konta `owner` w [`CERTIFICATE_STORE`]; `serial` to bajty
/// liczby od najstarszego, bez zer na początku. Odwołany leży pod innym kluczem.
pub fn certificate_key(owner: &str, serial: &[u8]) -> Result<Vec<u8>, MarketError> {
    let length = u8::try_from(serial.len())
        .ok()
        .filter(|length| usize::from(*length) <= MOST_SERIAL_BYTES)
        .filter(|_| serial.first().is_some_and(|first| *first != 0))
        .ok_or(MarketError::NotASerial)?;
    let mut key = vec![0x11, 0x01];
    account_bytes(&mut key, owner)?;
    key.push(length);
    key.extend_from_slice(serial);
    Ok(key)
}

/// Wdrożenie z klucza [`deployment_key`].
pub fn proven_deployment(
    app_hash: &[u8],
    owner: &str,
    dseq: u64,
    proven: &Proven,
) -> Result<Option<Deployment>, MarketError> {
    let key = deployment_key(owner, dseq)?;
    let Some(stored) = entry::<deploymentv1::Deployment>(app_hash, DEPLOYMENT_STORE, &key, proven)?
    else {
        return Ok(None);
    };
    let id = DeploymentID {
        owner: owner.to_owned(),
        dseq,
        ..Default::default()
    };
    if stored.id.as_option() != Some(&id) {
        return Err(MarketError::AnotherEntry);
    }
    let active = match stored.state.as_known() {
        Some(deployment::State::active) => true,
        Some(deployment::State::closed) => false,
        _ => return Err(MarketError::Undecodable),
    };
    Ok(Some(Deployment {
        active,
        manifest_hash: stored
            .hash
            .as_slice()
            .try_into()
            .map_err(|_| MarketError::Undecodable)?,
    }))
}

/// Najem z klucza [`lease_key`].
pub fn proven_lease(
    app_hash: &[u8],
    lease: &Lease,
    proven: &Proven,
) -> Result<Option<Leased>, MarketError> {
    let key = lease_key(lease);
    let Some(stored) = entry::<marketv1::Lease>(app_hash, MARKET_STORE, &key, proven)? else {
        return Ok(None);
    };
    let id = LeaseID {
        owner: lease.owner().to_owned(),
        dseq: lease.dseq(),
        gseq: lease.gseq(),
        oseq: lease.oseq(),
        provider: lease.provider().to_owned(),
        ..Default::default()
    };
    if stored.id.as_option() != Some(&id) {
        return Err(MarketError::AnotherEntry);
    }
    let state = match stored.state.as_known() {
        Some(lease::State::active) => LeaseState::Active,
        Some(lease::State::reclaiming) => LeaseState::Reclaiming {
            deadline: stored
                .reclamation
                .as_option()
                .and_then(|reclamation| u64::try_from(reclamation.deadline).ok())
                .filter(|deadline| *deadline != 0)
                .ok_or(MarketError::Undecodable)?,
        },
        Some(lease::State::insufficient_funds) => LeaseState::InsufficientFunds,
        Some(lease::State::closed) => LeaseState::Closed {
            by: ClosedBy::of(stored.reason.to_i32()),
        },
        _ => return Err(MarketError::Undecodable),
    };
    let price = stored.price.as_option().ok_or(MarketError::Undecodable)?;
    Ok(Some(Leased {
        state,
        price: Price {
            denom: denom(&price.denom)?,
            amount: decimal(&price.amount)?,
        },
    }))
}

/// Otwarte konto z klucza [`escrow_key`]; `None`, gdy konta nie było, jest zamknięte albo łańcuch
/// rozliczył je bez środków. Czy otwarte konto jeszcze płaci, mówi [`Escrow::pays_at`].
pub fn proven_escrow(
    app_hash: &[u8],
    owner: &str,
    dseq: u64,
    proven: &Proven,
) -> Result<Option<Escrow>, MarketError> {
    let key = escrow_key(owner, dseq)?;
    let Some(stored) = entry::<escrowv1::AccountState>(app_hash, ESCROW_STORE, &key, proven)?
    else {
        return Ok(None);
    };
    if stored.owner != owner || stored.state.as_known() != Some(escrowv1::State::open) {
        return Err(MarketError::AnotherEntry);
    }
    let mut funds = BTreeMap::new();
    for balance in &stored.funds {
        // Dług zostaje na otwartym koncie, gdy najem opłaciła jeszcze inna moneta.
        let amount = match balance.amount.strip_prefix('-') {
            Some(debt) => decimal(debt).map(|_| 0)?,
            None => decimal(&balance.amount)?,
        };
        if funds.insert(denom(&balance.denom)?, amount).is_some() {
            return Err(MarketError::Undecodable);
        }
    }
    let deposits = stored
        .deposits
        .iter()
        .map(|deposit| {
            let left = deposit
                .balance
                .as_option()
                .ok_or(MarketError::Undecodable)?;
            Ok(Deposited {
                owner: deposit.owner.clone(),
                granted: match deposit.source.as_known() {
                    Some(Source::grant) => true,
                    Some(Source::balance) => false,
                    _ => return Err(MarketError::Undecodable),
                },
                left: Price {
                    denom: denom(&left.denom)?,
                    amount: decimal(&left.amount)?,
                },
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(Some(Escrow {
        settled_at: u64::try_from(stored.settled_at).map_err(|_| MarketError::Undecodable)?,
        funds,
        deposits,
    }))
}

/// Adres (`host_uri`) providera z klucza [`provider_key`], tak jak podał go provider.
pub fn proven_host(
    app_hash: &[u8],
    provider: &str,
    proven: &Proven,
) -> Result<Option<String>, MarketError> {
    let key = provider_key(provider)?;
    let Some(stored) = entry::<Provider>(app_hash, PROVIDER_STORE, &key, proven)? else {
        return Ok(None);
    };
    if stored.owner != provider {
        return Err(MarketError::AnotherEntry);
    }
    Ok(Some(stored.host_uri))
}

/// Certyfikat (DER) z klucza [`certificate_key`], którego konto nie odwołało. Terminu ważności
/// i nazw w nim łańcuch nie pilnuje.
pub fn proven_certificate(
    app_hash: &[u8],
    owner: &str,
    serial: &[u8],
    proven: &Proven,
) -> Result<Option<Vec<u8>>, MarketError> {
    let key = certificate_key(owner, serial)?;
    let Some(stored) = entry::<Certificate>(app_hash, CERTIFICATE_STORE, &key, proven)? else {
        return Ok(None);
    };
    if stored.state.as_known() != Some(CertificateState::valid) {
        return Err(MarketError::AnotherEntry);
    }
    pem(&stored.cert).map(Some).ok_or(MarketError::Undecodable)
}

/// Atrybuty providera `provider`, które poświadczył `auditor`, z klucza [`attributes_key`]. To
/// wpis audytora, nie to, co provider mówi o sobie.
///
/// Węzeł zapisuje poświadczenia bez sprawdzania, także puste i z powtórzonym kluczem. Takie
/// poświadczenie jest tu błędem, a puste obok pytanego klucza psuje dowód braku, więc
/// [`MarketError::Proof`] nie znaczy tu, że węzeł kłamie. Provider bez poświadczenia nigdy nie
/// wychodzi na poświadczonego.
pub fn proven_attributes(
    app_hash: &[u8],
    provider: &str,
    auditor: &str,
    proven: &Proven,
) -> Result<Option<BTreeMap<String, String>>, MarketError> {
    let key = attributes_key(provider, auditor)?;
    let Some(stored) = entry::<AuditedAttributesStore>(app_hash, AUDIT_STORE, &key, proven)? else {
        return Ok(None);
    };
    let mut attributes = BTreeMap::new();
    for attribute in stored.attributes {
        // Dwie wartości jednego klucza nie mówią, którą poświadczył audytor.
        if attributes.insert(attribute.key, attribute.value).is_some() {
            return Err(MarketError::Undecodable);
        }
    }
    Ok(Some(attributes))
}

/// Wpis `key` magazynu `store`: jego wartość albo udowodniony brak.
fn entry<M: Message>(
    app_hash: &[u8],
    store: &str,
    key: &[u8],
    proven: &Proven,
) -> Result<Option<M>, MarketError> {
    if proven.value.is_empty() {
        proof::verify_non_membership(app_hash, store, &proven.ops, key)?;
        return Ok(None);
    }
    proof::verify_membership(app_hash, store, &proven.ops, key, &proven.value)?;
    M::decode_from_slice(&proven.value)
        .map(Some)
        .map_err(|_| MarketError::Undecodable)
}

/// Tekst w kluczu złożonym (`collections.StringKey` przed następną częścią): bajty i zero.
fn text(key: &mut Vec<u8>, part: &str) {
    key.extend_from_slice(part.as_bytes());
    key.push(0);
}

/// Adres najemcy w kluczu, w którym leży tekst: literówka dałaby udowodniony brak wpisu.
fn tenant(owner: &str) -> Result<&str, MarketError> {
    if account::is_address(owner) {
        Ok(owner)
    } else {
        Err(MarketError::NotAnAddress)
    }
}

/// Bajty konta w kluczu, po bajcie długości (`address.LengthPrefix`).
fn account_bytes(key: &mut Vec<u8>, text: &str) -> Result<(), MarketError> {
    let bytes =
        address::account_bytes_with(account::PREFIX, text).ok_or(MarketError::NotAnAddress)?;
    key.push(20);
    key.extend_from_slice(&bytes);
    Ok(())
}

fn denom(text: &str) -> Result<String, MarketError> {
    if tx::is_denom(text) {
        Ok(text.to_owned())
    } else {
        Err(MarketError::Undecodable)
    }
}

/// Bajty jedynego certyfikatu z tekstu PEM bez nagłówków.
fn pem(text: &[u8]) -> Option<Vec<u8>> {
    let body = std::str::from_utf8(text)
        .ok()?
        .trim_ascii()
        .strip_prefix("-----BEGIN CERTIFICATE-----")?
        .strip_suffix("-----END CERTIFICATE-----")?
        .replace(['\r', '\n'], "");
    STANDARD.decode(body).ok().filter(|der| !der.is_empty())
}

/// Nieujemna kwota `LegacyDec` w proto: liczba całkowita razy [`DECIMAL`], bez przecinka.
fn decimal(text: &str) -> Result<u128, MarketError> {
    if text == "0" {
        return Ok(0);
    }
    tx::amount(text).ok_or(MarketError::Undecodable)
}
