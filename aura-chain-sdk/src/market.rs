//! Stan rynku najmów aury z dowodem względem zaufanego nagłówka (FW-296): wdrożenie, najem, konto
//! z depozytem, adres providera i atrybuty, które poświadczył audytor instalacji (FW-319).
//!
//! Klucze i wpisy są z modułów węzła Akasha w wersjach, z którymi stoi aura. Wektory
//! `testdata/market/vectors.json` zapisuje test Go, a test węzła aury czyta te same wpisy
//! prawdziwymi keeperami.
//!
//! Każda funkcja `proven_*` bierze wpis z zapytania o klucz obok niej na wysokości h−1 i AppHash
//! zaufanego nagłówka h; `None` znaczy, że dowód dowodzi braku wpisu. Liczą skróty dowodu, więc
//! wołający robi to poza wątkami asynchronicznymi.

use std::collections::BTreeMap;

use buffa::Message;
use mirrorboards_chain_sdk::proof::{self, InvalidProof, Proven};
use mirrorboards_chain_sdk::{address, tx};

use crate::account;
use crate::cell::lease::Lease;
use crate::proto::akash::audit::v1::AuditedAttributesStore;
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

/// Części całej monety w kwocie dziesiętnej Cosmos SDK (`LegacyDec`): 10^18.
pub const DECIMAL: u128 = 1_000_000_000_000_000_000;

/// Wpisu rynku nie da się przeczytać z dowodem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MarketError {
    /// Adres nie jest adresem konta aury.
    #[error("the text is not an aura account address")]
    NotAnAddress,
    /// Dowód nie dowodzi wpisu (ani jego braku) względem AppHash.
    #[error(transparent)]
    Proof(#[from] InvalidProof),
    /// Udowodnione bajty nie są wpisem, jaki zapisuje łańcuch.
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

/// Stan najmu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    /// Trwa.
    Active,
    /// Provider zapowiedział koniec; do końca okresu wypowiedzenia najem jeszcze trwa.
    Reclaiming,
    /// Skończył się depozyt.
    InsufficientFunds,
    /// Zamknięty.
    Closed,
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
    /// Środki po ostatnim rozliczeniu według monet, razy [`DECIMAL`].
    pub funds: BTreeMap<String, u128>,
}

impl Escrow {
    /// Ostatnia wysokość, do której środki starczają na najem w cenie `price`, gdy nikt konta nie
    /// doładuje.
    pub fn paid_until(&self, price: &Price) -> u64 {
        let funds = self.funds.get(&price.denom).copied().unwrap_or(0);
        // Cena zerowa nie zużywa środków.
        let blocks = funds.checked_div(price.amount).unwrap_or(u128::MAX);
        self.settled_at
            .saturating_add(u64::try_from(blocks).unwrap_or(u64::MAX))
    }
}

/// Klucz wdrożenia `dseq` najemcy `owner` w [`DEPLOYMENT_STORE`].
pub fn deployment_key(owner: &str, dseq: u64) -> Vec<u8> {
    let mut key = vec![0x11, 0x01];
    text(&mut key, owner);
    key.extend(dseq.to_be_bytes());
    key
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
/// zamknięte albo bez środków leży pod innym kluczem.
pub fn escrow_key(owner: &str, dseq: u64) -> Vec<u8> {
    let mut key = vec![0x11, 0x00, 0x01];
    key.extend_from_slice(format!("/deployment/{owner}/{dseq}").as_bytes());
    key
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

/// Wdrożenie z klucza [`deployment_key`].
pub fn proven_deployment(
    app_hash: &[u8],
    owner: &str,
    dseq: u64,
    proven: &Proven,
) -> Result<Option<Deployment>, MarketError> {
    let key = deployment_key(owner, dseq);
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
        Some(lease::State::reclaiming) => LeaseState::Reclaiming,
        Some(lease::State::insufficient_funds) => LeaseState::InsufficientFunds,
        Some(lease::State::closed) => LeaseState::Closed,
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

/// Otwarte konto z klucza [`escrow_key`]; `None` także wtedy, gdy konto jest zamknięte albo bez
/// środków.
pub fn proven_escrow(
    app_hash: &[u8],
    owner: &str,
    dseq: u64,
    proven: &Proven,
) -> Result<Option<Escrow>, MarketError> {
    let key = escrow_key(owner, dseq);
    let Some(stored) = entry::<escrowv1::AccountState>(app_hash, ESCROW_STORE, &key, proven)?
    else {
        return Ok(None);
    };
    if stored.owner != owner || stored.state.as_known() != Some(escrowv1::State::open) {
        return Err(MarketError::AnotherEntry);
    }
    let mut funds = BTreeMap::new();
    for balance in &stored.funds {
        let amount = decimal(&balance.amount)?;
        if funds.insert(denom(&balance.denom)?, amount).is_some() {
            return Err(MarketError::Undecodable);
        }
    }
    Ok(Some(Escrow {
        settled_at: u64::try_from(stored.settled_at).map_err(|_| MarketError::Undecodable)?,
        funds,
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

/// Atrybuty providera `provider`, które poświadczył `auditor`, z klucza [`attributes_key`]. To
/// wpis audytora, nie to, co provider mówi o sobie.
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

/// Kwota `LegacyDec` w proto: liczba całkowita razy [`DECIMAL`], bez przecinka. Ujemnej otwarte
/// konto i cena nie mają.
fn decimal(text: &str) -> Result<u128, MarketError> {
    if text == "0" {
        return Ok(0);
    }
    tx::amount(text).ok_or(MarketError::Undecodable)
}
