//! Konto aury: adres klucza, z którego idą transakcje aury (rola „aura account” skarbca),
//! bech32 z przedrostkiem `akash` nad RIPEMD-160(SHA-256(klucz)), jak `sdk.AccAddress` węzła aury,
//! oraz numer i sekwencja konta z dowodem względem zaufanego nagłówka ([`proven`], FW-296).

use buffa::Message;
use buffa_types::google::protobuf::Any;
use mirrorboards_chain_sdk::address;
use mirrorboards_chain_sdk::proof::{self, InvalidProof, Proven};
use mirrorboards_chain_sdk::proto::cosmos::auth::v1beta1::BaseAccount;

pub use mirrorboards_chain_sdk::address::NotAKey;

/// Przedrostek adresów kont aury (węzeł aury to fork Akasha).
pub const PREFIX: &str = "akash";

/// Adres konta aury skompresowanego klucza publicznego secp256k1 (33 bajty).
pub fn of_key(public_key: &[u8]) -> Result<String, NotAKey> {
    address::of_key_with(PREFIX, public_key)
}

/// Czy `text` to adres konta aury w zapisie, który tworzy [`of_key`].
pub fn is_address(text: &str) -> bool {
    address::is_account_with(PREFIX, text)
}

/// Magazyn modułu auth w drzewie magazynów aury (`authtypes.StoreKey`).
pub const STORE_KEY: &str = "acc";

/// Przedrostek kolekcji kont modułu auth (`authtypes.AddressStoreKeyPrefix`): klucz konta to
/// przedrostek i 20 bajtów adresu (`collections.Map` z `sdk.AccAddressKey`). Ten sam kontrakt
/// zapisują wektory `testdata/light/account.json`.
pub const ACCOUNTS_PREFIX: u8 = 1;

/// Typ konta osoby w `Any` wpisu konta; innych kont (modułu, z harmonogramem) `x` nie używa.
pub const BASE_ACCOUNT: &str = "/cosmos.auth.v1beta1.BaseAccount";

/// Numer i sekwencja konta aury z dowodem względem zaufanego nagłówka (FW-296).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Account {
    /// Numer konta.
    pub number: u64,
    /// Sekwencja konta: liczba transakcji, które konto podpisało i które weszły.
    pub sequence: u64,
}

/// Konta nie da się przeczytać z dowodem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AccountError {
    /// Adres nie jest adresem konta aury w zapisie [`of_key`].
    #[error("the text is not an aura account address")]
    NotAnAddress,
    /// Dowód nie dowodzi wpisu (ani jego braku) względem AppHash.
    #[error(transparent)]
    Proof(#[from] InvalidProof),
    /// Udowodnione bajty nie są kontem.
    #[error("a proven account that does not decode")]
    Undecodable,
    /// Udowodnione konto nie jest kontem osoby ([`BASE_ACCOUNT`]).
    #[error("a proven account of another kind than a base account")]
    Kind,
    /// Udowodnione konto ma inny adres niż ten, pod którego kluczem leży.
    #[error("a proven account with another address than its key")]
    Address,
}

/// Surowy klucz konta `address` w magazynie [`STORE_KEY`].
pub fn key(address: &str) -> Result<[u8; 21], AccountError> {
    let bytes = address::account_bytes_with(PREFIX, address).ok_or(AccountError::NotAnAddress)?;
    let mut key = [0; 21];
    key[0] = ACCOUNTS_PREFIX;
    key[1..].copy_from_slice(&bytes);
    Ok(key)
}

/// Konto `address` z wpisu `proven` (zapytanie o [`key`] magazynu [`STORE_KEY`] na wysokości
/// h−1), sprawdzone AppHashem `app_hash` zaufanego nagłówka h: `None`, gdy dowód dowodzi, że
/// konta nie ma. Liczy skróty dowodu: wołający spoza wątków asynchronicznych.
pub fn proven(
    app_hash: &[u8],
    address: &str,
    proven: &Proven,
) -> Result<Option<Account>, AccountError> {
    let key = key(address)?;
    if proven.value.is_empty() {
        proof::verify_non_membership(app_hash, STORE_KEY, &proven.ops, &key)?;
        return Ok(None);
    }
    proof::verify_membership(app_hash, STORE_KEY, &proven.ops, &key, &proven.value)?;
    let any = Any::decode_from_slice(&proven.value).map_err(|_| AccountError::Undecodable)?;
    if any.type_url != BASE_ACCOUNT {
        return Err(AccountError::Kind);
    }
    let account =
        BaseAccount::decode_from_slice(&any.value).map_err(|_| AccountError::Undecodable)?;
    if account.address != address {
        return Err(AccountError::Address);
    }
    Ok(Some(Account {
        number: account.account_number,
        sequence: account.sequence,
    }))
}
