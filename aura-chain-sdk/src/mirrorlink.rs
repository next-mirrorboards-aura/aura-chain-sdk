//! Magazyn modułu mirrorlink: nazwa i klucz bieżącego korzenia (rekord `CurrentRoot`), które
//! strażnik czyta z dowodem względem nagłówka aury. Ten sam kontrakt ma pakiet Go
//! `aura/mirrorlink/v1` (`keys.go`), a obie strony czytają wektory `testdata/mirrorlink/proofs.json`.

use buffa::Message;
use mirrorboards_chain_sdk::chain::Proven;
use mirrorboards_chain_sdk::proof::{self, InvalidProof};

use crate::proto::aura::mirrorlink::v1::CurrentRoot;

/// Nazwa magazynu modułu w drzewie magazynów aury.
pub const STORE_KEY: &str = "mirrorlink";

/// Przedrostek bieżącego korzenia (`collections.Item`).
pub const CURRENT_ROOT_PREFIX: u8 = 2;

/// Surowy klucz bieżącego korzenia w magazynie modułu: sam przedrostek, jak klucz
/// `collections.Item`.
pub fn current_root_key() -> [u8; 1] {
    [CURRENT_ROOT_PREFIX]
}

/// Rekord bieżącego korzenia z bajtów wpisu; `None`, gdy bajty nie są rekordem.
pub fn decode_current_root(bytes: &[u8]) -> Option<CurrentRoot> {
    CurrentRoot::decode_from_slice(bytes).ok()
}

/// Bieżącego korzenia nie da się przeczytać z wpisu z dowodem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CurrentRootError {
    /// Dowód nie dowodzi wpisu (ani jego braku) względem AppHash.
    #[error(transparent)]
    Proof(#[from] InvalidProof),
    /// Udowodnione bajty nie są rekordem.
    #[error("a proven current root that does not decode")]
    Undecodable,
}

/// Bieżący korzeń z wpisu `proven` (zapytanie o [`current_root_key`] magazynu [`STORE_KEY`] na
/// wysokości L−1), sprawdzony AppHashem `app_hash` nagłówka L: `None`, gdy dowód dowodzi braku
/// rekordu (klient nie jest aktywny). Liczy skróty dowodu: wołający spoza wątków asynchronicznych.
pub fn current_root(
    app_hash: &[u8],
    proven: &Proven,
) -> Result<Option<CurrentRoot>, CurrentRootError> {
    let key = current_root_key();
    if proven.value.is_empty() {
        proof::verify_non_membership(app_hash, STORE_KEY, &proven.ops, &key)?;
        return Ok(None);
    }

    proof::verify_membership(app_hash, STORE_KEY, &proven.ops, &key, &proven.value)?;
    decode_current_root(&proven.value)
        .map(Some)
        .ok_or(CurrentRootError::Undecodable)
}
