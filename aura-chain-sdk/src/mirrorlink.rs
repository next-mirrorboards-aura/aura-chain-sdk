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

/// Największe przesunięcie czasu nagłówka w przyszłość według zegara czytelnika: `max_clock_drift`
/// klienta Mirrorboards w aurze (`MaxClockDrift` w Go; wektor `readers.json` pilnuje równości).
pub const MAX_CLOCK_DRIFT: std::time::Duration = std::time::Duration::from_secs(20);

/// Nagłówek, od którego czytelnik liczy wiek bieżącego korzenia.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aged<'a> {
    /// Łańcuch nagłówka, do opisu odmowy.
    pub chain: &'a str,
    /// Wysokość nagłówka.
    pub height: u64,
    /// Czas nagłówka w nanosekundach od epoki Unix.
    pub time: i128,
}

/// Bieżący korzeń nie jest świeży według zegara czytelnika.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Stale {
    /// Nagłówek dalej w przyszłości niż [`MAX_CLOCK_DRIFT`].
    #[error("the {chain} header {height} is from the future by the local clock")]
    Future {
        /// Łańcuch nagłówka.
        chain: String,
        /// Wysokość nagłówka.
        height: u64,
    },
    /// Nagłówek starszy niż limit wieku.
    #[error("the {chain} header {height} is older than the age limit by the local clock")]
    Old {
        /// Łańcuch nagłówka.
        chain: String,
        /// Wysokość nagłówka.
        height: u64,
    },
}

/// Koniec życia korzenia w nanosekundach od epoki: najwcześniejszy `czas nagłówka +
/// max_age_seconds` z `headers` (FW-11; KP3: nagłówek aury i nagłówek Mirrorboards), o ile żaden
/// nagłówek nie jest starszy niż limit ani dalej w przyszłości niż [`MAX_CLOCK_DRIFT`] według
/// chwili `now` zegara czytelnika. Nagłówek na samej granicy przechodzi.
pub fn expires(now: i128, max_age_seconds: u64, headers: &[Aged<'_>]) -> Result<i128, Stale> {
    let limit = i128::from(max_age_seconds) * 1_000_000_000;
    let drift = i128::try_from(MAX_CLOCK_DRIFT.as_nanos()).expect("the drift fits");
    let mut expires = i128::MAX;
    for header in headers {
        let (chain, height) = (header.chain.to_owned(), header.height);
        if header.time > now + drift {
            return Err(Stale::Future { chain, height });
        }
        if now - header.time > limit {
            return Err(Stale::Old { chain, height });
        }
        expires = expires.min(header.time + limit);
    }

    Ok(expires)
}
