//! Magazyn modułu mirrorlink: nazwa i klucz bieżącego korzenia (rekord `CurrentRoot`), które
//! strażnik czyta z dowodem względem nagłówka aury. Ten sam kontrakt ma pakiet Go
//! `aura/mirrorlink/v1` (`keys.go`), a obie strony czytają wektory `testdata/mirrorlink/proofs.json`.

use buffa::Message;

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
