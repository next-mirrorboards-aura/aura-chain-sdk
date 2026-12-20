//! Magazyn modułu polityk: nazwa, klucz głowy wpisu (`PolicyHead`) i klucz jego treści, które
//! strażnik czyta z dowodem względem nagłówka aury (tor oceny). Ten sam kontrakt ma pakiet Go `aura/policy/v1` (`keys.go`),
//! a obie strony czytają wektory `testdata/policy/keys.json`.

use buffa::Message;

pub use crate::proto::aura::policy::v1::PolicyHead;

/// Nazwa magazynu modułu w drzewie magazynów aury.
pub const STORE_KEY: &str = "policy";

/// Przedrostek głów: id (u64 BE) → `PolicyHead` (`collections.Map`).
pub const HEADS_PREFIX: u8 = 1;

/// Przedrostek treści: id (u64 BE) → dokładnie zapisane bajty bieżącej wersji.
pub const CONTENTS_PREFIX: u8 = 2;

/// Surowy klucz treści wpisu `id`: przedrostek i `id` u64 BE; wartość to same bajty treści.
pub fn content_key(id: u64) -> [u8; 9] {
    let mut key = [0; 9];
    key[0] = CONTENTS_PREFIX;
    key[1..].copy_from_slice(&id.to_be_bytes());
    key
}

/// Surowy klucz głowy wpisu `id`: przedrostek i `id` u64 BE, jak klucz `collections.Map`
/// z `Uint64Key`.
pub fn head_key(id: u64) -> [u8; 9] {
    let mut key = [0; 9];
    key[0] = HEADS_PREFIX;
    key[1..].copy_from_slice(&id.to_be_bytes());
    key
}

/// Głowa z bajtów wpisu; `None`, gdy bajty nie są głową.
pub fn decode_head(bytes: &[u8]) -> Option<PolicyHead> {
    PolicyHead::decode_from_slice(bytes).ok()
}
