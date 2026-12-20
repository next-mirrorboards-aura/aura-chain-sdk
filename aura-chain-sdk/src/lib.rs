//! Reguły aura chaina dla Rust (FW-71): typy katalogu `aura.catalog.v1` i kopii nagłówków
//! Mirrorboards `aura.mirrorlink.v1` z klientami connectrpc, limity katalogu i klient węzła
//! ([`chain::Chain`]), nagłówek aury z CometBFT `/commit` ([`header`]), bieżący korzeń mirrorlink
//! z dowodem ([`mirrorlink`]), a także klasy najmów ([`class`]). Te same reguły ma pakiet Go w tym
//! repozytorium, a obie implementacje czytają wektory z `testdata/`.

pub mod catalog;
pub mod chain;
pub mod class;
pub mod header;
pub mod mirrorlink;
pub mod policy;
pub mod proto;
