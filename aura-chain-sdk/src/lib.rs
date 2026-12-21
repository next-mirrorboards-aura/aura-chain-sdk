//! Reguły aura chaina dla Rust (FW-71): typy katalogu `aura.catalog.v1` i kopii nagłówków
//! Mirrorboards `aura.mirrorlink.v1` z klientami connectrpc, limity katalogu i klient węzła
//! (`chain::Chain` z cechą `rpc`: także konta i transakcje), adres konta aury ([`account`]), nagłówek aury z CometBFT `/commit` ([`header`]), bieżący korzeń mirrorlink
//! z dowodem ([`mirrorlink`]), lekki klient ([`light`]) i wynik transakcji z dowodem ([`outcome`]), a także klasy najmów ([`class`]). Te same reguły ma pakiet Go w tym
//! repozytorium, a obie implementacje czytają wektory z `testdata/`.

pub mod account;
pub mod catalog;
#[cfg(feature = "rpc")]
pub mod chain;
pub mod class;
pub mod header;
pub mod light;
pub mod mirrorlink;
pub mod outcome;
pub mod policy;
pub mod proto;
