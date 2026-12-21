//! Reguły aura chaina dla Rust (FW-71): typy katalogu `aura.catalog.v1` i kopii nagłówków
//! Mirrorboards `aura.mirrorlink.v1` z klientami connectrpc, limity katalogu i klient węzła
//! (`chain::Chain` z cechą `rpc`: także konta i transakcje), adres konta aury ([`account`]), nagłówek aury z CometBFT `/commit` ([`header`]), bieżący korzeń mirrorlink
//! z dowodem ([`mirrorlink`]), lekki klient ([`light`]) z dostawcą bloków z CometBFT RPC
//! ([`comet`]), wynik transakcji z dowodem ([`outcome`]), klasy najmów ([`class`]), opłatę
//! transakcji z ceny gazu ([`fee`]) i jedyny kształt grantu opłat, który podpisuje skarbiec
//! ([`grant`]). Te same reguły ma pakiet Go w tym repozytorium (opłatę sprawdza tylko na wektorach,
//! grantu nie ma), a obie implementacje czytają wektory z `testdata/`.

pub mod account;
pub mod catalog;
#[cfg(feature = "rpc")]
pub mod chain;
pub mod class;
pub mod comet;
pub mod fee;
pub mod grant;
pub mod header;
pub mod light;
pub mod mirrorlink;
pub mod outcome;
pub mod policy;
pub mod proto;
