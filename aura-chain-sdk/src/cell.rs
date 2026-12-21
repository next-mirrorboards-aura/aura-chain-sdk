//! Komórka aury od strony tego, kto jej ufa: najem, który wiąże raport ([`lease`]), `report_data`
//! raportu w każdej domenie ([`report_data`]), sprawdzenie raportu ([`quote`]) i skrót jawnej
//! konfiguracji strażnika komórki ([`guard_config`]). Te same reguły
//! liczy aura-cell i pakiet Go `attestation`; wszystkie trzy czytają wektory
//! `aura/attestation/testdata/report-data.json` z niezależnego generatora.

pub mod guard_config;
pub mod lease;
pub mod quote;
pub mod report_data;
