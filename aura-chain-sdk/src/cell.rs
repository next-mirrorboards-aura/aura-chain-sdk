//! Komórka aury od strony tego, kto jej ufa: najem, który wiąże raport ([`lease`]), `report_data`
//! raportu w każdej domenie ([`report_data`]), sprawdzenie raportu ([`quote`]), skrót jawnej
//! konfiguracji strażnika komórki ([`guard_config`]) i koperta, z której `x` ją składa
//! ([`guard_envelope`]). aura-cell liczy je tymi funkcjami, a te same reguły ma pakiet Go
//! `attestation`; oba SDK czytają wektory
//! `aura/attestation/testdata/report-data.json` z niezależnego generatora.

pub mod guard_config;
pub mod guard_envelope;
pub mod lease;
pub mod quote;
pub mod report_data;
