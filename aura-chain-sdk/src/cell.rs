//! Komórka aury od strony tego, kto jej ufa: najem, który wiąże raport ([`lease`]), `report_data`
//! raportu w każdej domenie ([`report_data`]) i sprawdzenie raportu ([`quote`]). Te same reguły
//! liczy aura-cell i pakiet Go `attestation`; wszystkie trzy czytają wektory
//! `aura/attestation/testdata/report-data.json` z niezależnego generatora.

pub mod lease;
pub mod quote;
pub mod report_data;
