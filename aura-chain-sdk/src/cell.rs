//! Komórka aury od strony tego, kto jej ufa: najem, który wiąże raport ([`lease`]), `report_data`
//! raportu w każdej domenie ([`report_data`]), sprawdzenie raportu ([`quote`]), skrót jawnej
//! konfiguracji strażnika komórki ([`guard_config`]), koperta, z której `x` ją składa
//! ([`guard_envelope`]), listy połączeń ([`connections`]) i miejsc ([`places`]) łącznika oraz host, pod
//! którym komórka odpowiada na wejściu providera ([`ingress`]).
//! aura-cell liczy raport i konfigurację tymi funkcjami, a te same reguły ma pakiet Go
//! `attestation`; oba SDK czytają wektory
//! `aura/attestation/testdata/report-data.json` z niezależnego generatora.

pub mod connections;
#[cfg(feature = "secrets")]
pub mod connector;
pub mod guard_config;
pub mod guard_envelope;
pub mod ingress;
pub mod lease;
pub mod places;
pub mod quote;
pub mod report_data;
