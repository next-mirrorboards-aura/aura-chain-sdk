//! `report_data` raportu komórki (FW-279, FW-304). Każda domena ma własny znacznik i najem
//! komórki, więc raport jednej domeny ani jednego najmu nigdy nie przejdzie za raport innej:
//!
//! - [`nonce_data`]: SHA-512(`aura-cell/v1/nonce` ‖ najem ‖ nonce);
//! - [`tls_data`]: SHA-512(`aura-cell/v1/tls` ‖ najem ‖ SubjectPublicKeyInfo P-384 w DER ‖ nonce);
//! - [`secrets_data`]: SHA-512(`aura-cell/v1/secrets` ‖ najem ‖ u8 len(usługa) ‖ usługa ‖
//!   u64be zestaw ‖ klucz HPKE ‖ nonce).
//!
//! Najem i usługa niosą własne długości, a reszta ma stałe, więc każde złożenie jest
//! jednoznaczne.

use mirrorboards_chain_sdk::envelope::Suite;
use mirrorboards_chain_sdk::names;
use sha2::{Digest, Sha512};
use thiserror::Error;

use super::lease::Lease;

/// Znacznik `report_data` raportu bez wiązania z kluczem (FW-279).
pub const NONCE_TAG: &[u8] = b"aura-cell/v1/nonce";

/// Znacznik `report_data` raportu związanego z kluczem TLS komórki (FW-279).
pub const TLS_TAG: &[u8] = b"aura-cell/v1/tls";

/// Znacznik `report_data` raportu związanego z kluczem HPKE, którym komórka przyjmuje sekrety
/// usługi (FW-304).
pub const SECRETS_TAG: &[u8] = b"aura-cell/v1/secrets";

/// Bajty SubjectPublicKeyInfo klucza P-384 w DER, klucza TLS komórki.
pub const SPKI_BYTES: usize = 120;

/// Bajty klucza publicznego HPKE zestawu 1 (X25519).
pub const HPKE_KEY_BYTES: usize = 32;

/// Napis, który nie jest nazwą usługi łańcucha Mirrorboards (FW-101).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0:?} is not the name of a service")]
pub struct ServiceError(String);

/// Usługa komórki: nazwa łańcucha Mirrorboards (FW-101), np. `mania/echo`, najwyżej 65 bajtów.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service(String);

impl Service {
    /// Usługa o nazwie `name` albo [`ServiceError`], gdy to nie jest nazwa.
    pub fn parse(name: &str) -> Result<Self, ServiceError> {
        match names::split(name) {
            Some(_) => Ok(Self(name.to_owned())),
            None => Err(ServiceError(name.to_owned())),
        }
    }

    /// Nazwa usługi.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `report_data` raportu komórki najmu `lease` bez wiązania z kluczem: SHA-512([`NONCE_TAG`] ‖
/// najem ‖ `nonce`).
pub fn nonce_data(lease: &Lease, nonce: &[u8; 64]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(NONCE_TAG);
    hash.update(lease.encode());
    hash.update(nonce);

    hash.finalize().into()
}

/// `report_data` raportu komórki najmu `lease` związanego z jej kluczem TLS `spki`:
/// SHA-512([`TLS_TAG`] ‖ najem ‖ `spki` ‖ `nonce`).
pub fn tls_data(lease: &Lease, spki: &[u8; SPKI_BYTES], nonce: &[u8; 64]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(TLS_TAG);
    hash.update(lease.encode());
    hash.update(spki);
    hash.update(nonce);

    hash.finalize().into()
}

/// `report_data` raportu komórki najmu `lease`, która przyjmuje sekrety usługi `service` kluczem
/// HPKE `hpke_key` zestawu `suite` (FW-209): SHA-512([`SECRETS_TAG`] ‖ najem ‖ u8 len(service) ‖
/// service ‖ u64be numer zestawu ‖ `hpke_key` ‖ `nonce`).
pub fn secrets_data(
    lease: &Lease,
    service: &Service,
    suite: Suite,
    hpke_key: &[u8; HPKE_KEY_BYTES],
    nonce: &[u8; 64],
) -> [u8; 64] {
    let name = service.as_str().as_bytes();
    let length = u8::try_from(name.len()).expect("a name of at most 65 bytes");

    let mut hash = Sha512::new();
    hash.update(SECRETS_TAG);
    hash.update(lease.encode());
    hash.update([length]);
    hash.update(name);
    hash.update(suite.number().to_be_bytes());
    hash.update(hpke_key);
    hash.update(nonce);

    hash.finalize().into()
}
