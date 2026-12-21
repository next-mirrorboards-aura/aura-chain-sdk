//! Sprawdzenie raportu komórki: jedyne miejsce, w którym klient komórki w Rust bierze raport za
//! dowód. Wołający liczy sam oczekiwane `report_data` ([`super::report_data`]) z tego, o co pytał
//! (najem z łańcucha albo z własnego żądania, własny nonce), nigdy z odpowiedzi.
//!
//! - `dev` (komórka poufna localnetu, `--tee-dev-platform` providera) przechodzi tylko na łańcuchu
//!   localnetu ([`LOCALNET_CHAIN_ID`]) i tylko dla najmu z TEE w zamówieniu: [`DEV_MAGIC`]
//!   i `report_data`, bez łańcucha certyfikatów, danych pomocniczych i wiązania TLS.
//! - `none` (komórka zwykła, FW-307) przechodzi tylko dla najmu bez TEE w zamówieniu: [`NONE_MAGIC`]
//!   i `report_data`, bez niczego więcej. Nie dowodzi niczego ponad słowo providera, któremu
//!   zwykła komórka i tak ufa; najem z TEE nigdy nie zejdzie do `none`.
//! - `snp` i `tdx` odmawia, dopóki nie sprawdza łańcuchów certyfikatów platform (AMD, Intel)
//!   i initdata poda (jak pakiet Go `attestation`): raportu, którego nie umie sprawdzić, nie
//!   bierze.
//! - Każdej innej platformy nie zna.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use thiserror::Error;

/// Identyfikator łańcucha aury localnetu (axmx): jedyny, na którym przechodzi raport `dev`.
pub const LOCALNET_CHAIN_ID: &str = "aura-localnet";

/// Początek raportu `dev`; po nim 64 bajty `report_data`.
pub const DEV_MAGIC: [u8; 4] = *b"DEV\0";

/// Początek raportu `none`; po nim 64 bajty `report_data`.
pub const NONE_MAGIC: [u8; 4] = *b"NONE";

/// Raport komórki, jak go daje `POST /quote` aura-cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote {
    /// Raport w base64.
    pub report: String,
    pub cert_chain: String,
    pub tee_platform: String,
    pub auxblob: String,
    pub tls_bound: bool,
}

/// Izolacja najmu według jego zamówienia na łańcuchu: z TEE albo zwykła.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    Tee,
    Plain,
}

/// Powód odmowy raportu.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum QuoteError {
    #[error("the platform {0} is not verified yet")]
    Unsupported(String),
    #[error("unknown platform {0:?}")]
    UnknownPlatform(String),
    #[error("a dev quote is taken only on the localnet chain, not on {0:?}")]
    DevOffLocalnet(String),
    #[error("a quote of platform {platform} for a lease of isolation {isolation:?}")]
    Isolation {
        platform: String,
        isolation: Isolation,
    },
    #[error("malformed quote: {0}")]
    Malformed(&'static str),
    #[error("the report is not for what was asked")]
    ReportData,
}

/// Bierze `quote` za dowód komórki najmu o izolacji `isolation` z `report_data` równym `want`,
/// na łańcuchu `chain_id`, albo mówi, dlaczego nie. `chain_id` to łańcuch, który podaje węzeł
/// wołającego, sprawdzony jako ten, którego wołający oczekuje; `isolation` to zamówienie najmu
/// z łańcucha.
pub fn verify(
    quote: &Quote,
    chain_id: &str,
    isolation: Isolation,
    want: &[u8; 64],
) -> Result<(), QuoteError> {
    let magic = match quote.tee_platform.as_str() {
        "dev" => {
            if chain_id != LOCALNET_CHAIN_ID {
                return Err(QuoteError::DevOffLocalnet(chain_id.to_owned()));
            }
            expect(quote, isolation, Isolation::Tee)?;
            DEV_MAGIC
        }
        "none" => {
            expect(quote, isolation, Isolation::Plain)?;
            NONE_MAGIC
        }
        "snp" | "tdx" => return Err(QuoteError::Unsupported(quote.tee_platform.clone())),
        other => return Err(QuoteError::UnknownPlatform(other.to_owned())),
    };

    if !quote.cert_chain.is_empty() || !quote.auxblob.is_empty() || quote.tls_bound {
        return Err(QuoteError::Malformed(
            "a quote without TEE with a certificate chain, aux blob or TLS binding",
        ));
    }

    let report = STANDARD
        .decode(&quote.report)
        .map_err(|_| QuoteError::Malformed("the report is not base64"))?;
    let Some(data) = report.strip_prefix(&magic[..]) else {
        return Err(QuoteError::Malformed(
            "the report does not open with its platform",
        ));
    };
    if data.len() != 64 {
        return Err(QuoteError::Malformed("the report data is not 64 bytes"));
    }
    if data != want {
        return Err(QuoteError::ReportData);
    }

    Ok(())
}

/// Raport platformy `quote` przechodzi tylko dla najmu o izolacji `wanted`.
fn expect(quote: &Quote, isolation: Isolation, wanted: Isolation) -> Result<(), QuoteError> {
    if isolation == wanted {
        Ok(())
    } else {
        Err(QuoteError::Isolation {
            platform: quote.tee_platform.clone(),
            isolation,
        })
    }
}
