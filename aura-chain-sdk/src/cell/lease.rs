//! Najem komórki, który `report_data` wiąże (FW-279); aura-cell czyta go tym typem.
//!
//! Operator podaje go komórce w `AURA_CELL_LEASE` w formie `owner/dseq/gseq/oseq/provider`
//! (`LeaseID.String()` łańcucha), a komórka i SDK przyjmują tylko tę jedną formę: pięć pól, liczby
//! dziesiętne bez znaku i bez zer wiodących, i najem, jaki przyjmuje łańcuch (`LeaseID.Validate`).
//! `owner` i `provider` to różne kanoniczne adresy bech32 z prefiksem [`ADDRESS_PREFIX`],
//! a `dseq`, `gseq` i `oseq` nie są zerem. Te same reguły ma `attestation.ParseLease` SDK Go;
//! oba sprawdzają odrzucone wektory `aura/attestation/testdata/report-data.json`.
//!
//! Najem w raporcie broni przed przekaźnikiem najemcy: raport komórki innego najmu nie przejdzie
//! za raport najmu, o który pyta klient. Przed providerem, który ustawia tę zmienną, nie broni:
//! przed pierwszym SNP albo TDX najem i polityka agenta Kata idą do initdata poda, a weryfikator
//! sprawdza HOSTDATA (SNP) albo MRCONFIGID (TDX) względem initdata, które sam odtwarza z najmu.

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32, Hrp};
use thiserror::Error;

/// Prefiks adresów kont łańcucha aura.
pub const ADDRESS_PREFIX: &str = "akash";

/// Najdłuższy adres w kodowaniu najmu, którego długość ma jeden bajt.
const MAX_ADDRESS_LENGTH: usize = 255;

/// Najem, którego nie przyjmuje łańcuch albo którego tekst nie ma jedynej formy.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("not a lease of the chain: {0}")]
pub struct LeaseError(String);

/// Najem łańcucha.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    owner: String,
    dseq: u64,
    gseq: u32,
    oseq: u32,
    provider: String,
}

impl Lease {
    /// Czyta najem z tekstu `owner/dseq/gseq/oseq/provider`.
    pub fn parse(text: &str) -> Result<Lease, LeaseError> {
        let fields: Vec<&str> = text.split('/').collect();
        let [owner, dseq, gseq, oseq, provider] = fields.as_slice() else {
            return Err(LeaseError(format!(
                "{} fields, not owner/dseq/gseq/oseq/provider",
                fields.len()
            )));
        };

        let lease = Lease {
            owner: address("owner", owner)?,
            dseq: sequence("dseq", dseq)?,
            gseq: sequence("gseq", gseq)?,
            oseq: sequence("oseq", oseq)?,
            provider: address("provider", provider)?,
        };
        if lease.owner == lease.provider {
            return Err(LeaseError("the owner is the provider".to_owned()));
        }

        Ok(lease)
    }

    /// Adres najemcy.
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Numer wdrożenia najemcy.
    pub fn dseq(&self) -> u64 {
        self.dseq
    }

    /// Numer grupy we wdrożeniu.
    pub fn gseq(&self) -> u32 {
        self.gseq
    }

    /// Numer zlecenia grupy.
    pub fn oseq(&self) -> u32 {
        self.oseq
    }

    /// Adres providera.
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// Bajty najmu w `report_data`: `u8 len(owner) ‖ owner ‖ u64be dseq ‖ u32be gseq ‖ u32be oseq
    /// ‖ u8 len(provider) ‖ provider`. Każde pole ma stałą długość albo długość przed sobą, więc
    /// dwa najmy nigdy nie dają tych samych bajtów.
    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(1 + self.owner.len() + 8 + 4 + 4 + 1 + self.provider.len());
        out.push(u8::try_from(self.owner.len()).expect("an address of at most 255 bytes"));
        out.extend_from_slice(self.owner.as_bytes());
        out.extend_from_slice(&self.dseq.to_be_bytes());
        out.extend_from_slice(&self.gseq.to_be_bytes());
        out.extend_from_slice(&self.oseq.to_be_bytes());
        out.push(u8::try_from(self.provider.len()).expect("an address of at most 255 bytes"));
        out.extend_from_slice(self.provider.as_bytes());

        out
    }
}

/// Tekst najmu w jego jedynej formie.
impl std::fmt::Display for Lease {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}/{}/{}/{}/{}",
            self.owner, self.dseq, self.gseq, self.oseq, self.provider
        )
    }
}

/// Liczba dziesiętna od 1, bez znaku i bez zera wiodącego, w zakresie typu.
fn sequence<T: std::str::FromStr>(field: &str, text: &str) -> Result<T, LeaseError> {
    let bytes = text.as_bytes();
    // Pierwsza cyfra od 1 odrzuca znak i zero wiodące; `parse` każdy inny znak.
    if bytes
        .first()
        .is_none_or(|first| !(b'1'..=b'9').contains(first))
    {
        return Err(LeaseError(format!(
            "{field} {text:?} is not a number from 1 without a leading zero"
        )));
    }

    text.parse()
        .map_err(|_| LeaseError(format!("{field} {text:?} is out of range")))
}

/// Kanoniczny adres bech32 z prefiksem [`ADDRESS_PREFIX`]: małe litery, poprawna suma kontrolna
/// (bech32, nie bech32m), od 1 do 255 bajtów danych, najwyżej 255 znaków i tekst, który daje
/// ponowne zakodowanie jego bajtów.
fn address(field: &str, text: &str) -> Result<String, LeaseError> {
    check_address(text)
        .map(|()| text.to_owned())
        .map_err(|why| LeaseError(format!("{field}: {why}")))
}

/// Czy `text` jest kanonicznym adresem według reguł [`address`] (`attestation.CheckAddress`); inaczej
/// powód. Tę samą regułę ma provider miejsca wspólnej usługi ([`crate::binding::Place`]).
pub(crate) fn check_address(text: &str) -> Result<(), String> {
    if text.is_empty() || text.len() > MAX_ADDRESS_LENGTH {
        return Err(format!(
            "{} characters, not 1 to {MAX_ADDRESS_LENGTH}",
            text.len()
        ));
    }

    let checked = CheckedHrpstring::new::<Bech32>(text).map_err(|error| error.to_string())?;

    let data: Vec<u8> = checked.byte_iter().collect();
    if data.is_empty() || data.len() > MAX_ADDRESS_LENGTH {
        return Err(format!(
            "{} bytes of data, not 1 to {MAX_ADDRESS_LENGTH}",
            data.len()
        ));
    }

    // Dekoder odrzuca znaki spoza bech32; tekst bajtów pod ADDRESS_PREFIX, małymi literami, musi być
    // samym adresem, co odrzuca też inny przedrostek i wielkie litery.
    let prefix = Hrp::parse(ADDRESS_PREFIX).expect("the prefix of the chain");
    match bech32::encode::<Bech32>(prefix, &data) {
        Ok(again) if again == text => Ok(()),
        _ => Err(format!(
            "{text:?} is not the canonical text of its bytes under {ADDRESS_PREFIX:?}"
        )),
    }
}
