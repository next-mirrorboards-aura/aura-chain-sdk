//! Klucz publiczny nadawcy sekretów (Ed25519) i jego tekst dla osoby. Bez cechy: potrzebuje go także
//! program w przeglądarce, który pokazuje osobie klucz, zanim ona go potwierdzi.
//!
//! Tekst ma sumę kontrolną, bo osoba przepisuje go z jednego programu do drugiego: Bech32 (nie Bech32m)
//! 32 bajtów klucza pod [`SENDER_KEY_PREFIX`], małymi literami, 69 znaków. Pisze go `Display`, a czyta
//! [`SenderKey::parse`]. Ten sam tekst pisze Go (`v1alpha1.SenderKey`), a przypina go
//! `testdata/cell/sender-key.json`. Koperta strażnika (`AURA_GUARD_SENDER`) ma klucz szesnastkowo.

use std::fmt;

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32, Hrp};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_consensus::VerificationKey;
use thiserror::Error;

/// Klucz nadawcy, którego komórka przyjmuje: punkt krzywej spoza małego podgrupowania.
/// Weryfikacja ZIP-215 przyjmuje klucz małego rzędu, a z nim podpis każdego, więc taki klucz
/// w konfiguracji komórki otworzyłby ją dla wszystkich.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SenderKey(VerificationKey);

/// Przedrostek tekstu klucza nadawcy, przed `1`.
pub const SENDER_KEY_PREFIX: &str = "aurasender";

const SENDER_KEY_HRP: Hrp = Hrp::parse_unchecked(SENDER_KEY_PREFIX);

/// Bajty, które nie są kluczem nadawcy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SenderKeyError {
    #[error("the sender key is not a point of the curve in its one encoding")]
    NotAPoint,
    #[error("the sender key is of small order, which would take the signature of anyone")]
    SmallOrder,
}

/// Tekst, który nie jest zapisem klucza nadawcy: pierwszy powód w tej kolejności.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SenderKeyTextError {
    /// 64 cyfry szesnastkowe: klucz bez sumy kontrolnej.
    #[error("the sender key is in hexadecimal, which has no checksum")]
    Hexadecimal,
    /// Inny przedrostek niż [`SENDER_KEY_PREFIX`], także wielkimi literami.
    #[error("the sender key does not start with {SENDER_KEY_PREFIX}1")]
    Prefix,
    /// Suma kontrolna się nie zgadza albo to inny tekst tych samych bajtów niż ten z `Display`.
    #[error("the checksum of the sender key does not match its text")]
    Checksum,
    /// Suma się zgadza, ale bajtów jest tyle, a nie 32.
    #[error("the sender key holds {0} bytes, not 32")]
    Length(usize),
    /// 32 bajty, które nie są kluczem nadawcy.
    #[error(transparent)]
    Key(#[from] SenderKeyError),
}

impl SenderKey {
    /// Klucz nadawcy z tekstu, który pisze `Display`; żadnego innego zapisu nie przyjmuje.
    ///
    /// # Errors
    ///
    /// [`SenderKeyTextError`].
    pub fn parse(text: &str) -> Result<Self, SenderKeyTextError> {
        if text.len() == 64 && text.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(SenderKeyTextError::Hexadecimal);
        }
        if !text
            .strip_prefix(SENDER_KEY_PREFIX)
            .is_some_and(|rest| rest.starts_with('1'))
        {
            return Err(SenderKeyTextError::Prefix);
        }
        let read =
            CheckedHrpstring::new::<Bech32>(text).map_err(|_| SenderKeyTextError::Checksum)?;
        // Znak `1` może stać też w przedrostku.
        if read.hrp() != SENDER_KEY_HRP {
            return Err(SenderKeyTextError::Prefix);
        }
        // Suma nie wykrywa każdej zmiany długości: `q` przed końcowym `p` jej nie zmienia.
        let bytes: Vec<u8> = read.byte_iter().collect();
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|bytes: Vec<u8>| SenderKeyTextError::Length(bytes.len()))?;
        // Ostatnia grupa ma bity, których dekoder nie sprawdza.
        if !bech32::encode::<Bech32>(SENDER_KEY_HRP, &bytes).is_ok_and(|again| again == text) {
            return Err(SenderKeyTextError::Checksum);
        }
        Ok(Self::from_bytes(bytes)?)
    }

    /// Klucz nadawcy z 32 bajtów Ed25519: punkt w jedynym zapisie (bez y ≥ p i bez -0, jak
    /// `isSenderKey` w Go), spoza małej podgrupy.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, SenderKeyError> {
        let point = CompressedEdwardsY(bytes)
            .decompress()
            .filter(|point| point.compress().0 == bytes)
            .ok_or(SenderKeyError::NotAPoint)?;
        if point.is_small_order() {
            return Err(SenderKeyError::SmallOrder);
        }
        VerificationKey::try_from(bytes)
            .map(Self)
            .map_err(|_| SenderKeyError::NotAPoint)
    }

    /// Bajty klucza.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Czy `signature` to podpis tego klucza pod `message` (ZIP-215).
    #[cfg(feature = "secrets")]
    pub(crate) fn verifies(
        &self,
        signature: &ed25519_consensus::Signature,
        message: &[u8],
    ) -> bool {
        self.0.verify(signature, message).is_ok()
    }
}

/// Tekst z sumą kontrolną, 69 znaków.
impl fmt::Display for SenderKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        bech32::encode_to_fmt::<Bech32, _>(f, SENDER_KEY_HRP, &self.to_bytes())
            .map_err(|_| fmt::Error)
    }
}

/// Ten sam tekst co `Display`.
impl fmt::Debug for SenderKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use ed25519_consensus::SigningKey;

    use super::*;

    #[test]
    fn a_sender_key_of_small_order_is_refused() {
        // Punkt neutralny i punkt rzędu 2 (y = -1); kodowania niekanoniczne (y = p + 1, czyli
        // punkt neutralny, i -0) i bajty, które nie są punktem, to nie punkt w jedynym zapisie.
        let mut minus_one = [0xff; 32];
        minus_one[0] = 0xec;
        minus_one[31] = 0x7f;
        let mut identity = [0; 32];
        identity[0] = 1;
        let mut noncanonical_identity = [0xff; 32];
        noncanonical_identity[0] = 0xee;
        noncanonical_identity[31] = 0x7f;
        for small in [identity, minus_one] {
            assert_eq!(
                SenderKey::from_bytes(small),
                Err(SenderKeyError::SmallOrder),
                "{small:?}"
            );
        }
        let mut not_a_point = [0; 32];
        not_a_point[0] = 2;
        let mut minus_zero = identity;
        minus_zero[31] = 0x80;
        // y = p + 3: the point with y = 3 is of a large order, written a second way.
        let mut noncanonical_large = [0xff; 32];
        noncanonical_large[0] = 0xf0;
        noncanonical_large[31] = 0x7f;
        for not_one in [
            not_a_point,
            noncanonical_identity,
            minus_zero,
            noncanonical_large,
        ] {
            assert_eq!(
                SenderKey::from_bytes(not_one),
                Err(SenderKeyError::NotAPoint),
                "{not_one:?}"
            );
        }
        let good = SigningKey::from([9; 32]).verification_key().to_bytes();
        assert_eq!(
            SenderKey::from_bytes(good).map(|key| key.to_bytes()),
            Ok(good)
        );
    }
}
