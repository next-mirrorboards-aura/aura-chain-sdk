//! Punkt kontrolny aury z dostawy sekretów (FW-332): nadawca podaje go strażnikowi razem z kluczem
//! stanu, żeby usługa wstała po dowolnie długiej przerwie. Samemu punktowi nikt nie ufa: strażnik
//! sprawdza go lekkim klientem, a gdy nie ma już od czego, poza localnetem wymaga podpisu operatora
//! instalacji ([`OperatorKey`], FW-298).

use std::fmt;

use buffa::Message as _;
use ed25519_consensus::{Signature, SigningKey};

use crate::light::Checkpoint;
use crate::proto::aura::cell::v1 as proto;
use crate::sender_key::SenderKey;

/// Nazwa sekretu pakietu z punktem kontrolnym.
pub const CHECKPOINT_SECRET: &str = "checkpoint";

/// Domena podpisu: operator podpisuje domenę ‖ bajty `CheckpointContent`.
pub const DOMAIN: &str = "aura/checkpoint/v1";

/// Najniższa wysokość punktu: okres zaufania wynika z dowodu stanu pod nim, a aura nie dowodzi stanu
/// wysokości 1.
const LEAST_HEIGHT: u64 = 3;

/// Punkt kontrolny z dostawy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivered {
    /// Wysokość nagłówka.
    pub height: u64,
    /// Skrót nagłówka.
    pub hash: [u8; 32],
    /// Podpis operatora instalacji, jeśli nadawca go ma.
    pub operator_signature: Option<[u8; 64]>,
}

impl Delivered {
    /// Punkt z bajtów `aura.cell.v1.Checkpoint`; `None`, gdy to nie jego jedyny zapis albo pola nie są
    /// punktem.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let read = proto::Checkpoint::decode_from_slice(bytes).ok()?;
        let signature = &read.operator_signature;
        let point = Self {
            height: read.height,
            hash: read.hash.as_slice().try_into().ok()?,
            operator_signature: if signature.is_empty() {
                None
            } else {
                Some(signature.as_slice().try_into().ok()?)
            },
        };
        let heights = LEAST_HEIGHT..=i64::MAX.unsigned_abs();
        (heights.contains(&point.height) && point.encode() == bytes).then_some(point)
    }

    /// Jedyny zapis punktu.
    pub fn encode(&self) -> Vec<u8> {
        proto::Checkpoint {
            height: self.height,
            hash: self.hash.to_vec(),
            operator_signature: self
                .operator_signature
                .map(|signature| signature.to_vec())
                .unwrap_or_default(),
            ..Default::default()
        }
        .encode_to_vec()
    }

    /// Ten punkt na aurze `installation`.
    pub fn on(&self, installation: &str) -> Checkpoint {
        Checkpoint {
            chain_id: installation.to_owned(),
            height: self.height,
            hash: self.hash,
        }
    }
}

/// Klucz operatora instalacji: punkt krzywej w jedynym zapisie, spoza małej podgrupy, jak klucz
/// nadawcy sekretów.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OperatorKey(SenderKey);

/// Szesnastkowo: zapis klucza nadawcy mówiłby o innej roli.
impl fmt::Debug for OperatorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OperatorKey({})", hex::encode(self.0.to_bytes()))
    }
}

/// Bajty, które nie są kluczem operatora.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the key of the operator is not an Ed25519 key in its one encoding, or is of small order")]
pub struct NotAnOperatorKey;

impl OperatorKey {
    /// Klucz operatora z 32 bajtów Ed25519.
    ///
    /// # Errors
    ///
    /// [`NotAnOperatorKey`], gdy bajty nie są takim kluczem.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, NotAnOperatorKey> {
        SenderKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| NotAnOperatorKey)
    }

    /// Czy operator podpisał `point` dla aury `installation`.
    pub fn signed(&self, installation: &str, point: &Delivered) -> bool {
        point.operator_signature.is_some_and(|signature| {
            let content = content(installation, point.height, &point.hash);
            self.0.verifies(&Signature::from(signature), &content)
        })
    }
}

/// Podpis operatora `key` pod punktem aury `installation` o wysokości `height` i skrócie `hash`.
pub fn sign(installation: &str, height: u64, hash: &[u8; 32], key: &SigningKey) -> [u8; 64] {
    key.sign(&content(installation, height, hash)).to_bytes()
}

/// Bajty, które podpisuje operator.
fn content(installation: &str, height: u64, hash: &[u8; 32]) -> Vec<u8> {
    let content = proto::CheckpointContent {
        installation: installation.to_owned(),
        height,
        hash: hash.to_vec(),
        ..Default::default()
    };
    [DOMAIN.as_bytes(), &content.encode_to_vec()].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    const AURA: &str = "aura-1";

    fn point() -> Delivered {
        let key = SigningKey::from([5; 32]);
        Delivered {
            height: 70,
            hash: [7; 32],
            operator_signature: Some(sign(AURA, 70, &[7; 32], &key)),
        }
    }

    #[test]
    fn a_checkpoint_reads_back_only_from_its_one_form() {
        let unsigned = Delivered {
            operator_signature: None,
            ..point()
        };
        for point in [point(), unsigned.clone()] {
            assert_eq!(Delivered::decode(&point.encode()), Some(point));
        }
        let with = |change: fn(&mut proto::Checkpoint)| {
            let mut other = proto::Checkpoint::decode_from_slice(&point().encode()).unwrap();
            change(&mut other);
            other.encode_to_vec()
        };
        for bytes in [
            Vec::new(),
            with(|point| point.height = 2),
            with(|point| point.height = 1 << 63),
            with(|point| point.hash = vec![7; 31]),
            with(|point| point.operator_signature = vec![1; 63]),
            [point().encode(), vec![0x20, 1]].concat(),
            [unsigned.encode(), vec![0x08, 70]].concat(),
        ] {
            assert_eq!(Delivered::decode(&bytes), None, "{bytes:?}");
        }
    }

    #[test]
    fn the_signature_of_the_operator_covers_the_aura_the_height_and_the_hash() {
        let key = |seed: u8| {
            let public = SigningKey::from([seed; 32]).verification_key().to_bytes();
            OperatorKey::from_bytes(public).unwrap()
        };
        let operator = key(5);
        assert!(operator.signed(AURA, &point()));
        assert!(!key(6).signed(AURA, &point()));
        assert!(!operator.signed("aura-2", &point()));
        for change in [
            (|point| point.height = 71) as fn(&mut Delivered),
            |point| point.hash[0] ^= 1,
            |point| point.operator_signature = None,
            |point| point.operator_signature = Some([0; 64]),
        ] {
            let mut other = point();
            change(&mut other);
            assert!(!operator.signed(AURA, &other), "{other:?}");
        }
        // Klucz małego rzędu przyjąłby podpis każdego.
        let mut small = [0; 32];
        small[0] = 1;
        assert_eq!(OperatorKey::from_bytes(small), Err(NotAnOperatorKey));
    }
}
