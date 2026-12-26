//! Certyfikaty bramy providera tylko dla testów, w tej postaci, w jakiej pisze je narzędzie providera. Klucz
//! każdego liczy się tutaj z podpisu, który mówi, że jest testowy: nie ma go w żadnym pliku i nie używa go
//! żaden serwer.

use std::sync::Arc;

use rustls::SignatureScheme;
use rustls::crypto::aws_lc_rs::sign::any_ecdsa_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer};
use rustls::sign::{CertifiedKey, SigningKey};
use sha2::{Digest as _, Sha256};

/// Pierwsza i ostatnia sekunda życia certyfikatu [`Template::for_a_day`].
pub const DAY: (u64, u64) = (1_900_000_000, 1_900_086_400);
const DAY_IN_DER: (&str, &str) = ("300317174640Z", "300318174640Z");

const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const UTF8: u8 = 0x0c;
const UTC_TIME: u8 = 0x17;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;

/// Co mówi certyfikat.
#[derive(Debug, Clone)]
pub struct Template {
    /// Kto ma klucz.
    pub holder: &'static str,
    /// Kto podpisuje; przy własnym certyfikacie ten, kto ma klucz.
    pub signer: &'static str,
    /// Liczba numeru seryjnego w DER.
    pub serial: Vec<u8>,
    /// Czy to certyfikat klienta, a nie serwera.
    pub client: bool,
    /// Pierwsza sekunda życia, w DER.
    pub from: &'static str,
    /// Ostatnia sekunda życia, w DER.
    pub until: &'static str,
}

impl Template {
    /// Certyfikat serwera, który podpisał go sam, z numerem seryjnym 7, na lata 2020–2049.
    pub fn of(holder: &'static str) -> Self {
        Self {
            holder,
            signer: holder,
            serial: vec![7],
            client: false,
            from: "200101000000Z",
            until: "491231235959Z",
        }
    }

    /// Ważny tylko w [`DAY`], razem z obiema sekundami.
    pub fn for_a_day(mut self) -> Self {
        (self.from, self.until) = DAY_IN_DER;
        self
    }

    /// Podpisany certyfikat w DER.
    pub fn certificate(&self) -> Vec<u8> {
        let algorithm = der(
            SEQUENCE,
            &[&oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])],
        );
        let key = key(self.holder);
        let public = key.public_key().unwrap();
        let usage = if self.client {
            CLIENT_AUTH
        } else {
            SERVER_AUTH
        };
        let name = |text: &str| der(0x82, &[text.as_bytes()]);
        let names = der(SEQUENCE, &[&name("*.localhost"), &name("localhost")]);
        let permitted: Vec<_> = ["*.localhost", "localhost"]
            .map(|text| der(SEQUENCE, &[&name(text)]))
            .concat();
        let extensions = der(
            SEQUENCE,
            &[
                &extension(19, true, &der(SEQUENCE, &[])),
                &extension(37, false, &der(SEQUENCE, &[&oid(usage)])),
                &extension(17, false, &names),
                &extension(30, true, &der(SEQUENCE, &[&der(0xa0, &[&permitted])])),
            ],
        );
        let says = der(
            SEQUENCE,
            &[
                &der(0xa0, &[&der(INTEGER, &[&[2]])]),
                &der(INTEGER, &[&self.serial]),
                &algorithm,
                &subject(self.signer),
                &der(
                    SEQUENCE,
                    &[
                        &der(UTC_TIME, &[self.from.as_bytes()]),
                        &der(UTC_TIME, &[self.until.as_bytes()]),
                    ],
                ),
                &subject(self.holder),
                public.as_ref(),
                &der(0xa3, &[&extensions]),
            ],
        );
        let signer = self::key(self.signer)
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap();
        let signature = signer.sign(&says).unwrap();
        der(
            SEQUENCE,
            &[&says, &algorithm, &der(BIT_STRING, &[&[0], &signature])],
        )
    }
}

/// Certyfikaty `shown` z kluczem `holder`, także gdy nie jest to klucz pierwszego z nich.
pub fn shown(shown: Vec<Vec<u8>>, holder: &str) -> Arc<CertifiedKey> {
    let shown = shown.into_iter().map(CertificateDer::from).collect();
    Arc::new(CertifiedKey::new(shown, key(holder)))
}

/// Klucz P-256 dla `holder`: sekretną liczbą jest skrót jego podpisu.
fn key(holder: &str) -> Arc<dyn SigningKey> {
    let secret = Sha256::digest(format!(
        "TEST ONLY: the key of {holder} in the tests of a gateway"
    ));
    let curve = der(
        0xa0,
        &[&oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07])],
    );
    let key = der(
        SEQUENCE,
        &[
            &der(INTEGER, &[&[1]]),
            &der(OCTET_STRING, &[&secret]),
            &curve,
        ],
    );
    any_ecdsa_type(&PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(key))).unwrap()
}

/// Nazwa `holder` w organizacji TEST ONLY.
fn subject(holder: &str) -> Vec<u8> {
    let part = |kind: u8, text: &str| {
        let part = [oid(&[0x55, 0x04, kind]), der(UTF8, &[text.as_bytes()])].concat();
        der(SET, &[&der(SEQUENCE, &[&part])])
    };
    der(SEQUENCE, &[&part(10, "TEST ONLY"), &part(3, holder)])
}

fn extension(kind: u8, critical: bool, value: &[u8]) -> Vec<u8> {
    let critical: &[u8] = if critical { &[0x01, 0x01, 0xff] } else { &[] };
    let value = der(OCTET_STRING, &[value]);
    der(SEQUENCE, &[&oid(&[0x55, 0x1d, kind]), critical, &value])
}

fn oid(bytes: &[u8]) -> Vec<u8> {
    der(OID, &[bytes])
}

/// Jedna wartość DER z `parts` w środku.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let inside = parts.concat();
    let length = u16::try_from(inside.len()).unwrap();
    let [high, low] = length.to_be_bytes();
    let head = match length {
        0..0x80 => vec![tag, low],
        0x80..0x100 => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [head, inside].concat()
}
