//! Polityka przypięta u bramy albo strażnika: wersja nigdy się nie cofa (FW-256). Ta sama
//! reguła dla obu, żeby nie było jej dwóch implementacji.

use thiserror::Error;

use crate::policy::{Policy, PolicyError};

/// Ostatnia przyjęta wersja polityki z bajtami, z których ją przeczytano.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pinned {
    policy: Policy,
    bytes: Vec<u8>,
}

/// Co zmieniło przyjęcie nowych bajtów polityki.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Advance {
    /// Te same bajty co przypięte: nic się nie zmieniło.
    Same,
    /// Wyższa wersja: przypięta zamiast poprzedniej. Otwarte strumienie trzeba ocenić od nowa
    /// (FW-262).
    Newer,
}

/// Powód, dla którego nowych bajtów nie przyjęto; przypięta polityka zostaje.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PinError {
    /// Bajty nie są polityką w granicach kształtu.
    #[error(transparent)]
    Policy(#[from] PolicyError),
    /// Polityka należy do innego właściciela niż przypięta.
    #[error("the policy of {got} cannot replace the policy of {pinned}")]
    Owner {
        /// Właściciel przypiętej polityki.
        pinned: u64,
        /// Właściciel nowej.
        got: u64,
    },
    /// Wersja niższa niż przypięta: polityka by się cofnęła.
    #[error("version {got} of the policy is older than the pinned version {pinned}")]
    Older {
        /// Przypięta wersja.
        pinned: u64,
        /// Wersja nowych bajtów.
        got: u64,
    },
    /// Ta sama wersja z inną treścią.
    #[error("version {0} of the policy has two contents")]
    Conflict(u64),
}

impl Pinned {
    /// Przypina pierwszą politykę z bajtów `bytes`.
    pub fn new(bytes: &[u8]) -> Result<Self, PolicyError> {
        Ok(Self {
            policy: Policy::decode(bytes)?,
            bytes: bytes.to_vec(),
        })
    }

    /// Przyjmuje bajty `bytes` polityki tego samego właściciela: wyższą wersję przypina, tę samą
    /// wersję przyjmuje tylko z tymi samymi bajtami, niższą odrzuca.
    pub fn advance(&mut self, bytes: &[u8]) -> Result<Advance, PinError> {
        let policy = Policy::decode(bytes)?;
        if policy.owner() != self.policy.owner() {
            return Err(PinError::Owner {
                pinned: self.policy.owner(),
                got: policy.owner(),
            });
        }

        let (pinned, got) = (self.policy.version(), policy.version());
        if got < pinned {
            return Err(PinError::Older { pinned, got });
        }
        if got == pinned {
            return if bytes == self.bytes {
                Ok(Advance::Same)
            } else {
                Err(PinError::Conflict(got))
            };
        }

        self.policy = policy;
        self.bytes = bytes.to_vec();
        Ok(Advance::Newer)
    }

    /// Przypięta polityka.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Bajty przypiętej polityki.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
