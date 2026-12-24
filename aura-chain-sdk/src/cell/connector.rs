//! Klucze łącznika komórki: sekret [`CONNECTOR_SECRET`] z pakietu, który składa usługa kluczy.
//! Usługa kluczy sprawdza swoją część tymi samymi regułami, którymi czyta ją komórka i łącznik, więc
//! niczego, co wyda, nie odrzuci dopiero komórka.
//!
//! Dostawa żyje [`KEYS_FOR`] od chwili, w której usługa kluczy dowiodła roli (FW-333). Każda
//! następna zastępuje całą poprzednią, także taka, w której wszystkie zasoby są [`Withheld`].

use std::collections::BTreeSet;

use buffa::Message as _;
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};

use super::connections::{Connections, MOST_CONNECTIONS};
use crate::proto::aura::cell::v1::ConnectorSecrets;
use crate::proto::aura::keys::v1::{Keyless, ResourceKey, Withheld};

/// Nazwa sekretu pakietu z kluczami łącznika.
pub const CONNECTOR_SECRET: &str = "connector";

/// Jak długo łącznik używa jednej dostawy, w sekundach (FW-333): 7 dni.
pub const KEYS_FOR: u64 = 7 * 24 * 60 * 60;

/// Najwięcej epok jednego zasobu w dostawie.
pub const MOST_EPOCHS: usize = 16;

/// Najdłuższa podpisana delegacja klucza podpisu.
pub const MOST_DELEGATION_BYTES: usize = 1024;

/// Powody, dla których usługa kluczy nie wydaje kluczy zasobu. `role` mówi tylko tyle, że usługa ich
/// nie dostanie: tak samo wygląda brak roli i zasób innej organizacji.
pub const WITHHELD_REASONS: [&str; 6] = [
    "absent",
    "closed",
    "description_invalid",
    "description_missing",
    "envelope_missing",
    "role",
];

/// Długość każdego klucza w dostawie.
const KEY_BYTES: usize = 32;

/// Termin dostawy z nagłówka z czasu `proven_at`, którym usługa kluczy dowiodła roli, podpisanej
/// w `issued_at`; wszystko w sekundach Unix.
pub fn expires_at(proven_at: u64, issued_at: u64) -> u64 {
    proven_at.min(issued_at).saturating_add(KEYS_FOR)
}

/// Sprawdzona część łącznika. Klucze czyszczą się przy zwolnieniu.
pub struct ConnectorKeys(ConnectorSecrets);

/// Powód, dla którego część łącznika nie jest poprawna. Nie niesie niczego z jej treści.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ConnectorError {
    #[error("the keys of the connector are not a message of their shape")]
    Shape,
    #[error("the keys of the connector are not written in their one form")]
    Form,
    #[error("the connector has no delegation or one longer than {MOST_DELEGATION_BYTES} bytes")]
    Delegation,
    #[error("a key of the connector does not have 32 bytes")]
    Key,
    #[error("a resource of the connector has no key to write and none to read")]
    Idle,
    #[error("the resources of the connector must be numbered, different and in order")]
    Resources,
    #[error("the epochs of a resource must be different, in order and end with the current one")]
    Epochs,
    #[error("the reason for a withheld key is not a known one")]
    Reason,
    #[error(
        "the keys of the connector have expired or expire later than 7 days after they were sent"
    )]
    Expiry,
    #[error("the resources of the connector are not the resources of the list of connections")]
    List,
}

impl ConnectorKeys {
    /// Część z treści `secrets`, podpisana w `issued_at` (sekundy Unix).
    pub fn new(secrets: ConnectorSecrets, issued_at: u64) -> Result<Self, ConnectorError> {
        // Najpierw właściciel, który czyści klucze, potem sprawdzenie: odmowa też czyści.
        let keys = Self(secrets);
        keys.check(issued_at)?;
        Ok(keys)
    }

    /// Część z sekretu [`CONNECTOR_SECRET`] pakietu podpisanego w `issued_at`; tylko jej jedyny zapis.
    pub fn decode(bytes: &[u8], issued_at: u64) -> Result<Self, ConnectorError> {
        let secrets =
            ConnectorSecrets::decode_from_slice(bytes).map_err(|_| ConnectorError::Shape)?;
        let keys = Self::new(secrets, issued_at)?;
        if !known(&keys.0) || keys.encode().as_slice() != bytes {
            return Err(ConnectorError::Form);
        }
        Ok(keys)
    }

    /// Jedyny zapis części.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.encode_to_vec())
    }

    /// Podpisana delegacja klucza podpisu; sprawdza ją łącznik.
    pub fn delegation(&self) -> &[u8] {
        &self.0.delegation
    }

    /// Klucz podpisu wywołań usługi.
    pub fn signing_key(&self) -> &[u8; KEY_BYTES] {
        self.0
            .signing_key
            .as_slice()
            .try_into()
            .expect("the check counted the bytes")
    }

    /// Klucze zasobu `resource`; `None`, gdy usługa kluczy ich nie wydała.
    pub fn resource(&self, resource: u64) -> Option<&ResourceKey> {
        self.0
            .resource_keys
            .iter()
            .find(|key| key.resource == resource)
    }

    /// Powód, dla którego usługa kluczy nie wydała kluczy zasobu `resource`.
    pub fn withheld(&self, resource: u64) -> Option<&str> {
        self.0
            .withheld
            .iter()
            .find(|withheld| withheld.resource == resource)
            .map(|withheld| withheld.reason.as_str())
    }

    /// Czy typ zasobu `resource` nie ma klucza, więc wywołania do niego idą bez kluczy zasobu.
    pub fn keyless(&self, resource: u64) -> bool {
        self.0
            .keyless
            .iter()
            .any(|keyless| keyless.resource == resource)
    }

    /// Chwila w sekundach Unix, od której łącznik nie używa niczego z tej części.
    pub fn expires_at(&self) -> u64 {
        self.0.expires_at
    }

    /// Czy część mówi o zasobach listy `connections`: o każdym z nich i o żadnym innym.
    pub fn fits(&self, connections: &Connections) -> Result<(), ConnectorError> {
        let listed: BTreeSet<u64> = connections.iter().filter_map(|one| one.resource).collect();
        let told: BTreeSet<u64> = self.resources().collect();
        if listed != told {
            return Err(ConnectorError::List);
        }
        Ok(())
    }

    /// Numery zasobów, o których mówi część: z kluczami, z odmową i bez klucza.
    fn resources(&self) -> impl Iterator<Item = u64> {
        let keyed = self.0.resource_keys.iter().map(|key| key.resource);
        let withheld = self.0.withheld.iter().map(|withheld| withheld.resource);
        let keyless = self.0.keyless.iter().map(|keyless| keyless.resource);
        keyed.chain(withheld).chain(keyless)
    }

    fn check(&self, issued_at: u64) -> Result<(), ConnectorError> {
        let secrets = &self.0;
        if secrets.delegation.is_empty() || secrets.delegation.len() > MOST_DELEGATION_BYTES {
            return Err(ConnectorError::Delegation);
        }
        if secrets.signing_key.len() != KEY_BYTES {
            return Err(ConnectorError::Key);
        }
        let latest = issued_at.saturating_add(KEYS_FOR);
        if secrets.expires_at <= issued_at || secrets.expires_at > latest {
            return Err(ConnectorError::Expiry);
        }

        let keyed = secrets
            .resource_keys
            .is_sorted_by(|a, b| a.resource < b.resource);
        let withheld = secrets
            .withheld
            .is_sorted_by(|a, b| a.resource < b.resource);
        let keyless = secrets.keyless.is_sorted_by(|a, b| a.resource < b.resource);
        let count = secrets.resource_keys.len() + secrets.withheld.len() + secrets.keyless.len();
        let different: BTreeSet<u64> = self.resources().collect();
        if !keyed
            || !withheld
            || !keyless
            || different.len() != count
            || different.contains(&0)
            || count > MOST_CONNECTIONS
        {
            return Err(ConnectorError::Resources);
        }
        secrets.resource_keys.iter().try_for_each(check_resource)?;
        let known = |one: &Withheld| WITHHELD_REASONS.contains(&one.reason.as_str());
        if !secrets.withheld.iter().all(known) {
            return Err(ConnectorError::Reason);
        }
        Ok(())
    }
}

/// Czy każde pole części jest znane: biblioteka zachowuje nieznane, więc sam zapis ich nie pokaże.
fn known(secrets: &ConnectorSecrets) -> bool {
    secrets.__buffa_unknown_fields.is_empty()
        && secrets.resource_keys.iter().all(|key| {
            key.__buffa_unknown_fields.is_empty()
                && key
                    .open
                    .iter()
                    .all(|open| open.__buffa_unknown_fields.is_empty())
        })
        && secrets
            .withheld
            .iter()
            .all(|one| one.__buffa_unknown_fields.is_empty())
        && secrets
            .keyless
            .iter()
            .all(|one: &Keyless| one.__buffa_unknown_fields.is_empty())
}

/// Klucze jednego zasobu: klucz zapisu ma tylko rola do zapisu, epoki do odczytu tylko rola do
/// odczytu, a bez obu to odmowa i zasób należy do [`Withheld`], nigdy do [`Keyless`]. Epoki kończą się na bieżącej.
fn check_resource(key: &ResourceKey) -> Result<(), ConnectorError> {
    let own = [&key.names_key, &key.public_key];
    let write = Some(&key.write_key).filter(|write| !write.is_empty());
    let open = key.open.iter().map(|open| &open.key);
    let mut keys = own.into_iter().chain(write).chain(open);
    if !keys.all(|key| key.len() == KEY_BYTES) {
        return Err(ConnectorError::Key);
    }
    if key.write_key.is_empty() && key.open.is_empty() {
        return Err(ConnectorError::Idle);
    }
    let ordered = key.open.is_sorted_by(|a, b| a.epoch < b.epoch);
    let numbered = key.epoch > 0 && key.open.first().is_none_or(|open| open.epoch > 0);
    let current = key.open.last().is_none_or(|open| open.epoch == key.epoch);
    if !ordered || !numbered || !current || key.open.len() > MOST_EPOCHS {
        return Err(ConnectorError::Epochs);
    }
    Ok(())
}

impl Drop for ConnectorKeys {
    fn drop(&mut self) {
        self.0.signing_key.zeroize();
        for key in &mut self.0.resource_keys {
            key.names_key.zeroize();
            key.write_key.zeroize();
            for open in &mut key.open {
                open.key.zeroize();
            }
        }
    }
}

impl std::fmt::Debug for ConnectorKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectorKeys")
            .field("resources", &self.resources().collect::<Vec<_>>())
            .field("expires_at", &self.0.expires_at)
            .finish_non_exhaustive()
    }
}
