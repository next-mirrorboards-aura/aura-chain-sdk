//! Lista połączeń usługi: kogo i jakimi metodami jej program może wołać (FW-182, AF-Q330). Jedzie
//! w kopercie komórki jako [`CONNECTOR_LIST`], więc obejmuje ją skrót konfiguracji, który wiąże
//! usługę, a zatwierdza ją osoba w `x deploy`. Składa ją `x`, a czytają łącznik (wpuszcza tylko
//! połączenia z listy), usługa kluczy (daje klucze tylko do zasobów z listy) i provider (otwiera
//! sieć tylko do usług z listy).
//!
//! Usługa bez połączeń nie ma tej zmiennej wcale i nie ma łącznika (AF-Q335): zmienna jest dokładnie
//! wtedy, gdy jest łącznik, więc pusta lista to odmowa.
//!
//! Zapis jest jeden: JSON bez odstępów, pola rosnąco po nazwie, połączenia rosnąco po `name`,
//! metody rosnąco po bajtach, `resource` tylko wtedy, gdy połączenie dotyczy zasobu. Inny zapis tej
//! samej treści to odmowa. Te same reguły ma pakiet Go `aura/cell/connections`; oba czytają
//! `testdata/cell/connections.json`.

use mirrorboards_chain_sdk::names;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Zmienna koperty z listą połączeń; usługa bez połączeń jej nie ma.
pub const CONNECTOR_LIST: &str = "AURA_CONNECTOR_LIST";

/// Najwięcej połączeń usługi.
pub const MOST_CONNECTIONS: usize = 32;
/// Najwięcej metod jednego połączenia.
pub const MOST_METHODS: usize = 64;
/// Najwięcej bajtów listy.
pub const MOST_LIST_BYTES: usize = 16 * 1024;
/// Najdłuższa ścieżka metody.
pub const MOST_METHOD_BYTES: usize = 256;

/// Jedno połączenie. Pola w kolejności zapisu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    /// Pełne ścieżki metod, np. `/aura.xs3.v1.Bucket/GetObject`.
    pub methods: Vec<String>,
    /// Nazwa z programu, etykieta jak w nazwie tożsamości (FW-101); po niej program woła łącznik.
    pub name: String,
    /// Numer zasobu, którego dotyczy połączenie; bez niego dotyczy całej usługi.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<u64>,
    /// Numer tożsamości wołanej usługi.
    pub service: u64,
    /// Pełna nazwa wołanej usługi: obejmuje ją podpis wywołania.
    pub target: String,
}

/// Lista połączeń usługi, sprawdzona: od jednego do [`MOST_CONNECTIONS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connections(Vec<Connection>);

/// Powód, dla którego lista połączeń nie jest poprawna.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConnectionsError {
    #[error("the list of connections has {0} bytes, more than {MOST_LIST_BYTES}")]
    TooLong(usize),
    #[error("the list of connections is not JSON of its shape")]
    Shape,
    #[error("the list of connections is not written in its one form")]
    Form,
    #[error(
        "the list of connections is empty: a service without connections has no {CONNECTOR_LIST}"
    )]
    Empty,
    #[error("the service has {0} connections, more than {MOST_CONNECTIONS}")]
    TooMany(usize),
    #[error("connection {0:?}: {1}")]
    Connection(String, &'static str),
}

impl Connections {
    /// Lista z `connections` w dowolnej kolejności, co najmniej jednego; metody i połączenia układa sama.
    pub fn new(mut connections: Vec<Connection>) -> Result<Self, ConnectionsError> {
        connections.sort_by(|a, b| a.name.cmp(&b.name));
        for connection in &mut connections {
            connection.methods.sort();
        }
        let list = Self(connections);
        list.check()?;
        let length = list.encode().len();
        if length > MOST_LIST_BYTES {
            return Err(ConnectionsError::TooLong(length));
        }
        Ok(list)
    }

    /// Lista z wartości [`CONNECTOR_LIST`]; tylko jej jedyny zapis.
    pub fn decode(text: &str) -> Result<Self, ConnectionsError> {
        if text.len() > MOST_LIST_BYTES {
            return Err(ConnectionsError::TooLong(text.len()));
        }
        let list = Self(serde_json::from_str(text).map_err(|_| ConnectionsError::Shape)?);
        list.check()?;
        if list.encode() != text {
            return Err(ConnectionsError::Form);
        }
        Ok(list)
    }

    /// Jedyny zapis listy.
    pub fn encode(&self) -> String {
        serde_json::to_string(&self.0).expect("numbers and texts always make JSON")
    }

    /// Połączenia rosnąco po nazwie.
    pub fn iter(&self) -> impl Iterator<Item = &Connection> {
        self.0.iter()
    }

    /// Połączenie `name`, jeśli pozwala na metodę `method` (pełna ścieżka).
    pub fn allows(&self, name: &str, method: &str) -> Option<&Connection> {
        self.0.iter().find(|connection| {
            connection.name == name && connection.methods.iter().any(|path| path == method)
        })
    }

    fn check(&self) -> Result<(), ConnectionsError> {
        if self.0.is_empty() {
            return Err(ConnectionsError::Empty);
        }
        if self.0.len() > MOST_CONNECTIONS {
            return Err(ConnectionsError::TooMany(self.0.len()));
        }
        for (index, connection) in self.0.iter().enumerate() {
            connection
                .check()
                .map_err(|why| ConnectionsError::Connection(connection.name.clone(), why))?;
            if index > 0 && self.0[index - 1].name >= connection.name {
                return Err(ConnectionsError::Connection(
                    connection.name.clone(),
                    "the names must be different and in order",
                ));
            }
        }
        Ok(())
    }
}

impl Connection {
    fn check(&self) -> Result<(), &'static str> {
        if !names::is_label(&self.name) {
            return Err("its name is not a label");
        }
        if names::split(&self.target).is_none() {
            return Err("its target is not the full name of an identity");
        }
        if self.service == 0 {
            return Err("its service has no number");
        }
        if self.resource == Some(0) {
            return Err("its resource has no number");
        }
        if self.methods.is_empty() || self.methods.len() > MOST_METHODS {
            return Err("it must name from 1 to 64 methods");
        }
        if !self.methods.iter().all(|method| is_method(method)) {
            return Err("a method is not a path /package.Service/Method");
        }
        if !self.methods.is_sorted_by(|a, b| a < b) {
            return Err("its methods must be different and in order");
        }
        Ok(())
    }
}

/// Czy `path` to pełna ścieżka metody `/pakiet.Usługa/Metoda` z identyfikatorów protobuf.
fn is_method(path: &str) -> bool {
    let is_identifier = |part: &str| {
        part.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
            && part
                .chars()
                .all(|other| other.is_ascii_alphanumeric() || other == '_')
    };
    path.len() <= MOST_METHOD_BYTES
        && path
            .strip_prefix('/')
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(service, method)| {
                service.contains('.')
                    && service.split('.').all(is_identifier)
                    && is_identifier(method)
            })
}
