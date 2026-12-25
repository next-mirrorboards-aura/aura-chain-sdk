//! Wiadomości strumienia [`Route::Cells`](super::Route::Cells): stan każdego poda usługi, a po nim
//! [`CellsMessage::Synced`]. Te same typy ma Go (`v1alpha1.CellsMessage`); zdarzenia z ich zapisem i te,
//! których nadawca nie przyjmuje, trzyma `testdata/cell/sender-request.json`.
//!
//! Zdarzenie to tylko wyzwalacz: prawdę o komórce daje raport i jej odpowiedź. Wiadomość pisze brama
//! providera, więc [`CellsMessage::read`] przyjmuje jeden kształt i nie oddaje jej treści w błędzie,
//! poza nazwą nieznanego pola albo stanu, gdy ta nazwa wygląda jak nasza ([`Name`]).

use std::fmt;

use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use thiserror::Error;

use super::{MOST_CELLS_MESSAGE_BYTES, is_pod, is_run, is_service};

const MESSAGE_FIELDS: &[&str] = &["cell", "synced"];
const CELL_FIELDS: &[&str] = &[
    "service",
    "pod",
    "uid",
    "run",
    "started",
    "ready",
    "guard",
    "connector",
    "gone",
];
const CONNECTOR_FIELDS: &[&str] = &["state", "issued_at", "expires_at"];

/// Jedna wiadomość strumienia. Po otwarciu brama podaje każdy pod usługi, potem [`Self::Synced`],
/// a potem każdą zmianę.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CellsMessage {
    /// Stan jednego poda.
    Cell(CellEvent),
    /// Koniec stanu z otwarcia: podów, których w nim nie było, już nie ma.
    Synced,
}

/// Stan poda komórki przy jego zmianie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellEvent {
    /// Usługa manifestu.
    pub service: String,
    /// Nazwa poda.
    pub pod: String,
    /// UID poda.
    pub uid: String,
    /// Przebieg aura-cell; `None`, zanim jej kontener ruszył.
    pub run: Option<String>,
    /// aura-cell wstała w tym przebiegu, a pod działa, więc brama może jej dostarczyć pakiet.
    pub started: bool,
    /// Kontener aura-cell jest gotowy. Niegotowy nie znaczy bez klucza: to mówi [`Self::guard`].
    pub ready: bool,
    /// Stan strażnika.
    pub guard: GuardStage,
    /// Stan łącznika; komórka bez łącznika go nie ma.
    pub connector: Option<ConnectorState>,
    /// Pod zniknął; pozostałe pola jak przy ostatniej zmianie.
    pub gone: bool,
}

/// Stan strażnika komórki.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardStage {
    /// Brama nie odczytała jeszcze stanu.
    Unknown,
    /// Czeka na klucz stanu.
    AwaitingSecrets,
    /// Ma klucz i wstaje.
    Starting,
    /// Ma klucz, ale wiązanie usługi wskazuje inny najem albo inną konfigurację.
    Unbound,
    /// Obsługuje.
    Serving,
    /// Odmawia wszystkiego do końca procesu.
    Refusing,
}

/// Stan kluczy łącznika komórki.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorStage {
    /// Brama nie odczytała jeszcze stanu.
    Unknown,
    /// Czeka na klucze.
    Awaiting,
    /// Ma klucze.
    Held,
    /// Termin kluczy minął.
    Expired,
}

/// Stan łącznika komórki.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectorState {
    /// Stan kluczy.
    pub stage: ConnectorStage,
    /// Czas podpisu dostawy, której część ma łącznik, w sekundach Unixa.
    pub issued_at: Option<u64>,
    /// Koniec terminu kluczy, które ma aura-cell, w sekundach Unixa.
    pub expires_at: Option<u64>,
}

/// Tekst, który nie jest wiadomością strumienia: pierwszy powód w tej kolejności.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NotACellsMessage {
    /// Pole, którego SDK nie zna: brama jest z innego wydania.
    #[error("a message of the stream of cells has an unknown field{}", Named(.0))]
    UnknownField(Option<Name>),
    /// Stan strażnika albo łącznika, którego SDK nie zna.
    #[error("a message of the stream of cells has an unknown state{}", Named(.0))]
    UnknownState(Option<Name>),
    /// Za długi tekst, nie JSON albo pole, którego brakuje, które się powtarza albo ma nie swoją
    /// wartość.
    #[error("not a message of the stream of cells")]
    Shape,
}

/// Nazwa z wiadomości o kształcie naszych nazw: 1–32 znaki `a-z`, `0-9` i `_`. Wybrał ją nadawca
/// wiadomości.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Name(String);

/// Najdłuższa [`Name`].
const MOST_NAME_BYTES: usize = 32;

impl Name {
    fn of(text: &str) -> Option<Self> {
        let ours = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_';
        ((1..=MOST_NAME_BYTES).contains(&text.len()) && text.bytes().all(ours))
            .then(|| Self(text.to_owned()))
    }

    /// Tekst nazwy.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Nazwa w zdaniu błędu, gdy ma kształt naszych nazw.
struct Named<'a>(&'a Option<Name>);

impl fmt::Display for Named<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.as_ref().map_or(Ok(()), |name| write!(f, " {name}"))
    }
}

impl GuardStage {
    /// Każdy stan.
    pub const ALL: [Self; 6] = [
        Self::Unknown,
        Self::AwaitingSecrets,
        Self::Starting,
        Self::Unbound,
        Self::Serving,
        Self::Refusing,
    ];

    /// Nazwa stanu w wiadomości.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::AwaitingSecrets => "awaiting_secrets",
            Self::Starting => "starting",
            Self::Unbound => "unbound",
            Self::Serving => "serving",
            Self::Refusing => "refusing",
        }
    }
}

impl ConnectorStage {
    /// Każdy stan.
    pub const ALL: [Self; 4] = [Self::Unknown, Self::Awaiting, Self::Held, Self::Expired];

    /// Nazwa stanu w wiadomości.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Awaiting => "awaiting",
            Self::Held => "held",
            Self::Expired => "expired",
        }
    }
}

impl CellEvent {
    /// Czy tej komórce brama może teraz dostarczyć pakiet, a brakuje jej klucza stanu albo kluczy
    /// łącznika (`AwaitsKey` w Go). Kluczy łącznika aura-cell nie zatrzyma, gdy wiązanie wskazuje inny
    /// najem albo strażnik odmawia, więc wtedy o nie nie prosi.
    pub fn awaits_key(&self) -> bool {
        let connector = self.connector.is_some_and(|connector| {
            matches!(
                connector.stage,
                ConnectorStage::Awaiting | ConnectorStage::Expired
            )
        });
        let keeps = matches!(self.guard, GuardStage::Starting | GuardStage::Serving);
        self.started
            && !self.gone
            && (self.guard == GuardStage::AwaitingSecrets || (connector && keeps))
    }
}

impl CellsMessage {
    /// Wiadomość z tekstu ramki. Nieznane pole odpada przed nieznanym stanem, a on przed resztą, więc
    /// brama, która zmieniła nazwę pola, daje tę nazwę, a nie brak starej.
    ///
    /// # Errors
    ///
    /// [`NotACellsMessage`].
    pub fn read(text: &str) -> Result<Self, NotACellsMessage> {
        if text.len() > MOST_CELLS_MESSAGE_BYTES {
            return Err(NotACellsMessage::Shape);
        }
        let Ok(Json::Object(message)) = serde_json::from_str(text) else {
            return Err(NotACellsMessage::Shape);
        };
        let cell = message.object("cell");
        let connector = cell.and_then(|cell| cell.object("connector"));

        let levels = [
            (Some(&message), MESSAGE_FIELDS),
            (cell, CELL_FIELDS),
            (connector, CONNECTOR_FIELDS),
        ];
        let fields = levels.into_iter().flat_map(|(object, known)| {
            let names = object.into_iter().flat_map(Object::names);
            names.filter(move |name| !known.contains(name))
        });
        if let Some(name) = first(fields) {
            return Err(NotACellsMessage::UnknownField(name));
        }
        let guard = cell.and_then(|cell| cell.text("guard"));
        let state = connector.and_then(|connector| connector.text("state"));
        let states = guard
            .filter(|name| guard_stage(name).is_none())
            .into_iter()
            .chain(state.filter(|name| connector_stage(name).is_none()));
        if let Some(name) = first(states) {
            return Err(NotACellsMessage::UnknownState(name));
        }
        message.message().ok_or(NotACellsMessage::Shape)
    }
}

/// Czy są jakieś `names`, i pierwsza rosnąco z tych, które mają kształt [`Name`].
fn first<'a>(names: impl Iterator<Item = &'a str>) -> Option<Option<Name>> {
    let names: Vec<_> = names.map(Name::of).collect();
    (!names.is_empty()).then(|| names.into_iter().flatten().min())
}

fn guard_stage(name: &str) -> Option<GuardStage> {
    GuardStage::ALL
        .into_iter()
        .find(|stage| stage.as_str() == name)
}

fn connector_stage(name: &str) -> Option<ConnectorStage> {
    ConnectorStage::ALL
        .into_iter()
        .find(|stage| stage.as_str() == name)
}

/// UUID małymi literami, jak UID obiektów Kubernetesa.
fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(at, c)| match at {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}

/// JSON z tym, co odróżnia wiadomość: pola w kolejności i z powtórzeniami.
enum Json {
    Object(Object),
    Text(String),
    Number(u64),
    Flag(bool),
    /// `null`, lista albo liczba, która nie jest `u64`.
    Other,
}

struct Object(Vec<(String, Json)>);

impl Object {
    fn names(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(name, _)| name.as_str())
    }

    /// Wartości pola `name`: brak, jedna albo powtórzenia.
    fn values(&self, name: &str) -> impl Iterator<Item = &Json> {
        self.0
            .iter()
            .filter(move |(field, _)| field == name)
            .map(|(_, value)| value)
    }

    /// Jedyna wartość pola `name`.
    fn one(&self, name: &str) -> Option<&Json> {
        let mut values = self.values(name);
        values.next().filter(|_| values.next().is_none())
    }

    fn has(&self, name: &str) -> bool {
        self.values(name).next().is_some()
    }

    fn object(&self, name: &str) -> Option<&Self> {
        match self.one(name)? {
            Json::Object(object) => Some(object),
            _ => None,
        }
    }

    fn text(&self, name: &str) -> Option<&str> {
        match self.one(name)? {
            Json::Text(text) => Some(text),
            _ => None,
        }
    }

    fn flag(&self, name: &str) -> Option<bool> {
        match self.one(name)? {
            Json::Flag(flag) => Some(*flag),
            _ => None,
        }
    }

    /// Czas, którego pole może nie być; 0 brama pisze jako brak pola.
    fn time(&self, name: &str) -> Option<Option<u64>> {
        match self.one(name) {
            Some(Json::Number(time)) if *time > 0 => Some(Some(*time)),
            None if !self.has(name) => Some(None),
            _ => None,
        }
    }

    fn message(&self) -> Option<CellsMessage> {
        match (self.has("cell"), self.has("synced")) {
            (true, false) => Some(CellsMessage::Cell(self.object("cell")?.cell()?)),
            (false, true) => self.flag("synced")?.then_some(CellsMessage::Synced),
            _ => None,
        }
    }

    fn cell(&self) -> Option<CellEvent> {
        let connector = if self.has("connector") {
            Some(self.object("connector")?.connector()?)
        } else {
            None
        };
        let run = Some(self.text("run")?).filter(|run| !run.is_empty());
        let event = CellEvent {
            service: self.text("service")?.to_owned(),
            pod: self.text("pod")?.to_owned(),
            uid: self.text("uid")?.to_owned(),
            run: run.map(str::to_owned),
            started: self.flag("started")?,
            ready: self.flag("ready")?,
            guard: guard_stage(self.text("guard")?)?,
            connector,
            gone: self.flag("gone")?,
        };
        // aura-cell, która wstała, ma przebieg; bez niego nadawca nie wie, komu pieczętuje.
        let fits = is_service(&event.service)
            && is_pod(&event.pod)
            && is_uuid(&event.uid)
            && run.is_none_or(is_run)
            && (run.is_some() || !event.started);
        fits.then_some(event)
    }

    fn connector(&self) -> Option<ConnectorState> {
        Some(ConnectorState {
            stage: connector_stage(self.text("state")?)?,
            issued_at: self.time("issued_at")?,
            expires_at: self.time("expires_at")?,
        })
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Any;

        impl<'de> Visitor<'de> for Any {
            type Value = Json;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
                let mut fields = Vec::new();
                while let Some(field) = map.next_entry()? {
                    fields.push(field);
                }
                Ok(Json::Object(Object(fields)))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Json, A::Error> {
                while list.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Json::Other)
            }

            fn visit_str<E>(self, text: &str) -> Result<Json, E> {
                Ok(Json::Text(text.to_owned()))
            }

            fn visit_bool<E>(self, flag: bool) -> Result<Json, E> {
                Ok(Json::Flag(flag))
            }

            fn visit_u64<E>(self, number: u64) -> Result<Json, E> {
                Ok(Json::Number(number))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Json, E> {
                Ok(Json::Other)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Json, E> {
                Ok(Json::Other)
            }

            fn visit_unit<E>(self) -> Result<Json, E> {
                Ok(Json::Other)
            }
        }

        deserializer.deserialize_any(Any)
    }
}
