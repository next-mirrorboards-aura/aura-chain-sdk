//! Rejestr zasobów wspólnych usług (FW-326): treść i podpis zapisu dla tego, kto zakłada albo zmienia
//! wpis, i sprawdzone wpisy dla tego, kto trzyma dane, pilnuje dostępu albo pyta o swoje zasoby. Te
//! same reguły ma Go (`resourcev1`), a obie strony czytają wektory `testdata/resource/vectors.json`.
//!
//! Czy danych wolno używać, a czy trzeba je skasować, mówi tylko [`Resource::life`], z czasem nagłówka,
//! który dowodzi wpisu. Własny zegar nikomu do tego nie służy.
//!
//! Opis zasobu, którego skrót stoi we wpisie, czyta [`description`].
//! Ścieżki cyklu życia zasobu u jego usługi i numer zasobu z ciała ich żądania ma [`lifecycle`].

pub mod description;
pub mod lifecycle;

use buffa::Message as _;
use buffa_types::google::protobuf::Any;
use mirrorboards_chain_sdk::proof::{self, InvalidProof, Proven};
use mirrorboards_chain_sdk::tx;

use crate::catalog::{self, NotAPrivateKey, ServiceProof};
use crate::proto::aura::resource::v1 as proto;

/// Nazwa magazynu modułu w drzewie magazynów aury (`resourcev1.StoreKey`).
pub const STORE_KEY: &str = "resource";

/// Przedrostek parametrów modułu: sam przedrostek → `Params` (`resourcev1.ParamsPrefix`).
pub const PARAMS_PREFIX: u8 = 1;

/// Przedrostek wpisów: numer zasobu (u64 BE) → `Resource` (`resourcev1.ResourcesPrefix`).
pub const RESOURCES_PREFIX: u8 = 3;

/// Przedrostek zapisów właścicieli: numer tożsamości (u64 BE) → `Owner` (`resourcev1.OwnersPrefix`).
pub const OWNERS_PREFIX: u8 = 4;

/// Domena podpisu zapisu: klucz tożsamości właściciela podpisuje SHA-256(domena ‖ bajty
/// `WriteContent`) (`resourcev1.WriteDomain`).
pub const DOMAIN: &str = "aura/resource/write/v1";

/// Przestrzeń kodów odmów rejestru (`resourcev1.Codespace`). Odmowy, które rejestr dzieli z katalogiem
/// (dowód tożsamości, licznik, termin), mają kody [`catalog::CODESPACE`].
pub const CODESPACE: &str = "resource";

/// Długość klucza publicznego tożsamości: secp256k1 w postaci skompresowanej.
const KEY_BYTES: usize = 33;

/// Odmowa zapisu, którą daje rejestr, po kodzie w [`CODESPACE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Zasobu o tym numerze nie ma.
    NotFound,
    /// Łańcuch nie prowadzi rejestru.
    Disabled,
    /// Właściciel nie jest tożsamością najwyższego poziomu.
    OwnerNotTopLevel,
    /// Właściciel ma już tyle wpisów, ile wolno, razem z zamkniętymi.
    TooMany,
    /// Treść nie jest wpisem.
    Fields,
    /// Zasób należy do kogo innego.
    NotOwner,
    /// Zmiana płatnika, typu albo usługi.
    Fixed,
    /// Wersja opisu nie idzie po poprzedniej.
    DescriptionVersion,
    /// Nowy opis przy zamkniętym zasobie.
    State,
    /// Wpis już to mówi.
    Unchanged,
    /// Dane zasobu mogły już zostać skasowane, więc wpis jest ostateczny.
    Deleted,
}

impl Refusal {
    /// Odmowa o kodzie `code` w [`CODESPACE`].
    pub fn of(code: u32) -> Option<Self> {
        Some(match code {
            3 => Self::NotFound,
            4 => Self::Disabled,
            5 => Self::OwnerNotTopLevel,
            6 => Self::TooMany,
            7 => Self::Fields,
            8 => Self::NotOwner,
            9 => Self::Fixed,
            10 => Self::DescriptionVersion,
            11 => Self::State,
            12 => Self::Unchanged,
            13 => Self::Deleted,
            _ => return None,
        })
    }
}

/// Stan zasobu we wpisie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Zasób działa.
    Open,
    /// Zasób zamknięty.
    Closed {
        /// Czas w sekundach od epoki Unix, od którego usługa kasuje dane; nigdy 0.
        delete_from: u64,
    },
}

/// Pola wpisu, które podpisuje właściciel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Numer tożsamości właściciela, który jest też płatnikiem.
    pub owner: u64,
    /// Typ zasobu: pełna nazwa jego usługi proto, np. `aura.xs3.v1.Bucket`.
    pub r#type: String,
    /// Numer tożsamości wspólnej usługi, która trzyma zasób.
    pub service: u64,
    /// Stan.
    pub state: State,
    /// Wersja opisu, od 1.
    pub description_version: u64,
    /// Skrót opisu.
    pub description_hash: [u8; 32],
}

impl Entry {
    /// Treść wpisu `stored` podanego dalej przez strażnika (`aura.guard.v1.Found`), sprawdzona tak samo
    /// jak wpis z dowodem; `None`, gdy łańcuch nie mógł jej zapisać. Życia zasobu z niej nie wynika:
    /// liczy je strażnik, bo zna przypięty łańcuch i czas nagłówka.
    pub fn of(stored: &proto::Resource) -> Option<Self> {
        Self::read(Fields {
            owner: stored.owner,
            payer: stored.payer,
            r#type: &stored.r#type,
            service: stored.service,
            state: stored.state,
            delete_from: stored.delete_from,
            description_version: stored.description_version,
            description_hash: &stored.description_hash,
        })
    }

    /// Wpis z pól treści albo stanu (`resourcev1.CheckFields`); `None`, gdy nie są wpisem.
    fn read(fields: Fields<'_>) -> Option<Self> {
        let state = match (fields.state.as_known()?, fields.delete_from) {
            (proto::State::STATE_OPEN, 0) => State::Open,
            (proto::State::STATE_CLOSED, delete_from @ 1..) => State::Closed { delete_from },
            _ => return None,
        };
        let holds = fields.owner != 0
            && fields.payer == fields.owner
            && catalog::is_type(fields.r#type)
            && fields.service != 0
            && fields.description_version != 0;
        holds.then_some(Self {
            owner: fields.owner,
            r#type: fields.r#type.to_owned(),
            service: fields.service,
            state,
            description_version: fields.description_version,
            description_hash: fields.description_hash.try_into().ok()?,
        })
    }
}

/// Pola wpisu w zapisie proto: te same w treści i w stanie.
struct Fields<'a> {
    owner: u64,
    payer: u64,
    r#type: &'a str,
    service: u64,
    state: buffa::EnumValue<proto::State>,
    delete_from: u64,
    description_version: u64,
    description_hash: &'a [u8],
}

/// Sieć i zasób, dla którego podpisuje się zapis, z licznikiem i terminem.
#[derive(Debug, Clone, Copy)]
pub struct Scope<'a> {
    /// Chain-id aury.
    pub aura_chain_id: &'a str,
    /// Chain-id Mirrorboards przypiętego w mirrorlink aury.
    pub mirrorboards_chain_id: &'a str,
    /// Numer zasobu; `None` zakłada nowy.
    pub id: Option<u64>,
    /// Licznik zapisów właściciela ([`Owner::sequence`]; 0, gdy ich nie ma).
    pub accepted: u64,
    /// Czas bloku aury w sekundach od epoki Unix, po którym podpis nie przechodzi.
    pub expires_at: u64,
    /// Konto aury (bech32), z którego jedynie zapis może wejść.
    pub sender: &'a str,
}

/// Pola `state` i `delete_from` stanu `state`.
fn state_fields(state: State) -> (proto::State, u64) {
    match state {
        State::Open => (proto::State::STATE_OPEN, 0),
        State::Closed { delete_from } => (proto::State::STATE_CLOSED, delete_from),
    }
}

/// Zakodowana treść zapisu, po którym wpis ma być `entry`; podpisuje ją klucz tożsamości właściciela
/// ([`sign`]).
pub fn content(scope: Scope<'_>, entry: &Entry) -> Vec<u8> {
    let (state, delete_from) = state_fields(entry.state);
    proto::WriteContent {
        aura_chain_id: scope.aura_chain_id.to_owned(),
        mirrorboards_chain_id: scope.mirrorboards_chain_id.to_owned(),
        id: scope.id.unwrap_or_default(),
        owner: entry.owner,
        payer: entry.owner,
        r#type: entry.r#type.clone(),
        service: entry.service,
        state: state.into(),
        delete_from,
        description_version: entry.description_version,
        description_hash: entry.description_hash.to_vec(),
        sequence: scope.accepted,
        expires_at: scope.expires_at,
        sender: scope.sender.to_owned(),
        ..Default::default()
    }
    .encode_to_vec()
}

/// Treść zapisu przeczytana z podpisywanych bajtów.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Content {
    /// Chain-id aury, dla której jest zapis.
    pub aura_chain_id: String,
    /// Chain-id łańcucha Mirrorboards właściciela.
    pub mirrorboards_chain_id: String,
    /// Numer zasobu; `None` zakłada nowy.
    pub id: Option<u64>,
    /// Wpis po zapisie.
    pub entry: Entry,
    /// Licznik zapisów właściciela, na którym stoi treść.
    pub accepted: u64,
    /// Koniec ważności podpisu w sekundach Unix.
    pub expires_at: u64,
    /// Konto aury, z którego jedynie zapis może wejść.
    pub sender: String,
}

impl Content {
    /// Treść, z której [`content`] robi dokładnie `bytes`; `None` dla każdych innych bajtów.
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let read = proto::WriteContent::decode_from_slice(bytes).ok()?;
        let entry = Entry::read(Fields {
            owner: read.owner,
            payer: read.payer,
            r#type: &read.r#type,
            service: read.service,
            state: read.state,
            delete_from: read.delete_from,
            description_version: read.description_version,
            description_hash: &read.description_hash,
        })?;
        let read = Self {
            aura_chain_id: read.aura_chain_id,
            mirrorboards_chain_id: read.mirrorboards_chain_id,
            id: (read.id != 0).then_some(read.id),
            entry,
            accepted: read.sequence,
            expires_at: read.expires_at,
            sender: read.sender,
        };
        let scope = Scope {
            aura_chain_id: &read.aura_chain_id,
            mirrorboards_chain_id: &read.mirrorboards_chain_id,
            id: read.id,
            accepted: read.accepted,
            expires_at: read.expires_at,
            sender: &read.sender,
        };
        (content(scope, &read.entry) == bytes).then_some(read)
    }
}

/// Podpisuje bajty treści zapisu kluczem tożsamości właściciela, jak [`catalog::sign_pin`], w domenie
/// [`DOMAIN`].
pub fn sign(content: &[u8], private_key: &[u8]) -> Result<[u8; 64], NotAPrivateKey> {
    catalog::sign_content(DOMAIN, content, private_key)
}

/// Wiadomość zapisu z dowolnego konta aury `signer`: treść, podpis klucza tożsamości właściciela
/// `owner` i dowód jej tożsamości.
pub fn message(
    signer: &str,
    owner: u64,
    content: &[u8],
    signature: &[u8; 64],
    proof: ServiceProof,
) -> Any {
    tx::message(&proto::MsgWriteRequest {
        signer: signer.to_owned(),
        owner,
        content: content.to_vec(),
        signature: signature.to_vec(),
        identity: proof.proven.value,
        identity_height: proof.identity_height,
        proof: catalog::proof_ops(proof.proven.ops),
        ..Default::default()
    })
}

/// Surowy klucz parametrów modułu w magazynie [`STORE_KEY`]: kolekcja `Item` ma tylko przedrostek.
pub fn params_key() -> [u8; 1] {
    [PARAMS_PREFIX]
}

/// Surowy klucz wpisu zasobu `id` w magazynie [`STORE_KEY`] (`resourcev1.ResourceKey`).
pub fn key(id: u64) -> [u8; 9] {
    catalog::service_key(RESOURCES_PREFIX, id)
}

/// Surowy klucz zapisów właściciela `number` w magazynie [`STORE_KEY`] (`resourcev1.OwnerKey`).
pub fn owner_key(number: u64) -> [u8; 9] {
    catalog::service_key(OWNERS_PREFIX, number)
}

/// Wpisu rejestru nie da się przeczytać z dowodem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResourceError {
    /// Dowód nie dowodzi wpisu (ani jego braku) względem AppHash.
    #[error(transparent)]
    Proof(#[from] InvalidProof),
    /// Udowodnione bajty nie są wpisem, jaki zapisuje łańcuch.
    #[error("a proven entry of the registry of resources that does not decode")]
    Undecodable,
}

/// Udowodniony wpis zasobu. Czy zasób działa, mówi [`Resource::life`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    id: u64,
    entry: Entry,
    sequence: u64,
    mirrorboards_chain_id: String,
    client_id: String,
    key: Vec<u8>,
}

/// Życie zasobu na stanie, którego dowodzi nagłówek.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Life {
    /// Zasób działa.
    Open,
    /// Zasób jest zamknięty, a właściciel może go jeszcze otworzyć: danych nie wolno ani używać, ani
    /// kasować.
    Closed {
        /// Czas, od którego dane wolno skasować.
        delete_from: u64,
    },
    /// Zasób jest zamknięty na zawsze: dane wolno i trzeba skasować.
    Deleted,
}

/// Wpis udowodniono korzeniem innego łańcucha albo klienta niż dzisiejszy, więc nic nie mówi, dopóki
/// właściciel nie zapisze go ponownie. To odmowa dostępu, nigdy zgoda na kasowanie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotCurrent {
    /// Właściciela udowodniono na innym łańcuchu Mirrorboards.
    #[error("the entry of the resource comes from another Mirrorboards chain")]
    AnotherChain,
    /// Właściciela udowodnił inny klient mirrorlink.
    #[error("the entry of the resource comes from another mirrorlink client")]
    AnotherClient,
}

impl Resource {
    /// Numer zasobu.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Pola wpisu.
    pub fn entry(&self) -> &Entry {
        &self.entry
    }

    /// Licznik zapisów właściciela po ostatnim zapisie tego wpisu.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Klucz tożsamości, którym właściciel zapisał wpis ostatnio. Wymiana klucza wpisu nie
    /// unieważnia; kto porównuje go z dzisiejszym, widzi wpisy zapisane dawnym.
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// Wpis w zapisie łańcucha, do podania dalej: te same bajty, które udowodniono.
    pub fn stored(&self) -> proto::Resource {
        let (state, delete_from) = state_fields(self.entry.state);
        proto::Resource {
            owner: self.entry.owner,
            payer: self.entry.owner,
            r#type: self.entry.r#type.clone(),
            service: self.entry.service,
            state: state.into(),
            delete_from,
            description_version: self.entry.description_version,
            description_hash: self.entry.description_hash.to_vec(),
            sequence: self.sequence,
            mirrorboards_chain_id: self.mirrorboards_chain_id.clone(),
            client_id: self.client_id.clone(),
            key: self.key.clone(),
            ..Default::default()
        }
    }

    /// Życie zasobu, gdy wpis pochodzi z łańcucha `mirrorboards_chain_id` i klienta `client_id`,
    /// które aura ma przypięte na tym samym stanie, a `header_time` to czas (sekundy od epoki Unix)
    /// nagłówka, który dowodzi wpisu.
    ///
    /// [`Life::Deleted`] jest ostateczne. Nagłówek h dowodzi stanu po bloku h−1, a każdy blok od h ma
    /// czas nie mniejszy niż ten nagłówek, więc od `delete_from` łańcuch nie przyjmie już zmiany
    /// wpisu, najwyżej ten sam wpis z nowym pochodzeniem ([`NotCurrent`]). Dlatego czas jest z nagłówka, nigdy z zegara wołającego.
    pub fn life(
        &self,
        mirrorboards_chain_id: &str,
        client_id: &str,
        header_time: u64,
    ) -> Result<Life, NotCurrent> {
        if self.mirrorboards_chain_id != mirrorboards_chain_id {
            return Err(NotCurrent::AnotherChain);
        }
        if self.client_id != client_id {
            return Err(NotCurrent::AnotherClient);
        }
        Ok(match self.entry.state {
            State::Open => Life::Open,
            State::Closed { delete_from } if header_time >= delete_from => Life::Deleted,
            State::Closed { delete_from } => Life::Closed { delete_from },
        })
    }
}

/// Udowodnione zapisy właściciela.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    /// Liczba przyjętych zapisów: licznik następnej treści ([`Scope::accepted`]).
    pub sequence: u64,
    /// Ile wpisów właściciel założył, razem z zamkniętymi: lista z węzła, która ma ich tyle samo, jest
    /// pełna.
    pub created: u64,
}

/// Udowodnione parametry modułu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    /// Najwięcej wpisów jednego właściciela, razem z zamkniętymi; przy 0 łańcuch nie zakłada nowych.
    pub max_per_owner: u64,
    /// Ile sekund po zamknięciu narzędzie domyślnie każe kasować dane; łańcuch tego nie pilnuje.
    pub retention_seconds: u64,
}

/// Parametry modułu z `proven` (zapytanie o [`params_key`]), sprawdzone jak w [`proven`]. Moduł ma
/// je od genezy, więc dowód braku to też błąd.
pub fn proven_params(app_hash: &[u8], proven: &Proven) -> Result<Params, ResourceError> {
    let bytes = entry_of(app_hash, &params_key(), proven)?.ok_or(ResourceError::Undecodable)?;
    let stored = proto::Params::decode_from_slice(bytes).map_err(|_| ResourceError::Undecodable)?;
    // Bajty jedynej postaci: wartości z pola i nic więcej, jak zapisuje je łańcuch.
    let params = Params {
        max_per_owner: stored.max_per_owner,
        retention_seconds: stored.retention_seconds,
    };
    let canonical = proto::Params {
        max_per_owner: params.max_per_owner,
        retention_seconds: params.retention_seconds,
        ..Default::default()
    };
    (canonical.encode_to_vec() == bytes)
        .then_some(params)
        .ok_or(ResourceError::Undecodable)
}

/// Bajty wpisu `proven` pod `key` magazynu [`STORE_KEY`], sprawdzone AppHashem `app_hash`; `None`
/// z dowodem braku.
fn entry_of<'a>(
    app_hash: &[u8],
    key: &[u8],
    proven: &'a Proven,
) -> Result<Option<&'a [u8]>, InvalidProof> {
    if proven.value.is_empty() {
        proof::verify_non_membership(app_hash, STORE_KEY, &proven.ops, key)?;
        return Ok(None);
    }
    proof::verify_membership(app_hash, STORE_KEY, &proven.ops, key, &proven.value)?;
    Ok(Some(&proven.value))
}

/// Wpis zasobu `id` z `proven` (zapytanie o [`key`] magazynu [`STORE_KEY`] na wysokości h−1),
/// sprawdzony AppHashem `app_hash` zaufanego nagłówka h: `None`, gdy dowód dowodzi, że takiego zasobu
/// nie ma. Liczy skróty dowodu: wołający spoza wątków asynchronicznych.
pub fn proven(
    app_hash: &[u8],
    id: u64,
    proven: &Proven,
) -> Result<Option<Resource>, ResourceError> {
    entry_of(app_hash, &key(id), proven)?
        .map(|bytes| decode(id, bytes).ok_or(ResourceError::Undecodable))
        .transpose()
}

/// Zapisy właściciela `number` z `proven` (zapytanie o [`owner_key`]), sprawdzone jak w [`proven`]:
/// `None`, gdy dowód dowodzi, że niczego nie zapisał.
pub fn proven_owner(
    app_hash: &[u8],
    number: u64,
    proven: &Proven,
) -> Result<Option<Owner>, ResourceError> {
    entry_of(app_hash, &owner_key(number), proven)?
        .map(|bytes| decode_owner(bytes).ok_or(ResourceError::Undecodable))
        .transpose()
}

/// Wpis z bajtów, w kształcie, jaki zapisuje łańcuch: pola według [`Entry::read`], licznik od 1 oraz
/// łańcuch, klient i klucz, które go udowodniły.
fn decode(id: u64, bytes: &[u8]) -> Option<Resource> {
    let stored = proto::Resource::decode_from_slice(bytes).ok()?;
    let entry = Entry::of(&stored)?;
    let holds = stored.sequence != 0
        && !stored.mirrorboards_chain_id.is_empty()
        && !stored.client_id.is_empty()
        && stored.key.len() == KEY_BYTES;
    holds.then_some(Resource {
        id,
        entry,
        sequence: stored.sequence,
        mirrorboards_chain_id: stored.mirrorboards_chain_id,
        client_id: stored.client_id,
        key: stored.key,
    })
}

/// Zapisy właściciela z bajtów, w kształcie, jaki zapisuje łańcuch: pierwszy zapis zakłada zasób.
fn decode_owner(bytes: &[u8]) -> Option<Owner> {
    let stored = proto::Owner::decode_from_slice(bytes).ok()?;
    let holds =
        stored.created != 0 && stored.sequence != 0 && !stored.mirrorboards_chain_id.is_empty();
    holds.then_some(Owner {
        sequence: stored.sequence,
        created: stored.created,
    })
}
