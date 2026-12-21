//! Rozstrzygnięcie transakcji aury T z dowodem (FW-296, reguła wyniku po przeglądzie kroku 5).
//! Stany ostateczne są dwa:
//! - „wykonano” ([`done`]): wystąpienie T z kodem 0 w bloku, z dowodem bloku ([`InBlock`]);
//! - „bez skutków” ([`Void`]):
//!   - (a) sekwencja konta nie większa niż sekwencja T w stanie po wysokości q ≥ `timeout_height`
//!     T ([`void_after_timeout`]): T już nie wejdzie i jeszcze nie weszła;
//!   - (b) blok h z pełną listą skrótów, w którym żadne wystąpienie T nie ma kodu 0, a sekwencja
//!     konta przeszła w nim przez sekwencję T: po h−1 nie większa, po h większa
//!     ([`void_in_block`]). Gdy T w bloku nie ma, sekwencję zużyła inna treść: też bez skutków,
//!     z alarmem ([`Void::Taken`]).
//!
//! Wszystko inne to „nieznany”: funkcje dają wtedy `None`.
//!
//! Założenia aury, na których stoi reguła: sekwencja konta rośnie o 1 przy każdej transakcji,
//! która przeszła ante (także z kodem ≠ 0 w wykonaniu), a porażka ante niczego nie zapisuje; konto
//! osoby nie znika i nie zmienia numeru; T jest uporządkowana (`unordered = false`, bez
//! `timeout_timestamp`). Dlatego sekwencję, `timeout_height` i adres bierze się z bajtów T
//! ([`Sent::decode`]), a każdy dowód konta musi mieć numer konta, którym T podpisano.

use buffa::Message as _;
use mirrorboards_chain_sdk::proof::Proven as ProvenValue;
use mirrorboards_chain_sdk::proto::cosmos::crypto::secp256k1::PubKey;
use mirrorboards_chain_sdk::proto::cosmos::tx::v1beta1::{AuthInfo, TxBody, TxRaw};
use sha2::{Digest, Sha256};

use crate::account::{self, AccountError};
use crate::light::Linked;
use crate::outcome::{InBlock, Proven};

include!(concat!(env!("OUT_DIR"), "/msg_responses.rs"));

/// Adres typu odpowiedzi na wiadomość o adresie typu `message`, z deskryptora jej usługi `Msg`
/// (metoda z tym wejściem ma swoje wyjście); `None` dla wiadomości, której usługi crate nie zna.
pub fn response_type(message: &str) -> Option<&'static str> {
    MSG_RESPONSES
        .binary_search_by(|(input, _)| (*input).cmp(message))
        .ok()
        .map(|found| MSG_RESPONSES[found].1)
}

/// Typ klucza podpisującego w `SignerInfo.public_key`.
const SECP256K1: &str = "/cosmos.crypto.secp256k1.PubKey";

/// Transakcja aury wysłana przez skarbiec: to, co o niej mówią jej bajty, i numer konta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    /// Skrót SHA-256 bajtów `TxRaw`.
    pub hash: [u8; 32],
    /// Adres konta, które podpisało (z klucza w `SignerInfo`).
    pub address: String,
    /// Numer konta, którym T podpisano (odczyt konta z dowodem przy podpisie).
    pub number: u64,
    /// Sekwencja T.
    pub sequence: u64,
    /// `timeout_height` T: ostatnia wysokość, na której T może wejść do bloku.
    pub timeout_height: u64,
    /// Typy wiadomości T (`type_url`), w ich kolejności.
    pub messages: Vec<String>,
}

/// Bajty T nie są transakcją, którą da się rozstrzygnąć.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SentError {
    /// Bajty nie dekodują się jako `TxRaw`, ciało albo informacje o podpisie.
    #[error("the transaction does not decode")]
    Undecodable,
    /// Bajty nie są kanonicznym kodowaniem `TxRaw` (FW-303): inne bajty miałyby inny skrót.
    /// Nieznane pola dekoder zachowuje, więc ich nie wykrywa: takiej transakcji aura nie przyjmuje
    /// (odrzuca nieznane pola `TxRaw`), więc kończy jako „bez skutków (a)”.
    #[error("the transaction is not canonically encoded")]
    NotCanonical,
    /// Transakcja nieuporządkowana nie zużywa sekwencji.
    #[error("the transaction is unordered")]
    Unordered,
    /// Transakcja bez `timeout_height` może wejść kiedykolwiek.
    #[error("the transaction has no timeout height")]
    NoTimeout,
    /// Transakcja nie ma dokładnie jednego podpisującego z kluczem secp256k1.
    #[error("the transaction does not have one secp256k1 signer")]
    Signer,
}

impl Sent {
    /// T z bajtów `tx_raw`, podpisana kontem o numerze `number`.
    pub fn decode(tx_raw: &[u8], number: u64) -> Result<Self, SentError> {
        let raw = TxRaw::decode_from_slice(tx_raw).map_err(|_| SentError::Undecodable)?;
        if raw.encode_to_vec() != tx_raw {
            return Err(SentError::NotCanonical);
        }
        let body =
            TxBody::decode_from_slice(&raw.body_bytes).map_err(|_| SentError::Undecodable)?;
        if body.unordered || body.timeout_timestamp.is_set() {
            return Err(SentError::Unordered);
        }
        if body.timeout_height == 0 {
            return Err(SentError::NoTimeout);
        }
        let auth_info = AuthInfo::decode_from_slice(&raw.auth_info_bytes)
            .map_err(|_| SentError::Undecodable)?;
        let [signer] = auth_info.signer_infos.as_slice() else {
            return Err(SentError::Signer);
        };
        let key = signer.public_key.as_option().ok_or(SentError::Signer)?;
        if key.type_url != SECP256K1 {
            return Err(SentError::Signer);
        }
        let key = PubKey::decode_from_slice(&key.value).map_err(|_| SentError::Signer)?;
        let address = account::of_key(&key.key).map_err(|_| SentError::Signer)?;
        Ok(Self {
            hash: Sha256::digest(tx_raw).into(),
            address,
            number,
            sequence: signer.sequence,
            timeout_height: body.timeout_height,
            messages: body
                .messages
                .iter()
                .map(|message| message.type_url.clone())
                .collect(),
        })
    }
}

/// „Bez skutków”: T nie zmieniła stanu aury i już go nie zmieni.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Void {
    /// (a) Sekwencja konta po wysokości `height` (≥ `timeout_height`) nie przeszła sekwencji T.
    /// Opłaty nie pobrano.
    Expired {
        /// Wysokość stanu.
        height: u64,
    },
    /// (b) T jest w bloku bez kodu 0, a sekwencja przeszła w nim przez sekwencję T: wynik
    /// porażki. Opłatę pobrano.
    Failed(Proven),
    /// (b) Sekwencję T zużyła w bloku `height` inna treść: druga kopia skarbca albo klucz poza
    /// skarbcem. T już nie wejdzie.
    Taken {
        /// Wysokość bloku.
        height: u64,
    },
}

/// Dowody nie rozstrzygają T i nie są „nieznanym”: są sprzeczne z założeniami albo ze sobą.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SettlementError {
    /// Dowód konta nie dowodzi.
    #[error(transparent)]
    Account(#[from] AccountError),
    /// Konta, którym T podpisano, nie ma w stanie po tej wysokości.
    #[error("the account {address} is not in the state after height {height}")]
    Gone {
        /// Adres konta.
        address: String,
        /// Wysokość stanu.
        height: u64,
    },
    /// Konto ma inny numer niż ten, którym T podpisano.
    #[error("the account {address} has the number {number} after height {height}, not {signed}")]
    OtherNumber {
        /// Adres konta.
        address: String,
        /// Wysokość stanu.
        height: u64,
        /// Numer z dowodu.
        number: u64,
        /// Numer z podpisu.
        signed: u64,
    },
    /// Stan jest przed końcem okna T.
    #[error("the state after height {height} is before the timeout height {timeout_height}")]
    Early {
        /// Wysokość stanu.
        height: u64,
        /// `timeout_height` T.
        timeout_height: u64,
    },
    /// Nagłówki nie są nagłówkami bloku i następnego, z którego jest dowód bloku.
    #[error("the headers of heights {block} and {next} are not those of the proven block {height}")]
    Headers {
        /// Wysokość dowiedzionego bloku.
        height: u64,
        /// Wysokość nagłówka bloku.
        block: u64,
        /// Wysokość nagłówka następnego.
        next: u64,
    },
}

/// „Wykonano”: wystąpienie T z kodem 0 w dowiedzionym bloku.
pub fn done(found: &InBlock) -> Option<&Proven> {
    match found {
        InBlock::Present(proven) if proven.outcome.code == 0 => Some(proven),
        _ => None,
    }
}

/// (a): sekwencja konta z dowodu `proven` w stanie po wysokości q, sprawdzonym AppHashem
/// nagłówka `header` wysokości q+1 na zaufanym łańcuchu. `None`, gdy sekwencja przeszła sekwencję
/// T (wtedy rozstrzyga blok, w którym przeszła).
pub fn void_after_timeout(
    sent: &Sent,
    header: &Linked,
    proven: &ProvenValue,
) -> Result<Option<Void>, SettlementError> {
    let height = header.height().saturating_sub(1);
    if height < sent.timeout_height {
        return Err(SettlementError::Early {
            height,
            timeout_height: sent.timeout_height,
        });
    }
    let sequence = sequence(sent, header, proven)?;
    Ok((sequence <= sent.sequence).then_some(Void::Expired { height }))
}

/// (b): blok h z dowodem `found` (z nagłówkiem `next` wysokości h+1, który wskazuje nagłówek
/// `block` wysokości h), konto w stanie po h−1 (`before`, AppHash nagłówka h) i po h (`after`,
/// AppHash nagłówka h+1). `None`, gdy T ma w bloku kod 0 albo sekwencja nie przeszła w nim przez
/// sekwencję T.
pub fn void_in_block(
    sent: &Sent,
    found: &InBlock,
    block: &Linked,
    next: &Linked,
    before: &ProvenValue,
    after: &ProvenValue,
) -> Result<Option<Void>, SettlementError> {
    let height = match found {
        InBlock::Present(proven) => proven.height,
        InBlock::Absent { height } => *height,
    };
    if block.height() != height
        || next.height() != height.saturating_add(1)
        || next.header().last_block_id.map(|id| id.hash) != Some(block.hash())
    {
        return Err(SettlementError::Headers {
            height,
            block: block.height(),
            next: next.height(),
        });
    }
    if done(found).is_some() {
        return Ok(None);
    }
    let before = sequence(sent, block, before)?;
    let after = sequence(sent, next, after)?;
    if !(before <= sent.sequence && sent.sequence < after) {
        return Ok(None);
    }
    Ok(Some(match found {
        InBlock::Present(proven) => Void::Failed(proven.clone()),
        InBlock::Absent { height } => Void::Taken { height: *height },
    }))
}

/// Sekwencja konta T z dowodu `proven` w stanie po wysokości o 1 niższej niż `header` (AppHash
/// nagłówka), z numerem konta T: brak konta i inny numer to błąd. Liczy skróty dowodu: wołający
/// spoza wątków asynchronicznych.
pub fn sequence(
    sent: &Sent,
    header: &Linked,
    proven: &ProvenValue,
) -> Result<u64, SettlementError> {
    let height = header.height().saturating_sub(1);
    let account = account::proven(header.header().app_hash.as_bytes(), &sent.address, proven)?
        .ok_or_else(|| SettlementError::Gone {
            address: sent.address.clone(),
            height,
        })?;
    if account.number != sent.number {
        return Err(SettlementError::OtherNumber {
            address: sent.address.clone(),
            height,
            number: account.number,
            signed: sent.number,
        });
    }
    Ok(account.sequence)
}
