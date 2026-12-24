//! Katalog typów usług aury (AF-Q159, AF-Q180). Te same reguły ma Go (`catalogv1`), a wartości
//! i przypadki wpisów są w `testdata/catalog/vectors.json` (FW-71).

/// Najdłuższy wpis z kitu (zakodowany `FileDescriptorSet` produktu), który przyjmuje katalog:
/// 256 KiB.
pub const MAX_DESCRIPTOR_SET_BYTES: usize = 256 * 1024;

/// Najwięcej wpisów na stronie zapytania `Entries`.
pub const MAX_ENTRIES_PER_PAGE: u64 = 10;

/// Najwięcej wiązań na stronie zapytania `Bindings`.
pub const MAX_BINDINGS_PER_PAGE: u64 = 100;

/// Mówi, czy `name` może być typem w katalogu: pełna nazwa usługi
/// `<wydawca>.<produkt>.v1.<Usługa>` z wydawcą `xboards` albo `aura` (FW-76, FW-77). To ta
/// sama reguła co typ we wpisie usługi tożsamości na łańcuchu Mirrorboards.
pub fn is_type(name: &str) -> bool {
    mirrorboards_chain_sdk::services::is_type(name)
}

/// Nazwa magazynu modułu katalogu w drzewie magazynów aury.
pub const STORE_KEY: &str = "catalog";

/// Przedrostek wpisów: (typ, wersja) → `Entry` (`collections.Map` z kluczem
/// `PairKeyCodec(StringKey, Uint64Key)`). Klucz wpisu buduje [`entry_key`].
pub const ENTRIES_PREFIX: u8 = 2;

/// Przedrostek najnowszej wersji typu: typ → wersja (`collections.Map` z `StringKey`
/// i `Uint64Value`, 8 bajtów big-endian). Klucz buduje [`latest_key`].
pub const LATEST_PREFIX: u8 = 3;

/// Przedrostek przypięć: numer usługi (u64 BE) → `Pin` (`collections.Map`). Ten sam kontrakt ma
/// Go (`catalogv1.PinKey`), a obie strony czytają wektory `testdata/catalog/pin.json`.
pub const PINS_PREFIX: u8 = 4;

pub use crate::proto::aura::catalog::v1::{Entry, Pin, PinContent};

use buffa_types::google::protobuf::Any;
use mirrorboards_chain_sdk::proof::{self, InvalidProof, Proven};
use mirrorboards_chain_sdk::tx;

use crate::proto::aura::catalog::v1::{MsgPinPolicyRequest, ProofOp};

/// Zakodowana treść przypięcia polityki `policy` (0 odpina) usłudze `service`, którą podpisuje
/// klucz tożsamości usługi ([`sign_pin`]). `accepted` to licznik zapisanego przypięcia usługi
/// (0, gdy go nie ma): łańcuch przyjmuje treść tylko z licznikiem, który usługa ma za sobą,
/// i zapisuje przypięcie z licznikiem o jeden wyższym. `admin` to admin polityki, którego
/// potwierdził użytkownik (pusty przy odpięciu): łańcuch odrzuca treść, gdy w bloku polityką
/// rządzi inne konto (FW-282). `sender` to konto aury, które jedynie może wysłać treść: łańcuch
/// przyjmuje ją tylko od niego. Tę samą treść buduje `x service pin` i każdy test, który przypina.
#[allow(clippy::too_many_arguments)]
pub fn pin_content(
    aura_chain_id: &str,
    mirrorboards_chain_id: &str,
    service: u64,
    policy: u64,
    accepted: u64,
    expires_at: u64,
    admin: &str,
    sender: &str,
) -> Vec<u8> {
    use buffa::Message as _;

    PinContent {
        aura_chain_id: aura_chain_id.to_owned(),
        mirrorboards_chain_id: mirrorboards_chain_id.to_owned(),
        service,
        policy,
        sequence: accepted,
        expires_at,
        admin: admin.to_owned(),
        sender: sender.to_owned(),
        ..Default::default()
    }
    .encode_to_vec()
}

/// Tożsamość usługi z dowodem ze stanu `identity_height` łańcucha Mirrorboards, który pokazuje
/// najnowszy korzeń mirrorlink (nagłówek `identity_height + 1`); daje ją
/// `Chain::service_proof` klienta węzła (moduł `chain`, cecha `rpc`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceProof {
    /// Wysokość stanu, z którego jest dowód.
    pub identity_height: u64,
    /// Wpis tożsamości usługi z operacjami dowodu.
    pub proven: Proven,
}

/// Wiadomość przypięcia z konta aury `signer`: treść `content` przypięcia usługi `service`,
/// podpis klucza tożsamości usługi ([`sign_pin`]) i dowód jej tożsamości `proof`. Tę samą
/// wiadomość buduje `x service pin` i każdy test, który przypina.
pub fn pin_message(
    signer: &str,
    service: u64,
    content: &[u8],
    signature: &[u8; 64],
    proof: ServiceProof,
) -> Any {
    tx::message(&MsgPinPolicyRequest {
        signer: signer.to_owned(),
        service,
        content: content.to_vec(),
        signature: signature.to_vec(),
        identity: proof.proven.value,
        identity_height: proof.identity_height,
        proof: proof_ops(proof.proven.ops),
        ..Default::default()
    })
}

/// Operacje dowodu tożsamości usługi w wiadomości katalogu.
pub(crate) fn proof_ops(ops: Vec<proof::Op>) -> Vec<ProofOp> {
    ops.into_iter()
        .map(|op| ProofOp {
            r#type: op.kind,
            key: op.key,
            data: op.data,
            ..Default::default()
        })
        .collect()
}

/// Domena podpisu przypięcia: klucz tożsamości usługi podpisuje SHA-256(domena ‖ bajty
/// `PinContent`). Ta sama stała co Go (`catalogv1.PinDomain`).
pub const PIN_DOMAIN: &str = "aura/catalog/pin/v2";

/// Bajty, które klucz tożsamości usługi podpisuje przy przypięciu: [`PIN_DOMAIN`] i treść.
pub fn pin_sign_bytes(content: &[u8]) -> Vec<u8> {
    sign_bytes(PIN_DOMAIN, content)
}

/// Bajty, które podpisuje klucz tożsamości usługi: domena i treść (`catalogv1.SignBytes`).
fn sign_bytes(domain: &str, content: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(domain.len() + content.len());
    bytes.extend_from_slice(domain.as_bytes());
    bytes.extend_from_slice(content);
    bytes
}

/// Klucz prywatny, który nie jest kluczem secp256k1 o 32 bajtach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the private key is not a secp256k1 key of 32 bytes")]
pub struct NotAPrivateKey;

/// Podpisuje bajty treści przypięcia kluczem tożsamości usługi w domenie [`PIN_DOMAIN`].
pub fn sign_pin(content: &[u8], private_key: &[u8]) -> Result<[u8; 64], NotAPrivateKey> {
    sign_content(PIN_DOMAIN, content, private_key)
}

/// Podpisuje bajty treści `content` kluczem tożsamości usługi w domenie `domain`: ECDSA secp256k1
/// nad SHA-256 [`sign_bytes`], RFC 6979, z niskim s; zwraca 64 bajty r ‖ s, które przyjmuje
/// łańcuch (`catalogv1.VerifySignature`).
pub(crate) fn sign_content(
    domain: &str,
    content: &[u8],
    private_key: &[u8],
) -> Result<[u8; 64], NotAPrivateKey> {
    use k256::ecdsa::signature::Signer;
    use k256::ecdsa::{Signature, SigningKey};

    // `from_slice` dopełnia krótsze klucze zerami; klucz ma mieć dokładnie 32 bajty.
    if private_key.len() != 32 {
        return Err(NotAPrivateKey);
    }
    let signing_key = SigningKey::from_slice(private_key).map_err(|_| NotAPrivateKey)?;
    // k256 zawsze zwraca podpis z niskim s; wektory sprawdzają to na bajtach.
    let signature: Signature = signing_key.sign(&sign_bytes(domain, content));
    Ok(signature.to_bytes().into())
}

/// Przestrzeń kodów odmów modułu katalogu (`catalogv1.Codespace`).
pub const CODESPACE: &str = "catalog";

/// Kod odmowy dowodu tożsamości ze stanu poza oknem najnowszego korzenia mirrorlink albo
/// niższego niż stan zapisanego wpisu usługi (`catalogv1.ErrStaleIdentityProof`): narzędzie dowodzi
/// jeszcze raz z nowego korzenia, tym samym podpisem.
pub const STALE_IDENTITY_PROOF: u32 = 10;

/// Kod odmowy treści z licznikiem innym niż licznik usługi (`catalogv1.ErrSequence`): ktoś
/// przypiął albo odpiął usługę, albo zmienił jej wiązanie w międzyczasie.
pub const SEQUENCE: u32 = 12;

/// Kod odmowy przypięcia podpisanego dla innego admina polityki niż ten, który rządzi nią w bloku
/// (`catalogv1.ErrPolicyAdmin`, FW-282): narzędzie nie ponawia, tylko mówi, że admin się zmienił.
pub const POLICY_ADMIN: u32 = 16;

/// Kod odmowy wiadomości z treścią podpisaną kluczem tożsamości, której podpisujący nie podpisał
/// transakcji (`catalogv1.ErrNotTxSigner`): wiadomość weszła przez grant (MsgExec) albo propozycję,
/// a nie transakcją konta, które treść wymienia.
pub const NOT_TX_SIGNER: u32 = 18;

/// Limit gazu jednej transakcji przypięcia w narzędziu (`catalogv1.PinMaxGas`).
pub const PIN_MAX_GAS: u64 = 2_000_000;

/// Zapas gazu przypięcia jako ułamek (licznik, mianownik): `catalogv1.PinGasAdjustment` 1,5.
pub const PIN_GAS_ADJUSTMENT: (u64, u64) = (3, 2);

/// Limit gazu transakcji przypięcia z gazu jej symulacji: ⌈gaz × 1,5⌉, a `None` ponad
/// [`PIN_MAX_GAS`] (tyle nie bierze żadne przypięcie, które łańcuch przyjmuje: największe około
/// 774 tys. gazu) i przy symulacji bez gazu (limit 0 zawsze kończy się brakiem gazu), więc
/// narzędzie odmawia zamiast wysyłać.
pub fn pin_gas_limit(simulated: u64) -> Option<u64> {
    if simulated == 0 {
        return None;
    }
    let (numerator, denominator) = PIN_GAS_ADJUSTMENT;
    let limit = simulated.checked_mul(numerator)?.div_ceil(denominator);
    (limit <= PIN_MAX_GAS).then_some(limit)
}

/// Surowy klucz przypięcia usługi `service`: przedrostek i numer u64 BE, jak klucz
/// `collections.Map` z `Uint64Key`.
pub fn pin_key(service: u64) -> [u8; 9] {
    service_key(PINS_PREFIX, service)
}

/// Surowy klucz wpisu usługi `service` w kolekcji `prefix`: przedrostek i numer u64 BE.
pub(crate) fn service_key(prefix: u8, service: u64) -> [u8; 9] {
    let mut key = [0; 9];
    key[0] = prefix;
    key[1..].copy_from_slice(&service.to_be_bytes());
    key
}

/// Przypięcie z bajtów wpisu; `None`, gdy bajty nie są przypięciem.
pub fn decode_pin(bytes: &[u8]) -> Option<Pin> {
    use buffa::Message;

    Pin::decode_from_slice(bytes).ok()
}

/// Wpis typu `type` w wersji `version` z bajtów spod jego klucza ([`entry_key`]); `None`, gdy
/// bajty nie są wpisem albo wpis mówi o innym typie lub innej wersji niż klucz.
pub fn decode_entry(bytes: &[u8], r#type: &str, version: u64) -> Option<Entry> {
    use buffa::Message;

    Entry::decode_from_slice(bytes)
        .ok()
        .filter(|entry| entry.r#type == r#type && entry.version == version)
}

/// Przypięcie usługi `service` z wpisu `proven` (zapytanie o [`pin_key`] magazynu [`STORE_KEY`] na
/// wysokości h−1), sprawdzone AppHashem `app_hash` zaufanego nagłówka h: `None`, gdy dowód dowodzi,
/// że usługa niczego nie przypięła. Liczy skróty dowodu: wołający spoza wątków asynchronicznych.
pub fn proven_pin(
    app_hash: &[u8],
    service: u64,
    proven: &Proven,
) -> Result<Option<Pin>, CatalogError> {
    let key = pin_key(service);
    if proven.value.is_empty() {
        proof::verify_non_membership(app_hash, STORE_KEY, &proven.ops, &key)?;
        return Ok(None);
    }
    proof::verify_membership(app_hash, STORE_KEY, &proven.ops, &key, &proven.value)?;
    decode_pin(&proven.value)
        // Każde przyjęte przypięcie i odpięcie ma licznik od 1.
        .filter(|pin| pin.sequence != 0)
        .map(Some)
        .ok_or(CatalogError::Undecodable)
}

/// Surowy klucz najnowszej wersji typu `type` w magazynie katalogu: przedrostek
/// [`LATEST_PREFIX`] i bajty typu (`StringKey` na końcu klucza).
pub fn latest_key(r#type: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + r#type.len());
    key.push(LATEST_PREFIX);
    key.extend_from_slice(r#type.as_bytes());
    key
}

/// Surowy klucz wpisu typu `type` w wersji `version`: przedrostek [`ENTRIES_PREFIX`], bajty
/// typu z bajtem zero (`StringKey` w środku klucza) i wersja u64 BE. Typ katalogu
/// ([`is_type`]) nie ma bajtu zero, więc klucz wskazuje jedną parę.
pub fn entry_key(r#type: &str, version: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + r#type.len() + 1 + 8);
    key.push(ENTRIES_PREFIX);
    key.extend_from_slice(r#type.as_bytes());
    key.push(0);
    key.extend_from_slice(&version.to_be_bytes());
    key
}

/// Wpisu katalogu nie da się przeczytać z dowodem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogError {
    /// Dowód nie dowodzi wpisu (ani jego braku) względem AppHash.
    #[error(transparent)]
    Proof(#[from] InvalidProof),
    /// Udowodnione bajty nie są wersją, wpisem ani przypięciem.
    #[error("a proven catalog entry that does not decode")]
    Undecodable,
    /// Udowodniony wpis mówi o innym typie albo innej wersji niż jego klucz.
    #[error("a proven catalog entry of another type or version than its key")]
    Entry,
}

/// Najnowsza wersja typu `type` z wpisu `proven` (zapytanie o [`latest_key`] magazynu
/// [`STORE_KEY`] na wysokości h−1), sprawdzona AppHashem `app_hash` zaufanego nagłówka h:
/// `None`, gdy dowód dowodzi, że katalog nie ma typu. Liczy skróty dowodu: wołający spoza
/// wątków asynchronicznych.
pub fn proven_latest(
    app_hash: &[u8],
    r#type: &str,
    proven: &Proven,
) -> Result<Option<u64>, CatalogError> {
    let key = latest_key(r#type);
    if proven.value.is_empty() {
        proof::verify_non_membership(app_hash, STORE_KEY, &proven.ops, &key)?;
        return Ok(None);
    }
    proof::verify_membership(app_hash, STORE_KEY, &proven.ops, &key, &proven.value)?;
    let version: [u8; 8] = proven
        .value
        .as_slice()
        .try_into()
        .map_err(|_| CatalogError::Undecodable)?;
    Ok(Some(u64::from_be_bytes(version)))
}

/// Wpis typu `type` w wersji `version` z wpisu `proven` (zapytanie o [`entry_key`] na tej samej
/// wysokości co wersja), sprawdzony AppHashem `app_hash`: `None`, gdy dowód dowodzi, że wpisu
/// nie ma. Liczy skróty dowodu: wołający spoza wątków asynchronicznych.
pub fn proven_entry(
    app_hash: &[u8],
    r#type: &str,
    version: u64,
    proven: &Proven,
) -> Result<Option<Entry>, CatalogError> {
    use buffa::Message;

    let key = entry_key(r#type, version);
    if proven.value.is_empty() {
        proof::verify_non_membership(app_hash, STORE_KEY, &proven.ops, &key)?;
        return Ok(None);
    }
    proof::verify_membership(app_hash, STORE_KEY, &proven.ops, &key, &proven.value)?;
    let entry = Entry::decode_from_slice(&proven.value).map_err(|_| CatalogError::Undecodable)?;
    if entry.r#type != r#type || entry.version != version {
        return Err(CatalogError::Entry);
    }
    Ok(Some(entry))
}
