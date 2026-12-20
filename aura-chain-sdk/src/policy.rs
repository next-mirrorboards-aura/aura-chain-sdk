//! Magazyn modułu polityk: nazwa, klucz głowy wpisu (`PolicyHead`) i klucz jego treści, które
//! strażnik czyta z dowodem względem nagłówka aury (tor oceny). Ten sam kontrakt ma pakiet Go `aura/policy/v1` (`keys.go`),
//! a obie strony czytają wektory `testdata/policy/keys.json`.

use buffa::Message;
use buffa_types::google::protobuf::Any;
use mirrorboards_chain_sdk::tx;

pub use crate::proto::aura::policy::v1::PolicyHead;
use crate::proto::aura::policy::v1::{
    MsgAcceptPolicyAdminRequest, MsgCreatePolicyRequest, MsgOfferPolicyAdminRequest,
    MsgWritePolicyRequest,
};

/// Nazwa magazynu modułu w drzewie magazynów aury.
pub const STORE_KEY: &str = "policy";

/// Przedrostek głów: id (u64 BE) → `PolicyHead` (`collections.Map`).
pub const HEADS_PREFIX: u8 = 1;

/// Przedrostek treści: id (u64 BE) → dokładnie zapisane bajty bieżącej wersji.
pub const CONTENTS_PREFIX: u8 = 2;

/// Surowy klucz treści wpisu `id`: przedrostek i `id` u64 BE; wartość to same bajty treści.
pub fn content_key(id: u64) -> [u8; 9] {
    let mut key = [0; 9];
    key[0] = CONTENTS_PREFIX;
    key[1..].copy_from_slice(&id.to_be_bytes());
    key
}

/// Surowy klucz głowy wpisu `id`: przedrostek i `id` u64 BE, jak klucz `collections.Map`
/// z `Uint64Key`.
pub fn head_key(id: u64) -> [u8; 9] {
    let mut key = [0; 9];
    key[0] = HEADS_PREFIX;
    key[1..].copy_from_slice(&id.to_be_bytes());
    key
}

/// Głowa z bajtów wpisu; `None`, gdy bajty nie są głową.
pub fn decode_head(bytes: &[u8]) -> Option<PolicyHead> {
    PolicyHead::decode_from_slice(bytes).ok()
}

/// Przestrzeń kodów odmów modułu polityk (`policyv1.Codespace`).
pub const CODESPACE: &str = "policy";

/// Kod odmowy: podpisujący nie jest adminem wpisu (`policyv1.ErrNotAdmin`).
pub const NOT_ADMIN: u32 = 3;

/// Kod odmowy zapisu z wersją oczekiwaną inną niż wersja wpisu (`policyv1.ErrVersionConflict`):
/// ktoś zapisał wpis między odczytem a blokiem.
pub const VERSION_CONFLICT: u32 = 5;

/// Kod odmowy: admin ma już najwięcej wpisów, ile moduł przyjmuje (`policyv1.ErrTooManyPolicies`).
pub const TOO_MANY_POLICIES: u32 = 7;

/// Najwięcej wpisów jednego admina (`MaxPoliciesPerAdmin` modułu Go, wektor
/// `testdata/policy/keys.json`).
pub const MAX_POLICIES_PER_ADMIN: usize = 64;

/// Kod odmowy: wpis ma ostatnią wersję (`policyv1.ErrLastVersion`).
pub const LAST_VERSION: u32 = 12;

/// Kod odmowy przyjęcia wpisu, którego nikt nie zaoferował podpisującemu
/// (`policyv1.ErrNotOffered`).
pub const NOT_OFFERED: u32 = 13;

/// Limit gazu jednej transakcji modułu polityk w narzędziu: zapis polityki bliskiej granicy
/// `aura_policy::MAX_POLICY_BYTES` się w nim mieści (e2e `x` zapisuje politykę ponad 64 000
/// bajtów), więc symulacja ponad nim to odpowiedź, której narzędzie nie wysyła.
pub const MAX_GAS: u64 = 5_000_000;

/// Zapas gazu transakcji modułu polityk jako ułamek (licznik, mianownik): 1,5, jak przypięcia.
pub const GAS_ADJUSTMENT: (u64, u64) = (3, 2);

/// Limit gazu transakcji modułu polityk z gazu jej symulacji: ⌈gaz × 1,5⌉, a `None` ponad
/// [`MAX_GAS`] i przy symulacji bez gazu (limit 0 zawsze kończy się brakiem gazu).
pub fn gas_limit(simulated: u64) -> Option<u64> {
    if simulated == 0 {
        return None;
    }
    let (numerator, denominator) = GAS_ADJUSTMENT;
    let limit = simulated.checked_mul(numerator)?.div_ceil(denominator);
    (limit <= MAX_GAS).then_some(limit)
}

/// Wiadomość założenia pustego wpisu właściciela `owner` (tożsamość najwyższego poziomu) z kontem
/// `signer` jako adminem (AF-Q230).
pub fn create_message(signer: &str, owner: u64) -> Any {
    tx::message(&MsgCreatePolicyRequest {
        signer: signer.to_owned(),
        owner,
        ..Default::default()
    })
}

/// Wiadomość zapisu wersji `expected_version + 1` wpisu `id`: bajty `policy` muszą powtarzać
/// głowę wpisu (keeper `Write`).
pub fn write_message(signer: &str, id: u64, expected_version: u64, policy: Vec<u8>) -> Any {
    tx::message(&MsgWritePolicyRequest {
        signer: signer.to_owned(),
        id,
        expected_version,
        policy,
        ..Default::default()
    })
}

/// Wiadomość oferty wpisu `id` kontu `new_admin`; oferta do samego siebie ją cofa.
pub fn offer_message(signer: &str, id: u64, new_admin: &str) -> Any {
    tx::message(&MsgOfferPolicyAdminRequest {
        signer: signer.to_owned(),
        id,
        new_admin: new_admin.to_owned(),
        ..Default::default()
    })
}

/// Wiadomość przyjęcia wpisu `id`, który admin zaoferował kontu `signer`, w wersji
/// `expected_version`: inna wersja w bloku to odmowa [`VERSION_CONFLICT`].
pub fn accept_message(signer: &str, id: u64, expected_version: u64) -> Any {
    tx::message(&MsgAcceptPolicyAdminRequest {
        signer: signer.to_owned(),
        id,
        expected_version,
        ..Default::default()
    })
}
