//! Katalog typów usług aury (AF-Q159, AF-Q180). Te same reguły ma Go (`catalogv1`), a wartości
//! i przypadki wpisów są w `testdata/catalog/vectors.json` (FW-71).

/// Najdłuższy wpis z kitu (zakodowany `FileDescriptorSet` produktu), który przyjmuje katalog:
/// 256 KiB.
pub const MAX_DESCRIPTOR_SET_BYTES: usize = 256 * 1024;

/// Najwięcej wpisów na stronie zapytania `Entries`.
pub const MAX_ENTRIES_PER_PAGE: u64 = 10;

/// Mówi, czy `name` może być typem w katalogu: pełna nazwa usługi
/// `<wydawca>.<produkt>.v1.<Usługa>` z wydawcą `xboards` albo `aura` (FW-76, FW-77). To ta
/// sama reguła co typ we wpisie usługi tożsamości na łańcuchu Mirrorboards.
pub fn is_type(name: &str) -> bool {
    mirrorboards_chain_sdk::services::is_type(name)
}

/// Nazwa magazynu modułu katalogu w drzewie magazynów aury.
pub const STORE_KEY: &str = "catalog";

/// Przedrostek przypięć: numer usługi (u64 BE) → `Pin` (`collections.Map`). Ten sam kontrakt ma
/// Go (`catalogv1.PinKey`), a obie strony czytają wektory `testdata/catalog/pin.json`.
pub const PINS_PREFIX: u8 = 4;

pub use crate::proto::aura::catalog::v1::{Pin, PinContent};

/// Domena podpisu przypięcia: klucz tożsamości usługi podpisuje SHA-256(domena ‖ bajty
/// `PinContent`). Ta sama stała co Go (`catalogv1.PinDomain`).
pub const PIN_DOMAIN: &str = "aura/catalog/pin/v1";

/// Bajty, które podpisuje klucz tożsamości usługi: domena i treść (`catalogv1.PinSignBytes`).
pub fn pin_sign_bytes(content: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(PIN_DOMAIN.len() + content.len());
    bytes.extend_from_slice(PIN_DOMAIN.as_bytes());
    bytes.extend_from_slice(content);
    bytes
}

/// Klucz prywatny, który nie jest kluczem secp256k1 o 32 bajtach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the private key is not a secp256k1 key of 32 bytes")]
pub struct NotAPrivateKey;

/// Podpisuje bajty treści przypięcia kluczem tożsamości usługi: ECDSA secp256k1 nad SHA-256
/// [`pin_sign_bytes`], RFC 6979, z niskim s; zwraca 64 bajty r ‖ s, które przyjmuje łańcuch
/// (`catalogv1.VerifyPinSignature`).
pub fn sign_pin(content: &[u8], private_key: &[u8]) -> Result<[u8; 64], NotAPrivateKey> {
    use k256::ecdsa::signature::Signer;
    use k256::ecdsa::{Signature, SigningKey};

    // `from_slice` dopełnia krótsze klucze zerami; klucz ma mieć dokładnie 32 bajty.
    if private_key.len() != 32 {
        return Err(NotAPrivateKey);
    }
    let signing_key = SigningKey::from_slice(private_key).map_err(|_| NotAPrivateKey)?;
    // k256 zawsze zwraca podpis z niskim s; wektory sprawdzają to na bajtach.
    let signature: Signature = signing_key.sign(&pin_sign_bytes(content));
    Ok(signature.to_bytes().into())
}

/// Surowy klucz przypięcia usługi `service`: przedrostek i numer u64 BE, jak klucz
/// `collections.Map` z `Uint64Key`.
pub fn pin_key(service: u64) -> [u8; 9] {
    let mut key = [0; 9];
    key[0] = PINS_PREFIX;
    key[1..].copy_from_slice(&service.to_be_bytes());
    key
}

/// Przypięcie z bajtów wpisu; `None`, gdy bajty nie są przypięciem.
pub fn decode_pin(bytes: &[u8]) -> Option<Pin> {
    use buffa::Message;

    Pin::decode_from_slice(bytes).ok()
}
