//! Konto aury: adres klucza, z którego idą transakcje aury (rola „aura account” skarbca),
//! bech32 z przedrostkiem `akash` nad RIPEMD-160(SHA-256(klucz)), jak `sdk.AccAddress` węzła aury.

use mirrorboards_chain_sdk::address;

pub use mirrorboards_chain_sdk::address::NotAKey;

/// Przedrostek adresów kont aury (węzeł aury to fork Akasha).
pub const PREFIX: &str = "akash";

/// Adres konta aury skompresowanego klucza publicznego secp256k1 (33 bajty).
pub fn of_key(public_key: &[u8]) -> Result<String, NotAKey> {
    address::of_key_with(PREFIX, public_key)
}

/// Czy `text` to adres konta aury w zapisie, który tworzy [`of_key`].
pub fn is_address(text: &str) -> bool {
    address::is_account_with(PREFIX, text)
}
