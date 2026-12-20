//! Adres konta aury.

use aura_chain_sdk::account;

/// Adres klucza `key` z wektorów przypięcia, policzony raz Cosmos SDK w Go:
/// `sdk.MustBech32ifyAddressBytes("akash", (&secp256k1.PubKey{Key: key}).Address())`.
const KEY: &str = "03189cefed74fa115d14416e7e6eb7750ae7975c82f3ba0598fbfef2791c607afe";
const ADDRESS: &str = "akash1s5uw4m0f58h80ceqy3tu6rs4ej684z2h3xcykx";

#[test]
fn the_address_of_an_aura_account_is_the_one_of_the_cosmos_sdk() {
    let key = hex::decode(KEY).unwrap();
    assert_eq!(account::of_key(&key).unwrap(), ADDRESS);
    assert!(account::of_key(&key[1..]).is_err());
}
