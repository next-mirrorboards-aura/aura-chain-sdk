//! Tekst klucza nadawcy na wspólnych wektorach `testdata/cell/sender-key.json`: ten sam co w Go, a każda
//! odmowa z powodem z pliku.

use aura_chain_sdk::checkpoint::OperatorKey;
use aura_chain_sdk::sender_key::{
    SENDER_KEY_PREFIX, SenderKey, SenderKeyError, SenderKeyTextError,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[serde(rename = "about")]
    _about: String,
    keys: Vec<Key>,
    refused: Vec<Refused>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    key: String,
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Refused {
    name: String,
    reason: String,
    text: String,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("../../testdata/cell/sender-key.json")).unwrap()
}

impl Key {
    fn bytes(&self) -> [u8; 32] {
        hex::decode(&self.key).unwrap().try_into().unwrap()
    }
}

#[test]
fn a_key_and_its_text_are_those_of_the_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.keys.len(), 3);
    for key in &vectors.keys {
        let sender = SenderKey::from_bytes(key.bytes()).unwrap();
        assert_eq!(sender.to_string(), key.text);
        assert_eq!(format!("{sender:?}"), key.text);
        assert_eq!(SenderKey::parse(&key.text), Ok(sender), "{}", key.text);
        assert_eq!(key.text.len(), 69);
        assert!(key.text.starts_with(&format!("{SENDER_KEY_PREFIX}1")));
    }
}

#[test]
fn a_text_that_is_not_that_of_a_key_is_refused_for_the_reason_of_the_vectors() {
    let vectors = vectors();
    assert_eq!(vectors.refused.len(), 23);
    for refused in &vectors.refused {
        let want = match refused.reason.as_str() {
            "hexadecimal" => SenderKeyTextError::Hexadecimal,
            "prefix" => SenderKeyTextError::Prefix,
            "checksum" => SenderKeyTextError::Checksum,
            "not a point" => SenderKeyTextError::Key(SenderKeyError::NotAPoint),
            "small order" => SenderKeyTextError::Key(SenderKeyError::SmallOrder),
            length => {
                SenderKeyTextError::Length(length.strip_prefix("length ").unwrap().parse().unwrap())
            }
        };
        assert_eq!(
            SenderKey::parse(&refused.text),
            Err(want),
            "{}",
            refused.name
        );
    }
}

/// Every character after the prefix has the checksum over it: no other character passes in its place.
#[test]
fn a_text_with_one_other_character_is_refused() {
    let text = &vectors().keys[0].text;
    let prefix = SENDER_KEY_PREFIX.len() + 1;
    let mut tried = 0;
    for at in prefix..text.len() {
        for other in "qpzry9x8gf2tvdw0s3jn54khce6mua7l".chars() {
            let changed = format!("{}{other}{}", &text[..at], &text[at + 1..]);
            if changed != *text {
                assert_eq!(
                    SenderKey::parse(&changed),
                    Err(SenderKeyTextError::Checksum),
                    "{changed}"
                );
                tried += 1;
            }
        }
    }
    assert_eq!(tried, 58 * 31);
}

/// The key of an operator is of another role, so it does not show as the key of a sender.
#[test]
fn the_key_of_an_operator_shows_in_hexadecimal() {
    let key = &vectors().keys[0];
    let operator = OperatorKey::from_bytes(key.bytes()).unwrap();
    assert_eq!(format!("{operator:?}"), format!("OperatorKey({})", key.key));
}

#[test]
fn the_vectors_come_from_the_generator() {
    let sdk = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let status = std::process::Command::new("python3")
        .args(["-B", "testdata/gen/sender_key.py", "--check"])
        .current_dir(sdk)
        .status()
        .expect("python3 uruchamia generator wektorów");
    assert!(
        status.success(),
        "testdata/cell/sender-key.json różni się od generatora"
    );
}
