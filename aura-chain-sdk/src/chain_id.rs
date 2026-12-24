//! Składnia chain-id aury: jedna reguła dla profilu klucza w skarbcu i dla bajtów, które podpisuje
//! klucz zapisu schowka ([`crate::xs3`]).

/// Najdłuższy chain-id aury w bajtach, jak w CometBFT.
pub const MAX_CHAIN_ID_BYTES: usize = 50;

/// Czy `chain_id` jest chain-id aury: 1–[`MAX_CHAIN_ID_BYTES`] znaków `a-z`, `0-9` i `-`.
pub fn is_chain_id(chain_id: &str) -> bool {
    (1..=MAX_CHAIN_ID_BYTES).contains(&chain_id.len())
        && chain_id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chain_id_is_1_to_50_characters_a_z_0_9_and_dash() {
        let longest = "a".repeat(MAX_CHAIN_ID_BYTES);
        for chain_id in ["a", "0", "-", "aura-1", "aura-localnet", longest.as_str()] {
            assert!(is_chain_id(chain_id), "{chain_id:?}");
        }
        let too_long = "a".repeat(MAX_CHAIN_ID_BYTES + 1);
        for chain_id in [
            "",
            "\0",
            "aura\0localnet",
            "Aura-localnet",
            "aura_localnet",
            "aura.localnet",
            "aura localnet",
            "aura-łódź",
            too_long.as_str(),
        ] {
            assert!(!is_chain_id(chain_id), "{chain_id:?}");
        }
    }
}
