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

#[test]
fn an_aura_address_has_the_prefix_of_aura() {
    assert!(account::is_address(ADDRESS));
    let key = hex::decode(KEY).unwrap();
    let mirrorboards = mirrorboards_chain_sdk::address::of_key(&key).unwrap();
    assert!(!account::is_address(&mirrorboards));
    assert!(!account::is_address(&ADDRESS.to_uppercase()));
    assert!(!account::is_address("akash1bad"));
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[allow(dead_code)]
    description: String,
    store: String,
    prefix: String,
    cases: Vec<Case>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    address: String,
    key: String,
    root: String,
    ops: Vec<VectorOp>,
    value: Option<String>,
    account: Option<Numbers>,
    error: Option<String>,
    /// Powód odmowy dowodu (`proof::Reason`), tylko przy `error` = `proof`.
    reason: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorOp {
    #[serde(rename = "type")]
    kind: String,
    key: String,
    data: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Numbers {
    number: u64,
    sequence: u64,
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap()
}

/// Numer i sekwencja konta z dowodem na wektorach `testdata/light/account.json` (konta
/// zapisane kolekcją keepera auth, `go test ./aura/light -run TestAccountVectors -update`):
/// konto osoby przechodzi, brak dowiedziony to `None`, a podmieniona sekwencja, dowód innego
/// konta, konto modułu, konto pod cudzym kluczem i bajty, które nie są kontem, odpadają.
#[test]
fn the_account_comes_from_its_proof_in_the_vectors() {
    use aura_chain_sdk::account::AccountError;
    use mirrorboards_chain_sdk::proof::{Op, Proven};

    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/light/account.json"
    );
    let vectors: Vectors = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(vectors.store, account::STORE_KEY);
    assert_eq!(unhex(&vectors.prefix), [account::ACCOUNTS_PREFIX]);
    assert!(vectors.cases.len() >= 10);
    for case in vectors.cases {
        let name = &case.name;
        assert_eq!(
            account::key(&case.address).unwrap().to_vec(),
            unhex(&case.key),
            "{name}"
        );
        let proven = Proven {
            value: case.value.as_deref().map(unhex).unwrap_or_default(),
            ops: case
                .ops
                .iter()
                .map(|op| Op {
                    kind: op.kind.clone(),
                    key: unhex(&op.key),
                    data: unhex(&op.data),
                })
                .collect(),
        };
        let result = account::proven(&unhex(&case.root), &case.address, &proven);
        assert_eq!(
            case.reason.is_some(),
            case.error.as_deref() == Some("proof"),
            "{name}: a reason goes only with a refused proof"
        );
        match (case.error.as_deref(), case.account) {
            (None, Some(numbers)) => assert_eq!(
                result,
                Ok(Some(account::Account {
                    number: numbers.number,
                    sequence: numbers.sequence,
                })),
                "{name}"
            ),
            (None, None) => assert_eq!(result, Ok(None), "{name}"),
            (Some(error), None) => {
                let matches = match error {
                    "proof" => matches!(
                        &result,
                        Err(AccountError::Proof(invalid))
                            if Some(invalid.reason.as_str()) == case.reason.as_deref()
                    ),
                    "undecodable" => result == Err(AccountError::Undecodable),
                    "kind" => result == Err(AccountError::Kind),
                    "address" => result == Err(AccountError::Address),
                    other => panic!("{name}: the error {other}"),
                };
                assert!(matches, "{name}: {result:?}");
            }
            (Some(_), Some(_)) => panic!("{name}: an error with an account"),
        }
    }
}

#[test]
fn the_key_of_an_account_is_only_of_an_aura_address() {
    use aura_chain_sdk::account::AccountError;

    let key = account::key(ADDRESS).unwrap();
    assert_eq!(key[0], account::ACCOUNTS_PREFIX);
    let public = hex::decode(KEY).unwrap();
    let mirrorboards = mirrorboards_chain_sdk::address::of_key(&public).unwrap();
    for text in [
        mirrorboards.as_str(),
        &ADDRESS.to_uppercase(),
        "akash1bad",
        "",
    ] {
        assert_eq!(
            account::key(text),
            Err(AccountError::NotAnAddress),
            "{text}"
        );
    }
}
