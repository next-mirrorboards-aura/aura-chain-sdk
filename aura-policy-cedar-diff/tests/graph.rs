//! Cedar nie jest częścią produktu (FW-257): w grafie zależności workspace'u od `cedar-policy`
//! zależy tylko ta kratka, i to tylko w testach, a od tej kratki nie zależy nic.
//!
//! Pełny resolve potrzebuje każdego crate'a z `Cargo.lock`; heavy pobiera je krokiem `cargo-lock`.

use std::process::Command;

use serde_json::Value;

const ORACLE: &str = "cedar-policy";
const DIFF: &str = "aura-policy-cedar-diff";

#[test]
fn only_the_tests_of_this_crate_depend_on_cedar() {
    let output = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--locked",
            "--offline",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: Value = serde_json::from_slice(&output.stdout).unwrap();

    let name_of = |id: &str| {
        metadata["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|package| package["id"] == id)
            .map(|package| package["name"].as_str().unwrap().to_owned())
            .unwrap()
    };

    let mut oracle_users = Vec::new();
    let mut diff_users = Vec::new();
    for node in metadata["resolve"]["nodes"].as_array().unwrap() {
        let user = name_of(node["id"].as_str().unwrap());
        for dep in node["deps"].as_array().unwrap() {
            let name = name_of(dep["pkg"].as_str().unwrap());
            let kinds: Vec<String> = dep["dep_kinds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|kind| kind["kind"].as_str().unwrap_or("normal").to_owned())
                .collect();
            if name == ORACLE {
                oracle_users.push((user.clone(), kinds.clone()));
            }
            if name == DIFF {
                diff_users.push(user.clone());
            }
        }
    }

    assert_eq!(
        oracle_users,
        vec![(DIFF.to_owned(), vec!["dev".to_owned()])]
    );
    assert!(diff_users.is_empty(), "{diff_users:?}");
}
