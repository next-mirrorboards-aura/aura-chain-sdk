//! Nagłówek aury z odpowiedzi CometBFT RPC `/commit`.

use aura_chain_sdk::header::{COMMIT_LIMIT, Header, parse_commit, rfc3339_nanos};

const APP_HASH: &str = "5C3F0E8F2B1A4D6C7E9F0A1B2C3D4E5F60718293A4B5C6D7E8F9011223344556";

/// Odpowiedź `/commit` w kształcie CometBFT 0.38, ze zmianą `change` na tekście.
fn commit(change: impl FnOnce(String) -> String) -> Vec<u8> {
    let text = format!(
        r#"{{"jsonrpc":"2.0","id":-1,"result":{{"signed_header":{{"header":{{"version":{{"block":"11","app":"0"}},"chain_id":"aura-localnet","height":"123","time":"2026-12-20T01:02:03.456789012Z","last_block_id":{{"hash":"AA","parts":{{"total":1,"hash":"BB"}}}},"last_commit_hash":"CC","data_hash":"DD","validators_hash":"EE","next_validators_hash":"FF","consensus_hash":"00","app_hash":"{APP_HASH}","last_results_hash":"11","evidence_hash":"22","proposer_address":"33"}},"commit":{{"height":"123","round":0,"block_id":{{"hash":"44","parts":{{"total":1,"hash":"55"}}}},"signatures":[{{"block_id_flag":2,"validator_address":"66","timestamp":"2026-12-20T01:02:04Z","signature":"d3Vy"}}]}}}},"canonical":false}}}}"#
    );
    change(text).into_bytes()
}

#[track_caller]
fn refused(body: &[u8], part: &str) {
    match parse_commit(body) {
        Ok(header) => panic!("passed as {header:?}; want a refusal with {part:?}"),
        Err(error) => assert!(error.0.contains(part), "{error:?} lacks {part:?}"),
    }
}

#[test]
fn a_commit_gives_the_header_the_guard_trusts() {
    assert_eq!(
        parse_commit(&commit(|text| text)).unwrap(),
        Header {
            chain_id: "aura-localnet".to_owned(),
            height: 123,
            time: 1_797_728_523_456_789_012,
            app_hash: hex::decode(APP_HASH).unwrap(),
        }
    );

    // Skrót małymi literami też jest hex.
    let lower = commit(|text| text.replace(APP_HASH, &APP_HASH.to_lowercase()));
    assert_eq!(
        parse_commit(&lower).unwrap().app_hash,
        hex::decode(APP_HASH).unwrap()
    );
}

#[test]
fn a_commit_that_is_not_a_header_is_refused() {
    refused(
        br#"{"jsonrpc":"2.0","id":-1,"error":{"code":-32603,"message":"height 9 must be less than or equal to the current blockchain height 3"}}"#,
        "answered with an error",
    );
    refused(br#"{"jsonrpc":"2.0","id":-1}"#, "without a result");
    refused(b"<html>", "not JSON-RPC");
    // Wysokość zero w nagłówku i w podpisach: zgodne, ale bez stanu pod sobą.
    refused(
        &commit(|text| text.replace(r#""height":"123""#, r#""height":"0""#)),
        "a header of height 0",
    );
    refused(
        &commit(|text| text.replace(r#""height":"123","round""#, r#""height":"122","round""#)),
        "with the commit of height 122",
    );
    refused(
        &commit(|text| text.replace(r#""height":"123","time""#, r#""height":"-1","time""#)),
        "not a number",
    );
    refused(
        &commit(|text| {
            text.replace(
                r#""height":"123","time""#,
                r#""height":"18446744073709551616","time""#,
            )
        }),
        "beyond u64",
    );
    refused(
        &commit(|text| text.replace(APP_HASH, &APP_HASH[..62])),
        "31 bytes",
    );
    refused(&commit(|text| text.replace(APP_HASH, "")), "0 bytes");
    refused(
        &commit(|text| text.replace(APP_HASH, &format!("{APP_HASH}00"))),
        "33 bytes",
    );
    refused(
        &commit(|text| text.replace(APP_HASH, &APP_HASH.replace('5', "G"))),
        "not hex",
    );
    refused(
        &commit(|text| text.replace(r#""chain_id":"aura-localnet""#, r#""chain_id":"""#)),
        "without a chain id",
    );
    refused(
        &commit(|text| {
            text.replace(
                "2026-12-20T01:02:03.456789012Z",
                "2026-12-20T01:02:03.456789012+01:00",
            )
        }),
        "RFC 3339",
    );

    let mut large = commit(|text| text);
    large.resize(COMMIT_LIMIT + 1, b' ');
    refused(&large, "more than");
    let mut exact = commit(|text| text);
    exact.resize(COMMIT_LIMIT, b' ');
    assert!(parse_commit(&exact).is_ok());
}

#[test]
fn times_are_rfc_3339_in_utc_with_up_to_nine_digits() {
    let second = 1_000_000_000_i128;
    for (text, nanos) in [
        ("1970-01-01T00:00:00Z", 0),
        ("2026-12-20T01:02:03Z", 1_797_728_523 * second),
        (
            "2026-12-20T01:02:03.4Z",
            1_797_728_523 * second + 400_000_000,
        ),
        ("2026-12-20T01:02:03.000000001Z", 1_797_728_523 * second + 1),
        ("2000-02-29T23:59:59Z", 951_868_799 * second),
        ("2100-03-01T00:00:00Z", 4_107_542_400 * second),
        (
            "9999-12-31T23:59:59.999999999Z",
            253_402_300_800 * second - 1,
        ),
    ] {
        assert_eq!(rfc3339_nanos(text).unwrap(), nanos, "{text}");
    }

    for text in [
        "1969-12-31T23:59:59Z",
        "2026-12-20T01:02:03.4567890123Z",
        "2026-12-20T01:02:03.Z",
        "2026-12-20T01:02:03",
        "2026-12-20 01:02:03Z",
        "2026-13-01T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-02-29T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-04-00T00:00:00Z",
        "2026-12-20T24:00:00Z",
        "2026-12-20T23:60:00Z",
        "2026-12-20T23:59:60Z",
        "2026-12-2xT00:00:00Z",
        "+026-12-20T00:00:00Z",
        "2026-12-20T01:02:03.-1Z",
        "",
    ] {
        assert!(rfc3339_nanos(text).is_err(), "{text:?} passed");
    }
    assert!(rfc3339_nanos("2024-02-29T00:00:00Z").is_ok());
}
