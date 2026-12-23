//! Grant opłat aury na wektorach `testdata/grant/vectors.json` z niezależnego generatora.

use aura_chain_sdk::grant::{self, Allowance, GrantError};
use aura_chain_sdk::proto::akash::deployment::v1beta4::{
    MsgCloseDeployment, MsgCreateDeployment, MsgUpdateDeployment,
};
use aura_chain_sdk::proto::akash::escrow::v1::MsgAccountDeposit;
use aura_chain_sdk::proto::akash::market::v1beta5::MsgCreateLease;
use aura_chain_sdk::proto::aura::catalog::v1::{MsgBindServiceRequest, MsgPinPolicyRequest};
use aura_chain_sdk::proto::aura::policy::v1::{
    MsgAcceptPolicyAdminRequest, MsgCreatePolicyRequest, MsgOfferPolicyAdminRequest,
    MsgWritePolicyRequest,
};
use aura_chain_sdk::proto::aura::resource::v1::MsgWriteRequest;
use buffa::{Message, MessageName};
use buffa_types::google::protobuf::Any;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    messages: Vec<String>,
    least_period_seconds: u64,
    most_period_seconds: u64,
    valid: Vec<Valid>,
    refused: Vec<Refused>,
    refused_allowances: Vec<RefusedAllowance>,
    grant: GrantMessage,
    revoke: RevokeMessage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorAllowance {
    denom: String,
    spend_limit: String,
    period_seconds: u64,
    period_limit: String,
}

impl VectorAllowance {
    fn allowance(&self) -> Allowance {
        Allowance {
            denom: self.denom.clone(),
            spend_limit: self.spend_limit.parse().unwrap(),
            period_seconds: self.period_seconds,
            period_limit: self.period_limit.parse().unwrap(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Valid {
    name: String,
    allowance: VectorAllowance,
    any: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Refused {
    name: String,
    any: String,
    error: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusedAllowance {
    name: String,
    allowance: VectorAllowance,
    error: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantMessage {
    granter: String,
    grantee: String,
    allowance: VectorAllowance,
    message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeMessage {
    granter: String,
    grantee: String,
    message: String,
}

fn vectors() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testdata/grant/vectors.json"
    );
    let data = std::fs::read(path).expect("wektory grantu");
    let vectors: Vectors =
        serde_json::from_slice(&data).expect("wektory grantu w ścisłym kształcie");
    assert!(!vectors.valid.is_empty(), "wektory grantu bez przypadków");
    assert!(!vectors.refused.is_empty(), "wektory grantu bez odmów");
    assert!(
        !vectors.refused_allowances.is_empty(),
        "wektory grantu bez odmów pól"
    );
    vectors
}

fn error_name(error: GrantError) -> &'static str {
    match error {
        GrantError::NotAllowedMsgAllowance => "not_allowed_msg_allowance",
        GrantError::Decode => "decode",
        GrantError::UnknownField => "unknown_field",
        GrantError::NotCanonical => "not_canonical",
        GrantError::Messages => "messages",
        GrantError::NotPeriodicAllowance => "not_periodic_allowance",
        GrantError::Expiration => "expiration",
        GrantError::PeriodCanSpend => "period_can_spend",
        GrantError::PeriodReset => "period_reset",
        GrantError::Coins => "coins",
        GrantError::DenomMismatch => "denom_mismatch",
        GrantError::Denom => "denom",
        GrantError::Amount => "amount",
        GrantError::PeriodNanos => "period_nanos",
        GrantError::PeriodRange => "period_range",
        GrantError::SpendBelowPeriod => "spend_below_period",
    }
}

const ERRORS: [GrantError; 16] = [
    GrantError::NotAllowedMsgAllowance,
    GrantError::Decode,
    GrantError::UnknownField,
    GrantError::NotCanonical,
    GrantError::Messages,
    GrantError::NotPeriodicAllowance,
    GrantError::Expiration,
    GrantError::PeriodCanSpend,
    GrantError::PeriodReset,
    GrantError::Coins,
    GrantError::DenomMismatch,
    GrantError::Denom,
    GrantError::Amount,
    GrantError::PeriodNanos,
    GrantError::PeriodRange,
    GrantError::SpendBelowPeriod,
];

fn decode_any(hex: &str) -> Any {
    Any::decode_from_slice(&hex::decode(hex).unwrap()).unwrap()
}

#[test]
fn the_messages_are_the_messages_compiled_in_the_sdk() {
    let compiled = [
        MsgPinPolicyRequest::FULL_NAME,
        MsgCreatePolicyRequest::FULL_NAME,
        MsgWritePolicyRequest::FULL_NAME,
        MsgOfferPolicyAdminRequest::FULL_NAME,
        MsgAcceptPolicyAdminRequest::FULL_NAME,
        MsgBindServiceRequest::FULL_NAME,
        MsgWriteRequest::FULL_NAME,
        MsgCreateDeployment::FULL_NAME,
        MsgUpdateDeployment::FULL_NAME,
        MsgCloseDeployment::FULL_NAME,
        MsgAccountDeposit::FULL_NAME,
        MsgCreateLease::FULL_NAME,
    ];
    assert_eq!(
        grant::MESSAGES.to_vec(),
        compiled.map(|name| format!("/{name}"))
    );
}

#[test]
fn the_vectors_use_the_constants_of_the_sdk() {
    let vectors = vectors();
    assert_eq!(vectors.messages, grant::MESSAGES);
    assert_eq!(vectors.least_period_seconds, grant::LEAST_PERIOD_SECONDS);
    assert_eq!(vectors.most_period_seconds, grant::MOST_PERIOD_SECONDS);
}

#[test]
fn valid_grants_follow_the_vectors_both_ways() {
    for case in vectors().valid {
        let want = case.allowance.allowance();
        let built = grant::allowance(&want)
            .unwrap_or_else(|error| panic!("{}: refused with {error}", case.name));
        assert_eq!(
            hex::encode(built.encode_to_vec()),
            case.any,
            "{}",
            case.name
        );

        let any = decode_any(&case.any);
        let read =
            grant::read(&any).unwrap_or_else(|error| panic!("{}: refused with {error}", case.name));
        assert_eq!(read, want, "{}", case.name);
        assert_eq!(
            hex::encode(grant::allowance(&read).unwrap().encode_to_vec()),
            case.any,
            "{}",
            case.name
        );
    }
}

#[test]
fn refused_grants_follow_the_vectors() {
    for case in vectors().refused {
        match grant::read(&decode_any(&case.any)) {
            Ok(allowance) => panic!("{}: read as {allowance:?}, want {}", case.name, case.error),
            Err(got) => assert_eq!(error_name(got), case.error, "{}", case.name),
        }
    }
}

#[test]
fn refused_allowances_follow_the_vectors() {
    for case in vectors().refused_allowances {
        let allowance = case.allowance.allowance();
        match grant::allowance(&allowance) {
            Ok(_) => panic!("{}: built, want {}", case.name, case.error),
            Err(got) => assert_eq!(error_name(got), case.error, "{}", case.name),
        }
        let got = grant::grant_message("akash1granter", "akash1grantee", &allowance);
        assert_eq!(
            got.map_err(error_name),
            Err(case.error.as_str()),
            "{}",
            case.name
        );
    }
}

#[test]
fn the_vectors_name_every_error() {
    let vectors = vectors();
    let named: Vec<&str> = vectors
        .refused
        .iter()
        .map(|case| case.error.as_str())
        .collect();
    for error in ERRORS {
        assert!(
            named.contains(&error_name(error)),
            "no refused case for {error:?}"
        );
    }
}

#[test]
fn grant_and_revoke_messages_follow_the_vectors() {
    let vectors = vectors();
    let message = grant::grant_message(
        &vectors.grant.granter,
        &vectors.grant.grantee,
        &vectors.grant.allowance.allowance(),
    )
    .unwrap();
    assert_eq!(hex::encode(message.encode_to_vec()), vectors.grant.message);

    let message = grant::revoke_message(&vectors.revoke.granter, &vectors.revoke.grantee);
    assert_eq!(hex::encode(message.encode_to_vec()), vectors.revoke.message);
}

#[test]
fn the_vectors_come_from_the_generator() {
    let sdk = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let status = std::process::Command::new("python3")
        .args(["-B", "testdata/gen/grant.py", "--check"])
        .current_dir(sdk)
        .status()
        .expect("python3 uruchamia generator wektorów");
    assert!(
        status.success(),
        "testdata/grant/vectors.json różni się od generatora"
    );
}

/// `PeriodicAllowance` grantu ma bajty, które Cosmos daje z tych samych pól: `Marshal`
/// z `cosmossdk.io/x/feegrant` v0.2.0 (wersja węzła aury) dla limitów 5 uakt i okresu godziny
/// koduje `period_reset` jako czas zerowy Go. Węzeł oddaje transakcję grantu tak zakodowaną, więc
/// tylko taki grant ma po wysłaniu ten sam skrót co bajty z `GetTx`.
#[test]
fn a_periodic_allowance_has_the_bytes_of_cosmos() {
    let from_cosmos =
        "0a0b0a090a0475616b74120135120308901c1a090a0475616b741201352a0b088092b8c398feffffff01";
    let any = grant::allowance(&Allowance {
        denom: "uakt".to_owned(),
        spend_limit: 5,
        period_seconds: 3600,
        period_limit: 5,
    })
    .unwrap();
    let bytes: String = any.value.iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(bytes.contains(from_cosmos), "{bytes}");
}
