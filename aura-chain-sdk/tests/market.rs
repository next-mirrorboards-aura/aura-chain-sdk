//! Klucze i dowody wpisów rynku najmów na wspólnych wektorach `testdata/market/vectors.json`.

use std::collections::BTreeMap;

use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::market::{
    self, ClosedBy, Escrow, FeeGrant, GroupState, LeaseState, MarketError, PeriodicFees, Price,
};
use mirrorboards_chain_sdk::proof::{Op, Proven};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Vectors {
    root: String,
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    kind: String,
    #[serde(default)]
    owner: String,
    #[serde(default)]
    dseq: u64,
    #[serde(default)]
    gseq: u32,
    #[serde(default)]
    lease: String,
    #[serde(default)]
    provider: String,
    #[serde(default)]
    auditor: String,
    #[serde(default)]
    serial: String,
    #[serde(default)]
    payer: String,
    #[serde(default)]
    denom: String,
    proof: Proof,
    want: Value,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
struct Proof {
    store: String,
    key: String,
    ops: Vec<ProofOp>,
    value: Option<String>,
}

#[derive(Deserialize)]
struct ProofOp {
    r#type: String,
    key: String,
    data: String,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("../../testdata/market/vectors.json")).unwrap()
}

fn proven(proof: &Proof) -> Proven {
    Proven {
        value: hex::decode(proof.value.as_deref().unwrap_or_default()).unwrap(),
        ops: proof
            .ops
            .iter()
            .map(|op| Op {
                kind: op.r#type.clone(),
                key: hex::decode(&op.key).unwrap(),
                data: hex::decode(&op.data).unwrap(),
            })
            .collect(),
    }
}

fn texts(amounts: &BTreeMap<String, u128>) -> BTreeMap<&str, String> {
    amounts
        .iter()
        .map(|(denom, amount)| (denom.as_str(), amount.to_string()))
        .collect()
}

impl Entry {
    /// Magazyn i klucz, o który pyta czytający.
    fn asks(&self) -> (&'static str, Vec<u8>) {
        match self.kind.as_str() {
            "deployment" => (
                market::DEPLOYMENT_STORE,
                market::deployment_key(&self.owner, self.dseq).unwrap(),
            ),
            "group" => (
                market::DEPLOYMENT_STORE,
                market::group_key(&self.owner, self.dseq, self.gseq).unwrap(),
            ),
            "lease" => (
                market::MARKET_STORE,
                market::lease_key(&Lease::parse(&self.lease).unwrap()),
            ),
            "bid" => (
                market::MARKET_STORE,
                market::bid_key(&Lease::parse(&self.lease).unwrap()),
            ),
            "balance" => (
                market::BANK_STORE,
                market::balance_key(&self.owner, &self.denom).unwrap(),
            ),
            "escrow" => (
                market::ESCROW_STORE,
                market::escrow_key(&self.owner, self.dseq).unwrap(),
            ),
            "host" => (
                market::PROVIDER_STORE,
                market::provider_key(&self.provider).unwrap(),
            ),
            "attributes" => (
                market::AUDIT_STORE,
                market::attributes_key(&self.provider, &self.auditor).unwrap(),
            ),
            "certificate" => (
                market::CERTIFICATE_STORE,
                market::certificate_key(&self.provider, &self.serial()).unwrap(),
            ),
            "deposit_grant" => (
                market::AUTHZ_STORE,
                market::deposit_grant_key(&self.payer, &self.owner).unwrap(),
            ),
            "fee_grant" => (
                market::FEEGRANT_STORE,
                market::fee_grant_key(&self.payer, &self.owner).unwrap(),
            ),
            "least_deposits" => (
                market::DEPLOYMENT_STORE,
                market::deployment_params_key().to_vec(),
            ),
            kind => panic!("{kind}"),
        }
    }

    fn serial(&self) -> Vec<u8> {
        hex::decode(&self.serial).unwrap()
    }

    /// Wpis przeczytany z dowodem względem `root`, w zapisie wektorów.
    fn read(&self, root: &[u8], proven: &Proven) -> Result<Value, MarketError> {
        let read = match self.kind.as_str() {
            "deployment" => {
                market::proven_deployment(root, &self.owner, self.dseq, proven)?.map(|deployment| {
                    json!({
                        "active": deployment.active,
                        "manifest_hash": hex::encode(deployment.manifest_hash),
                    })
                })
            }
            "group" => market::proven_group(root, &self.owner, self.dseq, self.gseq, proven)?.map(
                |group| {
                    let state = match group.state {
                        GroupState::Open => "open",
                        GroupState::Paused => "paused",
                        GroupState::InsufficientFunds => "insufficient_funds",
                        GroupState::Closed => "closed",
                    };
                    json!({"state": state, "attributes": group.attributes})
                },
            ),
            "lease" => {
                let lease = Lease::parse(&self.lease).unwrap();
                market::proven_lease(root, &lease, proven)?.map(|leased| {
                    let mut read = json!({
                        "denom": leased.price.denom,
                        "amount": leased.price.amount.to_string(),
                    });
                    read["state"] = match leased.state {
                        LeaseState::Active => "active",
                        LeaseState::Reclaiming { deadline } => {
                            read["deadline"] = deadline.into();
                            "reclaiming"
                        }
                        LeaseState::InsufficientFunds => "insufficient_funds",
                        LeaseState::Closed { by } => {
                            read["by"] = match by {
                                ClosedBy::Tenant => "tenant",
                                ClosedBy::Provider => "provider",
                                ClosedBy::Unknown => "unknown",
                            }
                            .into();
                            "closed"
                        }
                    }
                    .into();
                    read
                })
            }
            "bid" => {
                let lease = Lease::parse(&self.lease).unwrap();
                market::proven_bid(root, &lease, proven)?.map(|bid| {
                    json!({
                        "open": bid.open,
                        "denom": bid.price.denom,
                        "amount": bid.price.amount.to_string(),
                    })
                })
            }
            "balance" => Some(
                market::proven_balance(root, &self.owner, &self.denom, proven)?
                    .to_string()
                    .into(),
            ),
            "escrow" => {
                market::proven_escrow(root, &self.owner, self.dseq, proven)?.map(|escrow| {
                    let funds: BTreeMap<_, _> = escrow
                        .funds
                        .iter()
                        .map(|(denom, amount)| (denom, amount.to_string()))
                        .collect();
                    let deposits: Vec<_> = escrow
                        .deposits
                        .iter()
                        .map(|deposit| {
                            json!({
                                "owner": deposit.owner,
                                "granted": deposit.granted,
                                "denom": deposit.left.denom,
                                "amount": deposit.left.amount.to_string(),
                            })
                        })
                        .collect();
                    json!({
                        "settled_at": escrow.settled_at,
                        "funds": funds,
                        "deposits": deposits,
                    })
                })
            }
            "host" => market::proven_host(root, &self.provider, proven)?.map(Value::from),
            "attributes" => market::proven_attributes(root, &self.provider, &self.auditor, proven)?
                .map(|attributes| json!(attributes)),
            "certificate" => {
                market::proven_certificate(root, &self.provider, &self.serial(), proven)?
                    .map(|der| hex::encode(der).into())
            }
            "deposit_grant" => {
                market::proven_deposit_grant(root, &self.payer, &self.owner, proven)?.map(|grant| {
                    json!({
                        "deployments": grant.deployments,
                        "limits": texts(&grant.limits),
                        "expires_at": grant.expires_at,
                    })
                })
            }
            "fee_grant" => {
                market::proven_fee_grant(root, &self.payer, &self.owner, proven)?.map(|grant| {
                    match grant {
                        FeeGrant::Another => "another".into(),
                        FeeGrant::Vault(fees) => json!({
                            "denom": fees.denom,
                            "left": fees.left.to_string(),
                            "period_limit": fees.period_limit.to_string(),
                            "period_left": fees.period_left.to_string(),
                            "period_ends_at": fees.period_ends_at,
                        }),
                    }
                })
            }
            "least_deposits" => Some(json!(texts(&market::proven_least_deposits(root, proven)?))),
            kind => panic!("{kind}"),
        };
        Ok(read.unwrap_or(Value::Null))
    }
}

/// Every entry is read under the root of the block as the keepers of the node read it, and an entry
/// that says nothing certain is refused by its reason.
#[test]
fn the_market_is_read_with_its_proof() {
    let vectors = vectors();
    let root = hex::decode(&vectors.root).unwrap();
    for entry in &vectors.entries {
        let (store, key) = entry.asks();
        assert_eq!(store, entry.proof.store, "{}", entry.name);
        assert_eq!(hex::encode(key), entry.proof.key, "{}", entry.name);

        let read = entry.read(&root, &proven(&entry.proof));
        match entry.error.as_str() {
            "" => assert_eq!(read.as_ref(), Ok(&entry.want), "{}", entry.name),
            "undecodable" => assert_eq!(read, Err(MarketError::Undecodable), "{}", entry.name),
            "another_entry" => assert_eq!(read, Err(MarketError::AnotherEntry), "{}", entry.name),
            error => panic!("{error}"),
        }
    }
}

/// A node cannot hide an entry, answer with the entry of another question or prove it against
/// another block.
#[test]
fn an_answer_the_proof_does_not_prove_is_refused() {
    let vectors = vectors();
    let root = hex::decode(&vectors.root).unwrap();
    let refused = |entry: &Entry, root: &[u8], proven: &Proven| {
        matches!(entry.read(root, proven), Err(MarketError::Proof(_)))
    };
    for entry in vectors
        .entries
        .iter()
        .filter(|entry| entry.error.is_empty())
    {
        let honest = proven(&entry.proof);
        assert!(refused(entry, &[7; 32], &honest), "{}", entry.name);

        let mut other = honest.clone();
        if other.value.is_empty() {
            other.value = vec![8, 1];
        } else {
            other.value.clear();
        }
        assert!(refused(entry, &root, &other), "{}", entry.name);

        for another in vectors.entries.iter().filter(|another| {
            another.kind == entry.kind
                && another.proof.value.is_some()
                && another.name != entry.name
        }) {
            assert!(
                refused(entry, &root, &proven(&another.proof)),
                "{} for {}",
                another.name,
                entry.name
            );
        }
    }
}

#[test]
fn a_key_needs_an_address_of_aura() {
    let good = "akash1s3x2yhc4qf59gf53hwsnhkh7gqa3eryxutp665";
    assert!(market::attributes_key(good, good).is_ok());
    for bad in [
        "",
        "akash1",
        "cosmos1s3x2yhc4qf59gf53hwsnhkh7gqa3eryxutp665",
    ] {
        assert_eq!(market::provider_key(bad), Err(MarketError::NotAnAddress));
        assert_eq!(
            market::deployment_key(bad, 7),
            Err(MarketError::NotAnAddress)
        );
        assert_eq!(market::escrow_key(bad, 7), Err(MarketError::NotAnAddress));
        assert_eq!(market::group_key(bad, 7, 1), Err(MarketError::NotAnAddress));
        assert_eq!(
            market::attributes_key(good, bad),
            Err(MarketError::NotAnAddress)
        );
    }
}

#[test]
fn a_serial_number_has_one_form() {
    let owner = "akash1s3x2yhc4qf59gf53hwsnhkh7gqa3eryxutp665";
    let key = market::certificate_key(owner, &[1, 0]).unwrap();
    assert!(key.ends_with(&[2, 1, 0]));
    assert!(market::certificate_key(owner, &[1; 40]).is_ok());
    for bad in [&[][..], &[0], &[0, 1], &[1; 41], &[1; 300]] {
        assert_eq!(
            market::certificate_key(owner, bad),
            Err(MarketError::NotASerial)
        );
    }
    assert_eq!(
        market::certificate_key("akash1", &[1]),
        Err(MarketError::NotAnAddress)
    );
}

#[test]
fn an_account_pays_for_whole_blocks_from_its_settlement() {
    let price = |amount| Price {
        denom: "uact".into(),
        amount,
    };
    let account = |denom: &str, amount| Escrow {
        settled_at: 40,
        funds: BTreeMap::from([(denom.to_owned(), amount)]),
        deposits: Vec::new(),
    };
    assert_eq!(account("uact", 25).paid_until(&price(10)), 42);
    assert_eq!(account("uact", 9).paid_until(&price(10)), 40);
    assert_eq!(account("uakt", 25).paid_until(&price(10)), 40);
    assert_eq!(account("uact", 25).paid_until(&price(0)), u64::MAX);
    let paying = |height| account("uact", 25).pays_at(&price(10), height);
    assert!(paying(42));
    assert!(!paying(43));
    assert_eq!(account("uact", u128::MAX).paid_until(&price(1)), u64::MAX);
}

#[test]
fn a_fee_grant_pays_the_smaller_of_its_period_and_the_whole() {
    let fees = |left, period_left| PeriodicFees {
        denom: "uakt".into(),
        left,
        period_limit: 100,
        period_left,
        period_ends_at: 50,
    };
    assert_eq!(fees(1000, 30).pays_at(49), 30);
    assert_eq!(fees(1000, 30).pays_at(50), 100);
    assert_eq!(fees(20, 30).pays_at(49), 20);
    assert_eq!(fees(20, 30).pays_at(50), 20);
}
