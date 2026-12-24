//! Wiadomości wdrożenia na wektorach `testdata/deployment/vectors.json` z typów Akasha.

use std::collections::BTreeMap;

use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::deployment::{AMOUNTS, Message, MessageError};
use aura_chain_sdk::manifest::Order;
use aura_chain_sdk::proto::akash::base::deposit::v1::{Deposit, Source};
use aura_chain_sdk::proto::akash::deployment::v1beta4::{GroupSpec, MsgCreateDeployment};
use aura_chain_sdk::proto::akash::escrow::v1::{
    DepositAuthorization, MsgAccountDeposit, deposit_authorization,
};
use aura_chain_sdk::proto::akash::market::v1beta5::{MsgCloseLease, MsgCreateLease};
use aura_chain_sdk::proto::cosmos::authz::v1beta1::{MsgGrant, MsgRevoke};
use aura_chain_sdk::proto::cosmos::base::v1beta1::Coin;
use buffa::{Message as _, MessageName, UnknownField, UnknownFieldData};
use buffa_types::google::protobuf::Any;
use mirrorboards_chain_sdk::tx;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[serde(rename = "description")]
    _description: String,
    tenant: String,
    payer: String,
    lease: String,
    dseq: u64,
    group: String,
    hash: String,
    deposit: u64,
    limit: u64,
    expires_at: u64,
    messages: BTreeMap<String, String>,
}

impl Vectors {
    fn read() -> Self {
        serde_json::from_str(include_str!("../../testdata/deployment/vectors.json")).unwrap()
    }

    fn any(&self, name: &str) -> Any {
        Any::decode_from_slice(&hex::decode(&self.messages[name]).unwrap()).unwrap()
    }

    fn message(&self, name: &str) -> Message {
        let (owner, dseq) = (self.tenant.clone(), self.dseq);
        let manifest_hash = hex::decode(&self.hash).unwrap().try_into().unwrap();
        let (granter, grantee) = (self.payer.clone(), self.tenant.clone());
        match name {
            "create" => {
                let group = hex::decode(&self.group).unwrap();
                Message::Create {
                    owner,
                    dseq,
                    order: Order::of(&GroupSpec::decode_from_slice(&group).unwrap()).unwrap(),
                    manifest_hash,
                    deposit: self.deposit,
                }
            }
            "update" => Message::Update {
                owner,
                dseq,
                manifest_hash,
            },
            "close" => Message::Close { owner, dseq },
            "deposit" => Message::Deposit {
                owner,
                dseq,
                amount: self.deposit,
            },
            "lease" => Message::Lease(Lease::parse(&self.lease).unwrap()),
            "grant" => Message::Grant {
                granter,
                grantee,
                limit: self.limit,
                expires_at: self.expires_at,
            },
            "revoke" => Message::Revoke { granter, grantee },
            name => panic!("{name}"),
        }
    }
}

/// Every message has the bytes of Akash and is read back from them.
#[test]
fn the_messages_are_the_ones_of_akash() {
    let vectors = Vectors::read();
    assert_eq!(vectors.messages.len(), 7);
    for (name, encoded) in &vectors.messages {
        let message = vectors.message(name);
        assert_eq!(
            &hex::encode(message.any().unwrap().encode_to_vec()),
            encoded,
            "{name}"
        );
        assert_eq!(Message::read(&vectors.any(name)), Ok(message.clone()));
        let signer = if matches!(name.as_str(), "grant" | "revoke") {
            &vectors.payer
        } else {
            &vectors.tenant
        };
        assert_eq!(message.signer(), signer, "{name}");
    }
}

/// Zmienia wiadomość typu `M` w `any`.
fn changed<M: buffa::Message + MessageName + Default>(
    any: &Any,
    change: impl FnOnce(&mut M),
) -> Any {
    let mut message = M::decode_from_slice(&any.value).unwrap();
    change(&mut message);
    let changed = tx::message(&message);
    assert_ne!(&changed, any);
    changed
}

fn coin(denom: &str, amount: &str) -> Coin {
    Coin {
        denom: denom.into(),
        amount: amount.into(),
        ..Default::default()
    }
}

/// Whatever the shape does not say is refused, also when it stands deep in the message.
#[test]
fn a_message_of_another_shape_is_refused() {
    let vectors = Vectors::read();
    let unknown = || UnknownField {
        number: 99,
        data: UnknownFieldData::Varint(1),
    };

    let create = |change: fn(&mut MsgCreateDeployment)| changed(&vectors.any("create"), change);
    let deposit = |change: fn(&mut Deposit)| {
        changed(
            &vectors.any("deposit"),
            |message: &mut MsgAccountDeposit| {
                change(message.deposit.get_or_insert_default());
            },
        )
    };
    let grant = |change: fn(&mut DepositAuthorization)| {
        changed(&vectors.any("grant"), |message: &mut MsgGrant| {
            let grant = message.grant.get_or_insert_default();
            let authorization = grant.authorization.get_or_insert_default();
            *authorization = changed(authorization, change);
        })
    };
    let mut cases = vec![
        ("no group", create(|message| message.groups.clear())),
        (
            "two groups",
            create(|message| message.groups.push(message.groups[0].clone())),
        ),
        ("a short hash", create(|message| _ = message.hash.pop())),
        (
            "a reclamation",
            create(|message| _ = message.reclamation.get_or_insert_default()),
        ),
        ("no source", deposit(|deposit| deposit.sources.clear())),
        (
            "the money of the tenant",
            deposit(|deposit| deposit.sources = vec![Source::balance.into()]),
        ),
        (
            "the money of the tenant after the grant",
            deposit(|deposit| deposit.sources.push(Source::balance.into())),
        ),
        (
            "another coin",
            deposit(|deposit| deposit.amount = coin("uakt", "1").into()),
        ),
        (
            "an amount with a zero in front",
            deposit(|deposit| deposit.amount = coin("uact", "01").into()),
        ),
        (
            "the scope of bids",
            changed(
                &vectors.any("deposit"),
                |message: &mut MsgAccountDeposit| {
                    message.id.get_or_insert_default().scope =
                        aura_chain_sdk::proto::akash::escrow::id::v1::Scope::bid.into();
                },
            ),
        ),
        (
            "the account of somebody else",
            changed(
                &vectors.any("deposit"),
                |message: &mut MsgAccountDeposit| {
                    message.signer = vectors.payer.clone();
                },
            ),
        ),
        (
            "a bid with a number",
            changed(&vectors.any("lease"), |message: &mut MsgCreateLease| {
                message.bid_id.get_or_insert_default().bseq = 1;
            }),
        ),
        (
            "a grant for bids",
            grant(|grant| grant.scopes.push(deposit_authorization::Scope::bid.into())),
        ),
        (
            "a grant without a scope",
            grant(|grant| grant.scopes.clear()),
        ),
        (
            "two limits",
            grant(|grant| grant.spend_limits.push(coin("uakt", "1"))),
        ),
        (
            "an old limit",
            grant(|grant| grant.spend_limit = coin("uakt", "1").into()),
        ),
        (
            "an old limit without a coin",
            grant(|grant| grant.spend_limit = coin("", "0").into()),
        ),
        (
            "a grant without an end",
            changed(&vectors.any("grant"), |message: &mut MsgGrant| {
                message.grant.get_or_insert_default().expiration = None.into();
            }),
        ),
        (
            "a part of a second",
            changed(&vectors.any("grant"), |message: &mut MsgGrant| {
                let grant = message.grant.get_or_insert_default();
                grant.expiration.get_or_insert_default().nanos = 1;
            }),
        ),
        (
            "a revocation of something else",
            changed(&vectors.any("revoke"), |message: &mut MsgRevoke| {
                message.msg_type_url = "/cosmos.bank.v1beta1.MsgSend".into();
            }),
        ),
        (
            "an unknown field of a coin",
            changed(
                &vectors.any("create"),
                |message: &mut MsgCreateDeployment| {
                    let deposit = message.deposit.get_or_insert_default();
                    deposit
                        .amount
                        .get_or_insert_default()
                        .__buffa_unknown_fields
                        .push(unknown());
                },
            ),
        ),
    ];
    for name in vectors.messages.keys() {
        let mut any = vectors.any(name);
        any.value = [&any.value[..], &[0x98, 0x06, 0x01]].concat().into();
        cases.push(("an unknown field behind", any));
        let mut any = vectors.any(name);
        any.__buffa_unknown_fields.push(unknown());
        cases.push(("an unknown field of the Any", any));
        let mut any = vectors.any(name);
        any.value.truncate(any.value.len() - 1);
        cases.push(("a byte short", any));
    }
    for (name, any) in cases {
        assert!(
            matches!(Message::read(&any), Err(MessageError::Shape(_))),
            "{name}: {:?}",
            Message::read(&any)
        );
    }

    let another = tx::message(&MsgCloseLease::default());
    assert_eq!(
        Message::read(&another),
        Err(MessageError::Another(another.type_url.clone()))
    );
}

/// A grant of an authorization that is not a deposit authorization is refused by its kind,
/// before its value is read: the generic authorization of any message, with or without a value.
/// The refusal names only the kind.
#[test]
fn a_grant_of_another_authorization_is_refused_by_its_kind() {
    let vectors = Vectors::read();
    const GENERIC: &str = "/cosmos.authz.v1beta1.GenericAuthorization";
    let message = "/aura.catalog.v1.MsgBindServiceRequest";
    for value in [
        Vec::new(),
        // `GenericAuthorization { msg }`: field 1 is the kind of message.
        [
            &[0x0a, u8::try_from(message.len()).unwrap()],
            message.as_bytes(),
        ]
        .concat(),
    ] {
        let grant = changed(&vectors.any("grant"), |grant: &mut MsgGrant| {
            let authorization = grant
                .grant
                .get_or_insert_default()
                .authorization
                .get_or_insert_default();
            authorization.type_url = GENERIC.into();
            authorization.value = value.clone().into();
        });
        let refused = Message::read(&grant);
        assert_eq!(
            refused,
            Err(MessageError::Authorization(GENERIC.to_owned()))
        );
        assert!(!refused.unwrap_err().to_string().contains("MsgBindService"));
    }
}

/// The ranges hold when a message is made and when it is read.
#[test]
fn a_field_out_of_its_range_is_refused() {
    let vectors = Vectors::read();
    let owner = || vectors.tenant.clone();
    // 100 ACT: tyle najwyżej podpisze skarbiec (AF-Q287).
    assert_eq!(AMOUNTS, 1..=100_000_000);
    let most = *AMOUNTS.end();
    let refused = |message: Message| message.any().unwrap_err();

    for amount in [0, most + 1] {
        assert_eq!(
            refused(Message::Deposit {
                owner: owner(),
                dseq: 1,
                amount
            }),
            MessageError::Amount(amount)
        );
        assert_eq!(
            refused(Message::Grant {
                granter: vectors.payer.clone(),
                grantee: owner(),
                limit: amount,
                expires_at: 1
            }),
            MessageError::Amount(amount)
        );
        let Message::Create {
            owner,
            dseq,
            order,
            manifest_hash,
            ..
        } = vectors.message("create")
        else {
            panic!("a new deployment")
        };
        assert_eq!(
            refused(Message::Create {
                owner,
                dseq,
                order,
                manifest_hash,
                deposit: amount
            }),
            MessageError::Amount(amount)
        );
    }
    assert!(
        Message::Deposit {
            owner: owner(),
            dseq: 1,
            amount: most
        }
        .any()
        .is_ok()
    );
    assert_eq!(
        refused(Message::Close {
            owner: owner(),
            dseq: 0
        }),
        MessageError::Number
    );
    assert_eq!(
        refused(Message::Close {
            owner: "akash1".into(),
            dseq: 1
        }),
        MessageError::Address("akash1".into())
    );
    assert_eq!(
        refused(Message::Revoke {
            granter: owner(),
            grantee: owner()
        }),
        MessageError::Itself
    );
    for (granter, grantee) in [(owner(), "akash1".into()), ("akash1".into(), owner())] {
        assert_eq!(
            refused(Message::Revoke { granter, grantee }),
            MessageError::Address("akash1".into())
        );
    }
    assert_eq!(
        refused(Message::Grant {
            granter: vectors.payer.clone(),
            grantee: owner(),
            limit: 1,
            expires_at: u64::MAX
        }),
        MessageError::Time
    );

    let large = changed(
        &vectors.any("deposit"),
        |message: &mut MsgAccountDeposit| {
            let deposit = message.deposit.get_or_insert_default();
            deposit.amount = coin("uact", &(most + 1).to_string()).into();
        },
    );
    assert_eq!(Message::read(&large), Err(MessageError::Amount(most + 1)));
}
