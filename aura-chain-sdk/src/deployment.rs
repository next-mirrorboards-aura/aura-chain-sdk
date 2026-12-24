//! Wiadomości wdrożenia na rynku Akasha, które podpisuje skarbiec, i przydział depozytu, z którego
//! najemca je opłaca (`akash.escrow.v1.DepositAuthorization` w `cosmos.authz.v1beta1`).
//!
//! Każda wiadomość ma jeden kształt: [`Message::any`] go buduje, a [`Message::read`] przyjmuje
//! tylko te same bajty, więc pole spoza kształtu na dowolnym poziomie to odmowa. Wektory
//! `testdata/deployment/vectors.json` zapisuje test Go z typów Akasha i cosmos-sdk.

use std::ops::RangeInclusive;

use buffa::{Message as _, MessageName};
use buffa_types::google::protobuf::{Any, Timestamp};
use mirrorboards_chain_sdk::tx;

use crate::account;
use crate::cell::lease::Lease;
use crate::manifest::{DENOM, ManifestError, Order};
use crate::proto::akash::base::deposit::v1::{Deposit, Source};
use crate::proto::akash::deployment::v1::DeploymentID;
use crate::proto::akash::deployment::v1beta4::{
    MsgCloseDeployment, MsgCreateDeployment, MsgUpdateDeployment,
};
use crate::proto::akash::escrow::id::v1::{Account, Scope};
use crate::proto::akash::escrow::v1::{
    DepositAuthorization, MsgAccountDeposit, deposit_authorization,
};
use crate::proto::akash::market::v1::BidID;
use crate::proto::akash::market::v1beta5::MsgCreateLease;
use crate::proto::cosmos::authz::v1beta1::{Grant, MsgGrant, MsgRevoke};
use crate::proto::cosmos::base::v1beta1::Coin;

/// Kwoty depozytu i limitu przydziału, w [`DENOM`]: do 100 ACT.
pub const AMOUNTS: RangeInclusive<u64> = 1..=100_000_000;

/// Moneta przestarzałego pola `spend_limit` przydziału, które Akash każe zostawić z zerem.
const OLD_LIMIT_DENOM: &str = "uakt";

/// Wiadomość wdrożenia albo przydziału jego depozytu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Zakłada wdrożenie z depozytem z przydziału.
    Create {
        /// Najemca.
        owner: String,
        /// Numer wdrożenia.
        dseq: u64,
        /// Zlecenie jedynej grupy.
        order: Order,
        /// Skrót manifestu.
        manifest_hash: [u8; 32],
        /// Depozyt w [`DENOM`].
        deposit: u64,
    },
    /// Zmienia manifest wdrożenia.
    Update {
        /// Najemca.
        owner: String,
        /// Numer wdrożenia.
        dseq: u64,
        /// Skrót nowego manifestu.
        manifest_hash: [u8; 32],
    },
    /// Zamyka wdrożenie z jego najmem.
    Close {
        /// Najemca.
        owner: String,
        /// Numer wdrożenia.
        dseq: u64,
    },
    /// Doładowuje wdrożenie z przydziału.
    Deposit {
        /// Najemca.
        owner: String,
        /// Numer wdrożenia.
        dseq: u64,
        /// Kwota w [`DENOM`].
        amount: u64,
    },
    /// Przyjmuje ofertę providera.
    Lease(Lease),
    /// Pozwala najemcy opłacać depozyty wdrożeń z konta płatnika.
    Grant {
        /// Płatnik.
        granter: String,
        /// Najemca.
        grantee: String,
        /// Limit w [`DENOM`].
        limit: u64,
        /// Koniec przydziału w sekundach Unix.
        expires_at: u64,
    },
    /// Odwołuje przydział.
    Revoke {
        /// Płatnik.
        granter: String,
        /// Najemca.
        grantee: String,
    },
}

/// Powód odmowy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MessageError {
    /// To nie wiadomość z tego modułu.
    #[error("{0} is not a message of a deployment")]
    Another(String),
    /// Wiadomość mówi co innego, niż umie jej kształt.
    #[error("the {0} says something other than x would send")]
    Shape(&'static str),
    /// Grant authz daje autoryzację innego rodzaju niż przydział depozytu; w błędzie jest tylko
    /// jej rodzaj (`type_url`), bez treści.
    #[error("the grant gives {0}, which is not a deposit authorization")]
    Authorization(String),
    /// Najemca albo płatnik nie jest adresem konta aury.
    #[error("{0:?} is not an aura account address")]
    Address(String),
    /// Płatnik daje przydział sobie.
    #[error("an account does not grant a deposit to itself")]
    Itself,
    /// Numer wdrożenia to 0.
    #[error("a deployment has a number from 1")]
    Number,
    /// Kwota poza [`AMOUNTS`].
    #[error(
        "the amount {0}{DENOM} is not from {first} to {last}",
        first = AMOUNTS.start(),
        last = AMOUNTS.end()
    )]
    Amount(u64),
    /// Koniec przydziału nie mieści się w czasie łańcucha.
    #[error("the end of the grant is not a time")]
    Time,
    /// Zlecenie, którego nie można złożyć.
    #[error(transparent)]
    Order(#[from] ManifestError),
}

impl Message {
    /// Wiadomość gotowa do transakcji.
    ///
    /// # Errors
    ///
    /// [`MessageError`] pierwszego pola poza zakresem.
    pub fn any(&self) -> Result<Any, MessageError> {
        Ok(match self {
            Self::Create {
                owner,
                dseq,
                order,
                manifest_hash,
                deposit,
            } => tx::message(&MsgCreateDeployment {
                id: deployment(owner, *dseq)?.into(),
                groups: vec![order.group()?],
                hash: manifest_hash.to_vec(),
                deposit: granted(*deposit)?.into(),
                ..Default::default()
            }),
            Self::Update {
                owner,
                dseq,
                manifest_hash,
            } => tx::message(&MsgUpdateDeployment {
                id: deployment(owner, *dseq)?.into(),
                hash: manifest_hash.to_vec(),
                ..Default::default()
            }),
            Self::Close { owner, dseq } => tx::message(&MsgCloseDeployment {
                id: deployment(owner, *dseq)?.into(),
                ..Default::default()
            }),
            Self::Deposit {
                owner,
                dseq,
                amount,
            } => {
                let id = deployment(owner, *dseq)?;
                tx::message(&MsgAccountDeposit {
                    signer: owner.clone(),
                    id: Account {
                        scope: Scope::deployment.into(),
                        xid: format!("{}/{}", id.owner, id.dseq),
                        ..Default::default()
                    }
                    .into(),
                    deposit: granted(*amount)?.into(),
                    ..Default::default()
                })
            }
            // `bseq` zostaje 0: innego łańcuch nie przyjmuje.
            Self::Lease(lease) => tx::message(&MsgCreateLease {
                bid_id: BidID {
                    owner: lease.owner().to_owned(),
                    dseq: lease.dseq(),
                    gseq: lease.gseq(),
                    oseq: lease.oseq(),
                    provider: lease.provider().to_owned(),
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            }),
            Self::Grant {
                granter,
                grantee,
                limit,
                expires_at,
            } => {
                parties(granter, grantee)?;
                let authorization = DepositAuthorization {
                    spend_limit: coin(OLD_LIMIT_DENOM, 0).into(),
                    scopes: vec![deposit_authorization::Scope::deployment.into()],
                    spend_limits: vec![coin(DENOM, amount(*limit)?)],
                    ..Default::default()
                };
                tx::message(&MsgGrant {
                    granter: granter.clone(),
                    grantee: grantee.clone(),
                    grant: Grant {
                        authorization: tx::message(&authorization).into(),
                        expiration: Timestamp {
                            seconds: i64::try_from(*expires_at).map_err(|_| MessageError::Time)?,
                            ..Default::default()
                        }
                        .into(),
                        ..Default::default()
                    }
                    .into(),
                    ..Default::default()
                })
            }
            Self::Revoke { granter, grantee } => {
                parties(granter, grantee)?;
                tx::message(&MsgRevoke {
                    granter: granter.clone(),
                    grantee: grantee.clone(),
                    msg_type_url: url::<MsgAccountDeposit>(),
                    ..Default::default()
                })
            }
        })
    }

    /// Wiadomość, z której [`Message::any`] robi dokładnie `any`.
    ///
    /// # Errors
    ///
    /// [`MessageError::Another`] przy innym typie, [`MessageError::Authorization`] przy grancie
    /// autoryzacji innego rodzaju niż przydział depozytu, [`MessageError::Shape`] przy innych
    /// bajtach i błąd [`Message::any`] przy polu poza zakresem.
    pub fn read(any: &Any) -> Result<Self, MessageError> {
        type Read = fn(&[u8]) -> Option<Message>;
        let readers: [(String, &'static str, Read); 7] = [
            (url::<MsgCreateDeployment>(), "new deployment", create),
            (
                url::<MsgUpdateDeployment>(),
                "change of a deployment",
                update,
            ),
            (url::<MsgCloseDeployment>(), "end of a deployment", close),
            (url::<MsgAccountDeposit>(), "deposit", deposit),
            (url::<MsgCreateLease>(), "lease", lease),
            (url::<MsgGrant>(), "grant of a deposit", grant),
            (url::<MsgRevoke>(), "revocation of a grant", revoke),
        ];
        let (_, name, read) = readers
            .iter()
            .find(|(url, ..)| *url == any.type_url)
            .ok_or_else(|| MessageError::Another(any.type_url.clone()))?;
        if any.type_url == url::<MsgGrant>()
            && let Some(kind) = authorization_kind(&any.value)
            && kind != url::<DepositAuthorization>()
        {
            return Err(MessageError::Authorization(kind));
        }
        let message = read(&any.value).ok_or(MessageError::Shape(name))?;
        if message.any()? != *any {
            return Err(MessageError::Shape(name));
        }
        Ok(message)
    }

    /// Konto, które podpisuje wiadomość.
    pub fn signer(&self) -> &str {
        match self {
            Self::Create { owner, .. }
            | Self::Update { owner, .. }
            | Self::Close { owner, .. }
            | Self::Deposit { owner, .. } => owner,
            Self::Lease(lease) => lease.owner(),
            Self::Grant { granter, .. } | Self::Revoke { granter, .. } => granter,
        }
    }
}

fn url<M: MessageName>() -> String {
    format!("/{}", M::FULL_NAME)
}

fn deployment(owner: &str, dseq: u64) -> Result<DeploymentID, MessageError> {
    if !account::is_address(owner) {
        return Err(MessageError::Address(owner.to_owned()));
    }
    if dseq == 0 {
        return Err(MessageError::Number);
    }
    Ok(DeploymentID {
        owner: owner.to_owned(),
        dseq,
        ..Default::default()
    })
}

fn parties(granter: &str, grantee: &str) -> Result<(), MessageError> {
    if let Some(bad) = [granter, grantee]
        .into_iter()
        .find(|address| !account::is_address(address))
    {
        return Err(MessageError::Address(bad.to_owned()));
    }
    if granter == grantee {
        return Err(MessageError::Itself);
    }
    Ok(())
}

fn amount(amount: u64) -> Result<u64, MessageError> {
    if !AMOUNTS.contains(&amount) {
        return Err(MessageError::Amount(amount));
    }
    Ok(amount)
}

fn coin(denom: &str, amount: u64) -> Coin {
    Coin {
        denom: denom.to_owned(),
        amount: amount.to_string(),
        ..Default::default()
    }
}

/// Depozyt wyłącznie z przydziału: bez niego łańcuch sięgnąłby po środki najemcy.
fn granted(value: u64) -> Result<Deposit, MessageError> {
    Ok(Deposit {
        amount: coin(DENOM, amount(value)?).into(),
        sources: vec![Source::grant.into()],
        ..Default::default()
    })
}

/// Kwota depozytu; reszty jego kształtu pilnuje porównanie w [`Message::read`].
fn deposited(deposit: Option<&Deposit>) -> Option<u64> {
    deposit?.amount.as_option()?.amount.parse().ok()
}

fn create(bytes: &[u8]) -> Option<Message> {
    let message = MsgCreateDeployment::decode_from_slice(bytes).ok()?;
    let id = message.id.as_option()?;
    Some(Message::Create {
        owner: id.owner.clone(),
        dseq: id.dseq,
        order: Order::of(message.groups.first()?)?,
        manifest_hash: message.hash.as_slice().try_into().ok()?,
        deposit: deposited(message.deposit.as_option())?,
    })
}

fn update(bytes: &[u8]) -> Option<Message> {
    let message = MsgUpdateDeployment::decode_from_slice(bytes).ok()?;
    let id = message.id.as_option()?;
    Some(Message::Update {
        owner: id.owner.clone(),
        dseq: id.dseq,
        manifest_hash: message.hash.as_slice().try_into().ok()?,
    })
}

fn close(bytes: &[u8]) -> Option<Message> {
    let message = MsgCloseDeployment::decode_from_slice(bytes).ok()?;
    let id = message.id.as_option()?;
    Some(Message::Close {
        owner: id.owner.clone(),
        dseq: id.dseq,
    })
}

fn deposit(bytes: &[u8]) -> Option<Message> {
    let message = MsgAccountDeposit::decode_from_slice(bytes).ok()?;
    let (owner, dseq) = message.id.as_option()?.xid.split_once('/')?;
    Some(Message::Deposit {
        owner: owner.to_owned(),
        dseq: dseq.parse().ok()?,
        amount: deposited(message.deposit.as_option())?,
    })
}

fn lease(bytes: &[u8]) -> Option<Message> {
    let message = MsgCreateLease::decode_from_slice(bytes).ok()?;
    let id = message.bid_id.as_option()?;
    let text = format!(
        "{}/{}/{}/{}/{}",
        id.owner, id.dseq, id.gseq, id.oseq, id.provider
    );
    Some(Message::Lease(Lease::parse(&text).ok()?))
}

/// Rodzaj autoryzacji grantu (`type_url`), gdy grant da się odczytać i ma autoryzację; resztę
/// kształtu sprawdza [`grant`] i porównanie w [`Message::read`].
fn authorization_kind(bytes: &[u8]) -> Option<String> {
    let message = MsgGrant::decode_from_slice(bytes).ok()?;
    let grant = message.grant.as_option()?;
    Some(grant.authorization.as_option()?.type_url.clone())
}

fn grant(bytes: &[u8]) -> Option<Message> {
    let message = MsgGrant::decode_from_slice(bytes).ok()?;
    let grant = message.grant.as_option()?;
    let authorization = grant.authorization.as_option()?;
    let authorization = DepositAuthorization::decode_from_slice(&authorization.value).ok()?;
    Some(Message::Grant {
        granter: message.granter,
        grantee: message.grantee,
        limit: authorization.spend_limits.first()?.amount.parse().ok()?,
        expires_at: grant.expiration.as_option()?.seconds.try_into().ok()?,
    })
}

fn revoke(bytes: &[u8]) -> Option<Message> {
    let message = MsgRevoke::decode_from_slice(bytes).ok()?;
    Some(Message::Revoke {
        granter: message.granter,
        grantee: message.grantee,
    })
}
