//! Rozstrzygnięcie transakcji aury z dowodem: T z bajtów `TxRaw` i stany ostateczne na łańcuchu
//! związanym skrótami, w którym sekwencja konta przechodzi z 12 na 13 w bloku [`MOVED`].

mod common;

use std::collections::BTreeMap;

use aura_chain_sdk::account::{self, AccountError, STORE_KEY};
use aura_chain_sdk::light::Linked;
use aura_chain_sdk::outcome::{InBlock, Outcome, Proven};
use aura_chain_sdk::settlement::{
    self, Sent, SentError, SettlementError, Void, void_after_timeout, void_in_block,
};
use aura_chain_testing::vectors::States;
use buffa::Message as _;
use common::*;
use mirrorboards_chain_sdk::proof::Proven as ProvenValue;
use mirrorboards_chain_sdk::proto::cosmos::tx::v1beta1::{AuthInfo, TxBody, TxRaw};
use mirrorboards_chain_sdk::tx::{self, Signer};
use sha2::{Digest, Sha256};
use tendermint_light_client_verifier::types::LightBlock;

/// Blok, w którym sekwencja konta przechodzi z 12 na 13: stan po wysokości 19 ma 12, po 20 ma 13.
const MOVED: u64 = 20;
/// Najwyższy blok łańcucha testu.
const TOP: u64 = 30;
/// Numer konta z wektora stanów.
const NUMBER: u64 = 7;

/// Typ jedynej wiadomości T.
const MESSAGE: &str = "/aura.policy.v1.MsgCreatePolicy";

/// Bajty T konta o kluczu `public_key` z sekwencją `sequence` i `timeout_height` `timeout`,
/// z jedną wiadomością typu [`MESSAGE`].
fn tx_raw(public_key: &[u8], sequence: u64, timeout: u64) -> Vec<u8> {
    tx::prepare(
        CHAIN,
        vec![buffa_types::google::protobuf::Any {
            type_url: MESSAGE.to_owned(),
            ..Default::default()
        }],
        Signer {
            public_key,
            account_number: NUMBER,
            sequence,
        },
        200_000,
        None,
        timeout,
    )
    .with_signature(&[1; 64])
}

/// Długość pola protobuf (varint).
fn field_length(out: &mut Vec<u8>, mut length: usize) {
    while length >= 0x80 {
        out.push((length as u8) | 0x80);
        length >>= 7;
    }
    out.push(length as u8);
}

/// T z podmienionym ciałem albo informacją o podpisie.
fn changed(
    raw: &[u8],
    body: impl FnOnce(&mut TxBody),
    auth: impl FnOnce(&mut AuthInfo),
) -> Vec<u8> {
    let mut raw = TxRaw::decode_from_slice(raw).unwrap();
    let mut decoded = TxBody::decode_from_slice(&raw.body_bytes).unwrap();
    body(&mut decoded);
    raw.body_bytes = decoded.encode_to_vec();
    let mut info = AuthInfo::decode_from_slice(&raw.auth_info_bytes).unwrap();
    auth(&mut info);
    raw.auth_info_bytes = info.encode_to_vec();
    raw.encode_to_vec()
}

struct Test {
    states: States,
    blocks: BTreeMap<u64, LightBlock>,
    top: Linked,
}

impl Test {
    fn new() -> Self {
        let states = States::read();
        let before = states.states[0].root.clone();
        let after = states.states[1].root.clone();
        // Nagłówek h niesie stan po h−1.
        let blocks = aura().linked_blocks(1..=TOP, |height| {
            if height <= MOVED {
                before.clone()
            } else {
                after.clone()
            }
        });
        let top = Linked::from(&trusted(blocks[&TOP].clone()));
        Self {
            states,
            blocks,
            top,
        }
    }

    /// Nagłówek wysokości `height` związany z najwyższym.
    fn linked(&self, height: u64) -> Linked {
        if height == TOP {
            return self.top.clone();
        }
        let headers: Vec<_> = (height..TOP)
            .rev()
            .map(|below| self.blocks[&below].signed_header.header.clone())
            .collect();
        self.top.back(&headers).unwrap()
    }

    /// Dowód konta `address` w stanie po wysokości o 1 niższej niż nagłówek `height`.
    fn account(&self, address: &str, height: u64) -> ProvenValue {
        let state = self.state(height);
        state
            .proven(STORE_KEY, &account::key(address).unwrap())
            .unwrap()
    }

    fn state(&self, height: u64) -> &aura_chain_testing::vectors::State {
        &self.states.states[usize::from(height > MOVED)]
    }

    fn sent(&self, sequence: u64, timeout: u64) -> Sent {
        Sent::decode(&tx_raw(&self.states.public_key, sequence, timeout), NUMBER).unwrap()
    }
}

fn proven(height: u64, code: u32) -> Proven {
    Proven {
        height,
        index: 0,
        indices: vec![0],
        outcome: Outcome {
            code,
            data: Vec::new(),
            gas_wanted: 1,
            gas_used: 1,
        },
    }
}

#[test]
fn a_sent_transaction_is_what_its_bytes_say() {
    let t = Test::new();
    let raw = tx_raw(&t.states.public_key, 12, 125);
    let sent = Sent::decode(&raw, NUMBER).unwrap();
    assert_eq!(
        sent,
        Sent {
            hash: Sha256::digest(&raw).into(),
            address: t.states.address.clone(),
            number: NUMBER,
            sequence: 12,
            timeout_height: 125,
            messages: vec![MESSAGE.to_owned()],
        }
    );

    // Inne bajty tej samej transakcji: pola TxRaw w innej kolejności.
    let decoded = TxRaw::decode_from_slice(&raw).unwrap();
    let mut reordered = Vec::new();
    for (tag, bytes) in [
        (0x12, &decoded.auth_info_bytes),
        (0x0a, &decoded.body_bytes),
        (0x1a, &decoded.signatures[0]),
    ] {
        reordered.push(tag);
        field_length(&mut reordered, bytes.len());
        reordered.extend_from_slice(bytes);
    }
    assert_eq!(TxRaw::decode_from_slice(&reordered).unwrap(), decoded);
    assert_eq!(
        Sent::decode(&reordered, NUMBER),
        Err(SentError::NotCanonical)
    );
    assert_eq!(
        Sent::decode(&[0xff, 0x01], NUMBER),
        Err(SentError::Undecodable)
    );

    let unordered = changed(&raw, |body| body.unordered = true, |_| {});
    assert_eq!(Sent::decode(&unordered, NUMBER), Err(SentError::Unordered));
    let timestamp = changed(
        &raw,
        |body| body.timeout_timestamp = buffa_types::google::protobuf::Timestamp::default().into(),
        |_| {},
    );
    assert_eq!(Sent::decode(&timestamp, NUMBER), Err(SentError::Unordered));
    let forever = tx_raw(&t.states.public_key, 12, 0);
    assert_eq!(Sent::decode(&forever, NUMBER), Err(SentError::NoTimeout));

    let twice = changed(
        &raw,
        |_| {},
        |info| {
            let signer = info.signer_infos[0].clone();
            info.signer_infos.push(signer);
        },
    );
    assert_eq!(Sent::decode(&twice, NUMBER), Err(SentError::Signer));
    let none = changed(&raw, |_| {}, |info| info.signer_infos.clear());
    assert_eq!(Sent::decode(&none, NUMBER), Err(SentError::Signer));
    let other_kind = changed(
        &raw,
        |_| {},
        |info| {
            info.signer_infos[0]
                .public_key
                .get_or_insert_default()
                .type_url = "/cosmos.crypto.ed25519.PubKey".to_owned();
        },
    );
    assert_eq!(Sent::decode(&other_kind, NUMBER), Err(SentError::Signer));
}

#[test]
fn a_transaction_is_void_after_its_timeout_while_the_sequence_has_not_passed_it() {
    let t = Test::new();
    let address = t.states.address.clone();
    // Stan po 25 (nagłówek 26) ma sekwencję 13.
    let header = t.linked(26);
    let proof = t.account(&address, 26);
    assert_eq!(
        void_after_timeout(&t.sent(13, 25), &header, &proof),
        Ok(Some(Void::Expired { height: 25 }))
    );
    assert_eq!(
        void_after_timeout(&t.sent(14, 25), &header, &proof),
        Ok(Some(Void::Expired { height: 25 }))
    );
    // Sekwencja przeszła sekwencję T: rozstrzyga blok, w którym przeszła.
    assert_eq!(
        void_after_timeout(&t.sent(12, 25), &header, &proof),
        Ok(None)
    );
    // Blok `timeout_height` jeszcze przyjmuje T: stan po 25 nie rozstrzyga T z timeoutem 26.
    assert_eq!(
        void_after_timeout(&t.sent(13, 26), &header, &proof),
        Err(SettlementError::Early {
            height: 25,
            timeout_height: 26
        })
    );

    // Konto o innym numerze, konta nie ma, dowód z innego stanu.
    let other = Sent {
        number: NUMBER + 1,
        ..t.sent(13, 25)
    };
    assert_eq!(
        void_after_timeout(&other, &header, &proof),
        Err(SettlementError::OtherNumber {
            address: address.clone(),
            height: 25,
            number: NUMBER,
            signed: NUMBER + 1
        })
    );
    let absent = Sent::decode(&tx_raw(&t.states.absent_public_key, 0, 25), NUMBER).unwrap();
    assert_eq!(absent.address, t.states.absent);
    assert_eq!(
        void_after_timeout(&absent, &header, &t.account(&t.states.absent, 26)),
        Err(SettlementError::Gone {
            address: t.states.absent.clone(),
            height: 25
        })
    );
    assert!(matches!(
        void_after_timeout(&t.sent(13, 25), &header, &t.account(&address, MOVED)),
        Err(SettlementError::Account(AccountError::Proof(_)))
    ));
}

#[test]
fn a_transaction_is_void_in_the_block_where_the_sequence_passed_it_without_its_success() {
    let t = Test::new();
    let address = t.states.address.clone();
    let block = t.linked(MOVED);
    let next = t.linked(MOVED + 1);
    let before = t.account(&address, MOVED);
    let after = t.account(&address, MOVED + 1);
    let sent = t.sent(12, 125);
    let failed = InBlock::Present(proven(MOVED, 5));

    assert_eq!(
        void_in_block(&sent, &failed, &block, &next, &before, &after),
        Ok(Some(Void::Failed(proven(MOVED, 5))))
    );
    // Bez T w bloku sekwencję zużyła inna treść.
    assert_eq!(
        void_in_block(
            &sent,
            &InBlock::Absent { height: MOVED },
            &block,
            &next,
            &before,
            &after
        ),
        Ok(Some(Void::Taken { height: MOVED }))
    );
    // Sukces nie jest „bez skutków”.
    let success = InBlock::Present(proven(MOVED, 0));
    assert_eq!(settlement::done(&success), Some(&proven(MOVED, 0)));
    assert_eq!(settlement::done(&failed), None);
    assert_eq!(
        void_in_block(&sent, &success, &block, &next, &before, &after),
        Ok(None)
    );
    // Sekwencja T nie przeszła w tym bloku: T z sekwencją 13 i blok, w którym nic się nie stało.
    assert_eq!(
        void_in_block(&t.sent(13, 125), &failed, &block, &next, &before, &after),
        Ok(None)
    );
    assert_eq!(
        void_in_block(&t.sent(11, 125), &failed, &block, &next, &before, &after),
        Ok(None)
    );
    let quiet = InBlock::Present(proven(MOVED - 1, 5));
    assert_eq!(
        void_in_block(
            &sent,
            &quiet,
            &t.linked(MOVED - 1),
            &block,
            &t.account(&address, MOVED - 1),
            &before
        ),
        Ok(None)
    );

    // Nagłówki nie tego bloku, dowody kont zamienione, inny numer konta.
    let headers = |height, block: u64, next: u64| {
        Err(SettlementError::Headers {
            height,
            block,
            next,
        })
    };
    assert_eq!(
        void_in_block(
            &sent,
            &failed,
            &block,
            &t.linked(MOVED + 2),
            &before,
            &after
        ),
        headers(MOVED, MOVED, MOVED + 2)
    );
    assert_eq!(
        void_in_block(
            &sent,
            &InBlock::Present(proven(MOVED + 1, 5)),
            &block,
            &next,
            &before,
            &after
        ),
        headers(MOVED + 1, MOVED, MOVED + 1)
    );
    assert_eq!(
        void_in_block(&sent, &failed, &next, &block, &before, &after),
        headers(MOVED, MOVED + 1, MOVED)
    );
    assert!(matches!(
        void_in_block(&sent, &failed, &block, &next, &after, &before),
        Err(SettlementError::Account(AccountError::Proof(_)))
    ));
    let other = Sent {
        number: NUMBER + 1,
        ..sent
    };
    assert!(matches!(
        void_in_block(&other, &failed, &block, &next, &before, &after),
        Err(SettlementError::OtherNumber { height, .. }) if height == MOVED - 1
    ));
}

/// Typ odpowiedzi pochodzi z deskryptora usługi `Msg`, także dla modułów Cosmos.
#[test]
fn the_response_of_a_message_comes_from_its_msg_service() {
    assert_eq!(
        settlement::response_type("/aura.policy.v1.MsgCreatePolicyRequest"),
        Some("/aura.policy.v1.MsgCreatePolicyResponse")
    );
    assert_eq!(
        settlement::response_type("/cosmos.feegrant.v1beta1.MsgGrantAllowance"),
        Some("/cosmos.feegrant.v1beta1.MsgGrantAllowanceResponse")
    );
    assert_eq!(
        settlement::response_type("/aura.policy.v1.MsgCreatePolicyResponse"),
        None
    );
    assert_eq!(
        settlement::response_type("/cosmos.bank.v1beta1.MsgSend"),
        None
    );
    // Tylko pliki crate'a: wiadomość łańcucha Mirrorboards nie jest wiadomością aury.
    assert_eq!(
        settlement::response_type("/mirrorboards.identity.v1.MsgCreateIdentityRequest"),
        None
    );
    // Tylko usługi `Msg`: zapytanie nie jest wiadomością transakcji.
    assert_eq!(
        settlement::response_type("/aura.policy.v1.QueryPolicyRequest"),
        None
    );
}
