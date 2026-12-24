//! Granice odczytów węzła aury: największa uczciwa odpowiedź każdego odczytu jest w granicy i się
//! dekoduje, a rekord więcej albo wpis pola ponad granicę to odmowa przed dekodowaniem.

use aura_chain_sdk::chain::{
    Chain, ChainError, LATEST_ROOT_ANSWER_RECORDS, LatestRootAnswer, OUTCOMES_ANSWER_RECORDS,
    OutcomesAnswer, PAGE_OF_BINDINGS_RECORDS, PAGE_OF_POLICIES_RECORDS, PIN_ANSWER_RECORDS,
    POLICIES_PER_PAGE, POLICY_ANSWER_RECORDS, POLICY_HEAD_ANSWER_RECORDS, PageOfPolicies,
    PinAnswer, PolicyAnswer, PolicyHeadAnswer,
};
use aura_chain_sdk::comet::{Outcomes as _, OutcomesError};
use aura_chain_sdk::light::BLOCK_MAX_TXS;
use aura_chain_sdk::proto::aura::catalog::v1::__buffa::view::QueryPinResponseView;
use aura_chain_sdk::proto::aura::catalog::v1::{Pin, QueryPinResponse};
use aura_chain_sdk::proto::aura::mirrorlink::v1::__buffa::view::QueryLatestResponseView;
use aura_chain_sdk::proto::aura::mirrorlink::v1::{
    Params, QueryLatestResponse, Root, TrustedState,
};
use aura_chain_sdk::proto::aura::policy::v1::__buffa::view::{
    QueryPoliciesResponseView, QueryPolicyHeadResponseView, QueryPolicyResponseView,
};
use aura_chain_sdk::proto::aura::policy::v1::{
    PolicyEntry, PolicyHead, QueryPoliciesResponse, QueryPolicyHeadResponse, QueryPolicyResponse,
};
use aura_chain_sdk::proto::aura::results::v1::__buffa::view::QueryOutcomesResponseView;
use aura_chain_sdk::proto::aura::results::v1::{Outcome, QueryOutcomesResponse};
use aura_chain_sdk::proto::cosmos::base::query::v1beta1::PageResponse;
use buffa::Message as _;
use connectrpc::client::{BoxFuture, ClientBody, ClientConfig, ClientTransport, full_body};
use mirrorboards_chain_sdk::wire::{self, Bounded, Exceeded, Refusal};

/// Rekord pola spoza każdego kształtu (pole 1000, varint 0): 3 bajty.
const UNKNOWN: [u8; 3] = [0xc0, 0x3e, 0x00];

/// Odpowiedź `honest` ma `records` rekordów i dekoduje się w granicy `B`; z rekordami dołożonymi
/// do granicy i jednym więcej jest odmową przed dekodowaniem.
fn holds<V, B>(honest: &[u8], records: usize)
where
    V: buffa::MessageView<'static>,
    B: Bounded,
{
    let most = B::BOUND.records;
    assert!(records <= most, "{records} > {most}");
    assert_eq!(wire::count(honest, &B::BOUND), Ok(records));
    wire::decode::<V, B>(honest.to_vec().into()).unwrap();
    let full = [honest, &UNKNOWN.repeat(most - records)].concat();
    assert_eq!(wire::count(&full, &B::BOUND), Ok(most));
    let over = [full.as_slice(), &UNKNOWN].concat();
    let exceeded = Exceeded::Records {
        most,
        read: most + 1,
    };
    assert_eq!(wire::count(&over, &B::BOUND), Err(exceeded));
    assert!(matches!(
        wire::decode::<V, B>(over.into()),
        Err(Refusal::Bound(refused)) if refused == exceeded
    ));
}

/// Pole `number` z treścią `payload` (rodzaj 2).
fn field(number: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tag = u64::from(number) << 3 | 2;
    let mut length = payload.len() as u64;
    for value in [&mut tag, &mut length] {
        while *value >= 0x80 {
            out.push((*value as u8) | 0x80);
            *value >>= 7;
        }
        out.push(*value as u8);
    }
    out.extend_from_slice(payload);
    out
}

#[test]
fn a_pin_answer_has_a_bound() {
    let answer = QueryPinResponse {
        pin: Pin {
            policy: u64::MAX,
            sequence: u64::MAX,
            mirrorboards_chain_id: "mirrorboards-1".to_owned(),
            client_id: "07-tendermint-0".to_owned(),
            key: vec![7; 33],
            min_identity_height: u64::MAX,
            ..Default::default()
        }
        .into(),
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(PIN_ANSWER_RECORDS, 14);
    holds::<QueryPinResponseView<'static>, PinAnswer>(&answer, 7);
    let twice = [field(1, &[]), field(1, &[])].concat();
    assert_eq!(
        wire::count(&twice, &PinAnswer::BOUND),
        Err(Exceeded::Entries {
            number: 1,
            most: 1,
            read: 2,
        })
    );
}

/// Głowa polityki z największymi wartościami pól.
fn head() -> PolicyHead {
    PolicyHead {
        admin: "akash1".repeat(8),
        owner: u64::MAX,
        version: u64::MAX,
        hash: vec![7; 32],
        ..Default::default()
    }
}

#[test]
fn a_policy_head_answer_has_a_bound() {
    let answer = QueryPolicyHeadResponse {
        head: head().into(),
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(POLICY_HEAD_ANSWER_RECORDS, 10);
    holds::<QueryPolicyHeadResponseView<'static>, PolicyHeadAnswer>(&answer, 5);
    let twice = [field(1, &[]), field(1, &[])].concat();
    assert_eq!(
        wire::count(&twice, &PolicyHeadAnswer::BOUND),
        Err(Exceeded::Entries {
            number: 1,
            most: 1,
            read: 2,
        })
    );
}

#[test]
fn a_policy_answer_has_a_bound() {
    let answer = QueryPolicyResponse {
        head: head().into(),
        policy: vec![7; 64 * 1024],
        offered_admin: "akash1".repeat(8),
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(POLICY_ANSWER_RECORDS, 14);
    holds::<QueryPolicyResponseView<'static>, PolicyAnswer>(&answer, 7);
    let twice = [field(1, &[]), field(1, &[])].concat();
    assert_eq!(
        wire::count(&twice, &PolicyAnswer::BOUND),
        Err(Exceeded::Entries {
            number: 1,
            most: 1,
            read: 2,
        })
    );
}

#[test]
fn a_page_of_policies_has_a_bound() {
    let page = QueryPoliciesResponse {
        policies: (1..=POLICIES_PER_PAGE)
            .map(|id| PolicyEntry {
                id: u64::MAX - id,
                head: head().into(),
                ..Default::default()
            })
            .collect(),
        pagination: PageResponse {
            next_key: vec![7; 9],
            total: u64::MAX,
            ..Default::default()
        }
        .into(),
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(POLICIES_PER_PAGE, 64);
    assert_eq!(PAGE_OF_POLICIES_RECORDS, 902);
    holds::<QueryPoliciesResponseView<'static>, PageOfPolicies>(&page, 64 * 7 + 3);
    let entry = field(1, &[]);
    let over = entry.repeat(65);
    assert_eq!(
        wire::count(&over, &PageOfPolicies::BOUND),
        Err(Exceeded::Entries {
            number: 1,
            most: 64,
            read: 65,
        })
    );
    let twice = field(1, &[field(2, &[]), field(2, &[])].concat());
    assert_eq!(
        wire::count(&twice, &PageOfPolicies::BOUND),
        Err(Exceeded::Entries {
            number: 2,
            most: 1,
            read: 3,
        })
    );
    let paged_twice = [field(2, &[]), field(2, &[])].concat();
    assert_eq!(
        wire::count(&paged_twice, &PageOfPolicies::BOUND),
        Err(Exceeded::Entries {
            number: 2,
            most: 1,
            read: 2,
        })
    );
}

#[test]
fn a_latest_root_answer_has_a_bound() {
    let answer = QueryLatestResponse {
        root: Root {
            revision_number: u64::MAX,
            revision_height: u64::MAX,
            timestamp: u64::MAX,
            root: vec![7; 32],
            ..Default::default()
        }
        .into(),
        params: Params {
            client_id: "07-tendermint-0".to_owned(),
            chain_id: "mirrorboards-1".to_owned(),
            trusted: TrustedState {
                revision_number: u64::MAX,
                revision_height: u64::MAX,
                timestamp: u64::MAX,
                root: vec![7; 32],
                next_validators_hash: vec![7; 32],
                ..Default::default()
            }
            .into(),
            max_age_seconds: u64::MAX,
            ..Default::default()
        }
        .into(),
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(LATEST_ROOT_ANSWER_RECORDS, 30);
    holds::<QueryLatestResponseView<'static>, LatestRootAnswer>(&answer, 15);
    for number in [1, 2] {
        let twice = [field(number, &[]), field(number, &[])].concat();
        assert_eq!(
            wire::count(&twice, &LatestRootAnswer::BOUND),
            Err(Exceeded::Entries {
                number,
                most: 1,
                read: 2,
            })
        );
    }
    let trusted_twice = field(2, &[field(3, &[]), field(3, &[])].concat());
    assert_eq!(
        wire::count(&trusted_twice, &LatestRootAnswer::BOUND),
        Err(Exceeded::Entries {
            number: 3,
            most: 1,
            read: 3,
        })
    );
}

#[test]
fn an_outcomes_answer_has_a_bound() {
    let outcome = Outcome {
        code: u32::MAX,
        data: vec![7; 8],
        gas_wanted: i64::MAX,
        gas_used: i64::MAX,
        ..Default::default()
    };
    let answer = QueryOutcomesResponse {
        height: u64::MAX,
        result_leaves: vec![vec![7; 32]; BLOCK_MAX_TXS],
        outcomes: vec![outcome; BLOCK_MAX_TXS],
        ..Default::default()
    }
    .encode_to_vec();
    let records = 1 + BLOCK_MAX_TXS * 6;
    assert_eq!(OUTCOMES_ANSWER_RECORDS, 2 * records);
    holds::<QueryOutcomesResponseView<'static>, OutcomesAnswer>(&answer, records);
    for number in [2, 3] {
        let over = field(number, &[]).repeat(BLOCK_MAX_TXS + 1);
        assert_eq!(
            wire::count(&over, &OutcomesAnswer::BOUND),
            Err(Exceeded::Entries {
                number,
                most: BLOCK_MAX_TXS,
                read: BLOCK_MAX_TXS + 1,
            })
        );
    }
}

/// Transport, który na każde żądanie odpowiada bajtami `0` w protokole Connect.
#[derive(Clone)]
struct Answering(Vec<u8>);

impl ClientTransport for Answering {
    type ResponseBody = ClientBody;
    type Error = std::io::Error;

    fn send(
        &self,
        _: connectrpc::http::Request<ClientBody>,
    ) -> BoxFuture<'static, Result<connectrpc::http::Response<ClientBody>, Self::Error>> {
        let body = self.0.clone();
        Box::pin(async move {
            Ok(connectrpc::http::Response::builder()
                .status(200)
                .header("content-type", "application/proto")
                .header("x-cosmos-block-height", "42")
                .body(full_body(body.into()))
                .unwrap())
        })
    }
}

fn answering(answer: Vec<u8>) -> (Answering, ClientConfig) {
    let config = ClientConfig::new("http://node:9090".parse().unwrap());
    (Answering(answer), config)
}

/// Każdy odczyt klienta z granicą (bez `offers` i `deployments`, które mają tylko limit bajtów):
/// odpowiedź z rekordem ponad nią to nazwana odmowa.
#[tokio::test]
async fn every_read_refuses_an_answer_over_its_bound() {
    fn refused<T: std::fmt::Debug>(read: &str, answer: Result<T, ChainError>, most: usize) {
        let expected = Exceeded::Records {
            most,
            read: most + 1,
        };
        match answer {
            Err(ChainError::Bound(exceeded)) if exceeded == expected => {}
            other => panic!("{read}: {other:?}"),
        }
    }
    let chain = |most: usize| {
        let (transport, config) = answering(UNKNOWN.repeat(most + 1));
        Chain::new(transport, config)
    };

    let most = PIN_ANSWER_RECORDS;
    refused("pin", chain(most).pin(12).await, most);
    let most = PAGE_OF_BINDINGS_RECORDS;
    refused("bindings", chain(most).bindings(&[]).await, most);
    let most = POLICY_HEAD_ANSWER_RECORDS;
    refused("policy head", chain(most).policy_head(1).await, most);
    let most = POLICY_ANSWER_RECORDS;
    refused("policy", chain(most).policy(1).await, most);
    let most = PAGE_OF_POLICIES_RECORDS;
    refused("policies", chain(most).policy_count("a", 1).await, most);
    let most = LATEST_ROOT_ANSWER_RECORDS;
    refused("root", chain(most).mirrorboards_root().await, most);
    refused("root at", chain(most).mirrorboards_root_at(7).await, most);

    let most = OUTCOMES_ANSWER_RECORDS;
    let exceeded = Exceeded::Records {
        most,
        read: most + 1,
    };
    match chain(most).outcomes(2, &[1]).await {
        Err(OutcomesError::Bound(refused)) if refused == exceeded => {}
        other => panic!("outcomes: {other:?}"),
    }
}
