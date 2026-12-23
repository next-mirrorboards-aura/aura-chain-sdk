//! Węzeł aury z blokami testu: CometBFT RPC (`/header`, `/commit`, `/validators`, a z treścią
//! bloków także `/block`) i wyniki bloków z usługi `aura.results.v1` ([`Outcomes`]). Można go
//! zatrzymać, opóźnić, kazać mu kłamać o wysokości i o wynikach albo odmawiać wyników; pamięta,
//! o co go pytano.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::time::Duration;

use aura_chain_sdk::comet::{Answer, Fetch, FetchError, Outcomes, OutcomesError, PER_PAGE};
use aura_chain_sdk::light::OUTCOMES_LIMIT;
use aura_chain_sdk::outcome::Outcome;
use aura_chain_sdk::proto::aura::results::v1::{Outcome as RawOutcome, QueryOutcomesResponse};
use buffa::Message as _;
use serde_json::json;
use tendermint_light_client_verifier::types::LightBlock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::blocks::{Chain, Content};

/// Węzeł aury z blokami `blocks` do wysokości `top`.
#[derive(Debug)]
pub struct Node {
    pub chain: Chain,
    pub blocks: RefCell<BTreeMap<u64, LightBlock>>,
    pub top: Cell<u64>,
    /// Wysokość, którą węzeł podaje w `/header`, gdy inna niż `top` (węzeł, który kłamie).
    pub claims: Cell<Option<u64>>,
    /// Czas jednej odpowiedzi (czas tokio).
    pub delay: Cell<Duration>,
    /// `/header` odpowiada błędem.
    pub header_down: Cell<bool>,
    /// Długość, do której węzeł dopełnia odpowiedzi `/commit` spacjami (0: bez dopełnienia).
    pub pad: Cell<usize>,
    /// Treść bloków: transakcje dla `/block` i wyniki dla [`Outcomes`].
    pub contents: RefCell<BTreeMap<u64, Content>>,
    /// Odmowa, którą węzeł daje na każde pytanie o wyniki (np. węzeł bez usługi wyników).
    pub outcomes_refusal: RefCell<Option<OutcomesError>>,
    /// Kłamstwo, które węzeł wprowadza do każdej odpowiedzi o wyniki.
    pub outcomes_lie: RefCell<Option<Lie>>,
    asked: RefCell<Vec<String>>,
    /// Chwile pytań `/header`: jedno na odświeżenie.
    headers: RefCell<Vec<tokio::time::Instant>>,
}

/// Zmiana odpowiedzi o wyniki, którą węzeł kłamie.
pub struct Lie(pub Box<dyn Fn(&mut QueryOutcomesResponse)>);

impl std::fmt::Debug for Lie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Lie")
    }
}

/// Wynik w protobufie usługi wyników.
pub fn raw(outcome: &Outcome) -> RawOutcome {
    RawOutcome {
        code: outcome.code,
        data: outcome.data.clone(),
        gas_wanted: outcome.gas_wanted,
        gas_used: outcome.gas_used,
        ..Default::default()
    }
}

/// Odpowiedź uczciwego węzła o wyniki bloku z wynikami `outcomes` na pozycjach `indices`.
pub fn honest(height: u64, outcomes: &[Outcome], indices: &[u32]) -> QueryOutcomesResponse {
    QueryOutcomesResponse {
        height,
        result_leaves: outcomes
            .iter()
            .map(|outcome| outcome.leaf_hash().to_vec())
            .collect(),
        outcomes: indices
            .iter()
            .map(|index| raw(&outcomes[*index as usize]))
            .collect(),
        ..Default::default()
    }
}

/// Odpowiedź JSON-RPC z wynikiem `result`.
fn result(result: &serde_json::Value) -> Answer {
    Answer {
        status: 200,
        body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": -1, "result": result}))
            .expect("a JSON answer"),
    }
}

impl Node {
    /// Węzeł łańcucha `chain` z blokami `blocks` do wysokości `top`.
    pub fn new(chain: Chain, blocks: BTreeMap<u64, LightBlock>, top: u64) -> Self {
        Self {
            chain,
            blocks: RefCell::new(blocks),
            top: Cell::new(top),
            claims: Cell::new(None),
            delay: Cell::new(Duration::ZERO),
            header_down: Cell::new(false),
            pad: Cell::new(0),
            contents: RefCell::new(BTreeMap::new()),
            outcomes_refusal: RefCell::new(None),
            outcomes_lie: RefCell::new(None),
            asked: RefCell::new(Vec::new()),
            headers: RefCell::new(Vec::new()),
        }
    }

    /// Ścieżki pytań w kolejności.
    pub fn asked(&self) -> Vec<String> {
        self.asked.borrow().clone()
    }

    /// Zapomina pytania.
    pub fn forget(&self) {
        self.asked.borrow_mut().clear();
        self.headers.borrow_mut().clear();
    }

    /// Liczba pytań `/header`.
    pub fn headers(&self) -> usize {
        self.headers.borrow().len()
    }

    /// Odstępy między kolejnymi pytaniami `/header` w sekundach.
    pub fn gaps(&self) -> Vec<u64> {
        self.headers
            .borrow()
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).as_secs())
            .collect()
    }

    /// AppHash bloku `height`, gdy węzeł go ma.
    pub fn app_hash(&self, height: u64) -> Option<Vec<u8>> {
        self.blocks
            .borrow()
            .get(&height)
            .map(|block| block.signed_header.header.app_hash.as_bytes().to_vec())
    }

    fn answer(&self, path: &str) -> Answer {
        let top = self.top.get();
        let blocks = self.blocks.borrow();
        let above = || {
            Answer {
            status: 500,
            body: serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": -1,
                "error": {
                    "code": -32603,
                    "message": "Internal error",
                    "data": format!("height must be less than or equal to the current blockchain height {top}"),
                },
            }))
            .expect("a JSON answer"),
        }
        };
        if path == "/header" && self.header_down.get() {
            return above();
        }
        if path == "/header" {
            let mut header = blocks[&top].signed_header.header.clone();
            if let Some(claims) = self.claims.get() {
                header.height = claims.try_into().expect("a claimed height");
                header.time = self.chain.time(claims);
            }
            return result(&json!({ "header": header }));
        }
        let below_top = |prefix: &str| {
            path.strip_prefix(prefix)
                .map(|height| height.parse::<u64>().expect("a height"))
                .map(|height| (height, height <= top && blocks.contains_key(&height)))
        };
        if let Some((height, known)) = below_top("/header?height=") {
            if !known {
                return above();
            }
            return result(&json!({ "header": blocks[&height].signed_header.header }));
        }
        if let Some((height, known)) = below_top("/block?height=") {
            let contents = self.contents.borrow();
            let Some(content) = contents.get(&height).filter(|_| known) else {
                return above();
            };
            let txs: Vec<String> = content.txs.iter().map(|tx| STANDARD.encode(tx)).collect();
            return result(&json!({
                "block_id": {},
                "block": {
                    "header": blocks[&height].signed_header.header,
                    "data": { "txs": txs },
                },
            }));
        }
        if let Some(height) = path.strip_prefix("/commit?height=") {
            let height: u64 = height.parse().expect("a commit height");
            return match blocks.get(&height).filter(|_| height <= top) {
                Some(block) => {
                    let mut answer = result(&json!({
                        "signed_header": block.signed_header,
                        "canonical": true,
                    }));
                    let pad = self.pad.get().saturating_sub(answer.body.len());
                    answer.body.extend(std::iter::repeat_n(b' ', pad));
                    answer
                }
                None => above(),
            };
        }
        let rest = path
            .strip_prefix("/validators?height=")
            .unwrap_or_else(|| panic!("an unexpected request {path}"));
        let (height, page) = rest.split_once("&page=").expect("a validators page");
        let (page, per_page) = page.split_once("&per_page=").expect("the size of a page");
        assert_eq!(per_page, PER_PAGE.to_string());
        let page: usize = page.parse().expect("a page number");
        let height: u64 = height.parse().expect("a validators height");
        let set = match (blocks.get(&height), blocks.get(&(height - 1))) {
            (Some(block), _) => block.validators.clone(),
            (None, Some(below)) => below.next_validators.clone(),
            (None, None) => return above(),
        };
        let shown = set.validators().chunks(PER_PAGE).nth(page - 1);
        let shown = shown.expect("a page of the validators");
        result(&json!({
            "block_height": height.to_string(),
            "validators": shown,
            "count": shown.len().to_string(),
            "total": set.validators().len().to_string(),
        }))
    }
}

impl Fetch for &Node {
    async fn get(&self, path: &str, limit: usize) -> Result<Answer, FetchError> {
        self.asked.borrow_mut().push(path.to_owned());
        if path == "/header" {
            self.headers.borrow_mut().push(tokio::time::Instant::now());
        }
        tokio::time::sleep(self.delay.get()).await;
        let answer = self.answer(path);
        if answer.body.len() > limit {
            return Err(FetchError::TooLarge { limit });
        }
        Ok(answer)
    }
}

impl Outcomes for Node {
    /// Wyniki bloku jak usługa węzła: pozycje ściśle rosnąco i w bloku, inaczej odmowa
    /// `InvalidArgument`; bloku bez treści albo ponad szczytem nie ma (`NotFound`); odpowiedź
    /// ponad [`OUTCOMES_LIMIT`] to porażka transportu, jak u klienta gRPC (connectrpc odrzuca ją
    /// przy czytaniu).
    async fn outcomes(
        &self,
        height: u64,
        indices: &[u32],
    ) -> Result<QueryOutcomesResponse, OutcomesError> {
        self.asked
            .borrow_mut()
            .push(format!("outcomes?height={height}&indices={indices:?}"));
        tokio::time::sleep(self.delay.get()).await;
        if let Some(refusal) = self.outcomes_refusal.borrow().clone() {
            return Err(refusal);
        }
        let contents = self.contents.borrow();
        let Some(content) = contents.get(&height).filter(|_| height <= self.top.get()) else {
            return Err(OutcomesError::NotFound(format!(
                "height {height} is not available"
            )));
        };
        let increasing = indices.windows(2).all(|pair| pair[0] < pair[1]);
        if !increasing
            || indices
                .last()
                .is_some_and(|last| *last as usize >= content.outcomes.len())
        {
            return Err(OutcomesError::Refused(format!(
                "the positions {indices:?} are not in block {height}"
            )));
        }
        let mut response = honest(height, &content.outcomes, indices);
        if let Some(lie) = &*self.outcomes_lie.borrow() {
            (lie.0)(&mut response);
        }
        if response.encoded_len() as usize > OUTCOMES_LIMIT {
            return Err(OutcomesError::Failed(format!(
                "message size {} exceeds limit {OUTCOMES_LIMIT}",
                response.encoded_len()
            )));
        }
        Ok(response)
    }
}
