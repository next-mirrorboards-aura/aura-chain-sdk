//! Węzeł CometBFT RPC z blokami testu (`/header`, `/commit`, `/validators`, a z treścią bloków
//! także `/block` i `/block_results`), który można zatrzymać, opóźnić albo kazać mu kłamać
//! o wysokości; pamięta, o co go pytano.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::time::Duration;

use aura_chain_sdk::comet::{Answer, Fetch, FetchError, PER_PAGE};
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
    /// Treść bloków: transakcje i wyniki dla `/block` i `/block_results`.
    pub contents: RefCell<BTreeMap<u64, Content>>,
    asked: RefCell<Vec<String>>,
    /// Chwile pytań `/header`: jedno na odświeżenie.
    headers: RefCell<Vec<tokio::time::Instant>>,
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
        if let Some((height, known)) = below_top("/block_results?height=") {
            let contents = self.contents.borrow();
            let Some(content) = contents.get(&height).filter(|_| known) else {
                return above();
            };
            let results: Vec<serde_json::Value> = content
                .outcomes
                .iter()
                .map(|outcome| {
                    json!({
                        "code": outcome.code,
                        "data": STANDARD.encode(&outcome.data),
                        "log": "",
                        "gas_wanted": outcome.gas_wanted.to_string(),
                        "gas_used": outcome.gas_used.to_string(),
                        "codespace": "",
                    })
                })
                .collect();
            return result(&json!({
                "height": height.to_string(),
                "txs_results": results,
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
        assert_eq!(page, format!("1&per_page={PER_PAGE}"));
        let height: u64 = height.parse().expect("a validators height");
        let set = match (blocks.get(&height), blocks.get(&(height - 1))) {
            (Some(block), _) => block.validators.clone(),
            (None, Some(below)) => below.next_validators.clone(),
            (None, None) => return above(),
        };
        let count = set.validators().len().to_string();
        result(&json!({
            "block_height": height.to_string(),
            "validators": set.validators(),
            "count": count,
            "total": count,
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
