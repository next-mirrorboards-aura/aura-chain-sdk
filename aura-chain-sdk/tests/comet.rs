//! Dostawca bloków z CometBFT RPC na odpowiedziach, które Go pisze tak jak serwer RPC CometBFT
//! (`testdata/light/rpc.json`), dla łańcucha wektorów nagłówków (`headers.json`).

mod common;

use std::cell::RefCell;
use std::collections::HashMap;

use aura_chain_sdk::comet::{
    Answer, COMMIT_LIMIT, CometError, Fetch, FetchError, HEADER_LIMIT, PER_PAGE, Source,
    UPDATE_BUDGET,
};
use aura_chain_sdk::light::{self, LightError, Linked, MAX_BACK, MAX_VALIDATORS};
use aura_chain_sdk::outcome::{self, InBlock, OutcomeError};
use common::*;
use serde::Deserialize;
use tendermint_light_client_verifier::types::LightBlock;
use tendermint_testgen::Validator;

#[derive(Deserialize)]
struct Rpc {
    answers: Vec<Vector>,
    refusals: HashMap<String, Vector>,
    pages: Pages,
}

#[derive(Deserialize)]
struct Pages {
    chain_id: String,
    height: u64,
    hash: String,
    answers: Vec<Vector>,
}

#[derive(Deserialize, Clone)]
struct Vector {
    path: String,
    status: u16,
    body: String,
}

impl From<Vector> for Answer {
    fn from(vector: Vector) -> Self {
        Self {
            status: vector.status,
            body: vector.body.into_bytes(),
        }
    }
}

fn rpc() -> Rpc {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/light/rpc.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Węzeł z odpowiedziami wektorów, które test może podmienić; pamięta, o co go pytano.
struct Node {
    answers: RefCell<HashMap<String, Answer>>,
    asked: RefCell<Vec<String>>,
}

impl Node {
    fn new() -> Self {
        let answers = rpc()
            .answers
            .into_iter()
            .map(|vector| (vector.path.clone(), vector.into()))
            .collect();
        Self {
            answers: RefCell::new(answers),
            asked: RefCell::new(Vec::new()),
        }
    }

    fn body(&self, path: &str) -> serde_json::Value {
        serde_json::from_slice(&self.answers.borrow()[path].body).unwrap()
    }

    fn answer(&self, path: &str, status: u16, body: impl Into<Vec<u8>>) {
        self.answers.borrow_mut().insert(
            path.to_owned(),
            Answer {
                status,
                body: body.into(),
            },
        );
    }

    /// Podmienia wynik odpowiedzi na `path`.
    fn change(&self, path: &str, change: impl FnOnce(&mut serde_json::Value)) {
        let mut body = self.body(path);
        change(&mut body["result"]);
        self.answer(path, 200, serde_json::to_vec(&body).unwrap());
    }

    fn asked(&self) -> Vec<String> {
        self.asked.borrow().clone()
    }
}

impl Fetch for &Node {
    async fn get(&self, path: &str, limit: usize) -> Result<Answer, FetchError> {
        self.asked.borrow_mut().push(path.to_owned());
        let answer = self
            .answers
            .borrow()
            .get(path)
            .cloned()
            .ok_or_else(|| FetchError::Failed(format!("no answer for {path}")))?;
        if answer.body.len() > limit {
            return Err(FetchError::TooLarge { limit });
        }
        Ok(answer)
    }
}

fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn validators_path(height: u64) -> String {
    format!("/validators?height={height}&page=1&per_page={PER_PAGE}")
}

#[test]
fn the_answers_of_cometbft_give_the_trusted_headers_of_the_vectors() {
    let (chain, _, _) = comet_chain();
    let node = Node::new();
    let source = Source::new(&node);

    let first = block_on(source.enter(&checkpoint(&chain[1]), period(), comet_now())).unwrap();
    assert_eq!(first, trusted_at(&chain[1]));
    assert_eq!(first.block(), &chain[1]);
    // Zbiór następny ten sam co własny: jedna strona walidatorów.
    assert_eq!(node.asked(), ["/commit?height=1", &validators_path(1)]);

    let top = block_on(source.latest()).unwrap();
    assert_eq!(top, 8);
    node.asked.borrow_mut().clear();
    let done =
        block_on(source.update(first, top, period(), UPDATE_BUDGET, comet_now, || false)).unwrap();
    assert_eq!(done.block(), &chain[8]);
    // Bisekcja przez nagłówek 4, który zapowiada zbiór B: jego zbiór następny to strona
    // wysokości 5.
    assert_eq!(
        node.asked(),
        [
            "/commit?height=8",
            &validators_path(8),
            "/commit?height=4",
            &validators_path(4),
            &validators_path(5),
        ]
    );
}

/// Droga odświeżenia: bloki, którym odświeżenie po kolei zaufało (bisekcja przez 4, potem cel),
/// a pusta, gdy cel to zaufana wysokość.
#[test]
fn an_update_gives_the_blocks_it_trusted_on_its_way() {
    let (chain, _, _) = comet_chain();
    let node = Node::new();
    let source = Source::new(&node);
    let first = block_on(source.enter(&checkpoint(&chain[1]), period(), comet_now())).unwrap();
    let path =
        block_on(
            source.update_path(first.clone(), 8, period(), UPDATE_BUDGET, comet_now, || {
                false
            }),
        )
        .unwrap();
    assert_eq!(path, [trusted_at(&chain[4]), trusted_at(&chain[8])]);
    let none =
        block_on(
            source.update_path(first.clone(), 1, period(), UPDATE_BUDGET, comet_now, || {
                false
            }),
        )
        .unwrap();
    assert!(none.is_empty());
}

#[test]
fn every_transaction_is_proven_through_the_node_with_its_result() {
    let (chain, _) = comet();
    let node = Node::new();
    let source = Source::new(&node);
    let top = trusted_at(&chain[8].block);

    let mut proven = 0;
    for height in 1..8_u64 {
        let comet = &chain[height as usize];
        let next = linked_at(&chain[height as usize + 1].block);
        for tx in &comet.tx_hashes {
            let expected = outcome::prove(
                &comet.block.signed_header.header,
                &next,
                &comet.tx_hashes,
                &comet.outcomes,
                tx,
            )
            .unwrap();
            node.asked.borrow_mut().clear();
            assert_eq!(
                block_on(source.prove(&Linked::from(&top), height, tx)),
                Ok(expected)
            );
            // Nagłówki od 7 w dół do h+1, potem blok i wyniki.
            let mut asked: Vec<String> = (height + 1..8)
                .rev()
                .map(|below| format!("/header?height={below}"))
                .collect();
            asked.push(format!("/block?height={height}"));
            asked.push(format!("/block_results?height={height}"));
            assert_eq!(node.asked(), asked);
            proven += 1;
        }
    }
    assert_eq!(proven, 2 + 3 + 4 + 6);

    // Nagłówek h+1 powyżej zaufanego: najpierw odświeżenie.
    assert_eq!(
        block_on(source.prove(&Linked::from(&top), 8, &[0; 32])),
        Err(CometError::NotTrusted {
            height: 9,
            trusted: 8
        })
    );
    // Brak transakcji w bloku.
    assert_eq!(
        block_on(source.prove(&Linked::from(&top), 7, &[0xee; 32])),
        Ok(InBlock::Absent { height: 7 })
    );
}

/// Dowód z bajtami transakcji bloku: bajty w kolejności bloku, ich skróty to lista skrótów
/// dowodu zwięzłego, a to, co z niego wynika, jest tym samym, co daje pełny dowód.
#[test]
fn a_block_is_proven_with_the_bytes_of_its_transactions() {
    let (chain, _) = comet();
    let node = Node::new();
    let source = Source::new(&node);
    let mut proven = 0;
    // Bloki z transakcjami wektora; w każdym także skrót, którego blok nie ma.
    for height in (1..8_u64).filter(|height| !chain[*height as usize].txs.is_empty()) {
        let comet = &chain[height as usize];
        let next = linked_at(&chain[height as usize + 1].block);
        for tx in comet.tx_hashes.iter().chain([&[0xee; 32]]) {
            proven += 1;
            let evidence = block_on(source.in_block(&next, tx)).unwrap();
            assert_eq!(evidence.transactions, comet.txs);
            assert_eq!(evidence.compact.tx_hashes, comet.tx_hashes);
            assert_eq!(
                evidence.compact,
                outcome::Compact::of_block(height, &comet.tx_hashes, &comet.outcomes, tx).unwrap()
            );
            assert_eq!(
                Ok(evidence.found),
                outcome::prove(
                    &comet.block.signed_header.header,
                    &next,
                    &comet.tx_hashes,
                    &comet.outcomes,
                    tx,
                )
            );
        }
    }
    assert!(proven > 2 + 3 + 4 + 6, "{proven}");
}

#[test]
fn fields_outside_the_results_hash_do_not_matter_and_the_others_do() {
    let (chain, _) = comet();
    let node = Node::new();
    let source = Source::new(&node);
    let top = trusted_at(&chain[8].block);
    let tx = chain[5].tx_hashes[0];
    let path = "/block_results?height=5";
    let original = block_on(source.prove(&Linked::from(&top), 5, &tx)).unwrap();

    node.change(path, |result| {
        let first = &mut result["txs_results"][0];
        first["log"] = "\u{1b}[31mchanged".into();
        first["info"] = "changed".into();
        first["codespace"] = "other".into();
        first["events"] = serde_json::json!([{"type": "other", "attributes": []}]);
        result["finalize_block_events"] = serde_json::json!(null);
    });
    assert_eq!(
        block_on(source.prove(&Linked::from(&top), 5, &tx)),
        Ok(original)
    );

    for (field, value) in [
        ("code", serde_json::json!(1)),
        ("data", serde_json::json!("AQ==")),
        ("gas_wanted", serde_json::json!("1")),
        ("gas_used", serde_json::json!("1")),
    ] {
        let node = Node::new();
        node.change(path, |result| result["txs_results"][0][field] = value);
        assert_eq!(
            block_on(Source::new(&node).prove(&Linked::from(&top), 5, &tx)),
            Err(OutcomeError::ResultsHash { height: 5 }.into()),
            "{field}"
        );
    }
}

#[test]
fn blocks_and_results_from_the_wrong_height_or_changed_are_refused() {
    let (chain, _) = comet();
    let top = trusted_at(&chain[8].block);
    let tx = chain[5].tx_hashes[0];
    let prove = |node: &Node| block_on(Source::new(node).prove(&Linked::from(&top), 5, &tx));

    // Podmieniona transakcja bloku.
    let node = Node::new();
    node.change("/block?height=5", |result| {
        result["block"]["data"]["txs"][1] = "AAAA".into()
    });
    assert_eq!(
        prove(&node),
        Err(OutcomeError::DataHash { height: 5 }.into())
    );

    // Blok 7 podany jako 5: inny nagłówek wysokości.
    let node = Node::new();
    let seven = node.answers.borrow()["/block?height=7"].clone();
    node.answers
        .borrow_mut()
        .insert("/block?height=5".to_owned(), seven);
    assert!(
        matches!(prove(&node), Err(CometError::Invalid { reason, .. }) if reason.contains("height 7"))
    );

    // Nagłówek bloku 5 z innym AppHash: nie jest tym, który wskazuje nagłówek 6.
    let node = Node::new();
    node.change("/block?height=5", |result| {
        result["block"]["header"]["app_hash"] = "00".repeat(32).into()
    });
    assert_eq!(
        prove(&node),
        Err(OutcomeError::NotLinked { height: 5, next: 6 }.into())
    );

    // Wyniki innej wysokości.
    let node = Node::new();
    node.change("/block_results?height=5", |result| {
        result["height"] = "7".into()
    });
    assert!(
        matches!(prove(&node), Err(CometError::Invalid { reason, .. }) if reason.contains("height 7"))
    );

    // Wynik ponad liczbę transakcji: odmowa przy czytaniu.
    let node = Node::new();
    node.change("/block_results?height=5", |result| {
        let extra = result["txs_results"][0].clone();
        result["txs_results"].as_array_mut().unwrap().push(extra);
    });
    assert!(
        matches!(prove(&node), Err(CometError::Invalid { reason, .. }) if reason.contains("more results than the 4 transactions"))
    );

    // Wynik mniej.
    let node = Node::new();
    node.change("/block_results?height=5", |result| {
        result["txs_results"].as_array_mut().unwrap().pop();
    });
    assert_eq!(
        prove(&node),
        Err(OutcomeError::Count {
            height: 5,
            txs: 4,
            results: 3
        }
        .into())
    );

    // Nagłówek w łańcuchu wstecz z innym AppHash: ogniwo zerwane.
    let node = Node::new();
    node.change("/header?height=6", |result| {
        result["header"]["app_hash"] = "00".repeat(32).into()
    });
    assert!(matches!(
        prove(&node),
        Err(CometError::Light(LightError::Unlinked { height: 6, .. }))
    ));

    // Za daleko wstecz: odmowa bez pobierania.
    let node = Node::new();
    let a = validators(&["a1", "a2", "a3"]);
    let high = trusted(block(MAX_BACK as u64 + 10, &a, &a));
    assert!(matches!(
        block_on(Source::new(&node).prove(&Linked::from(&high), 8, &tx)),
        Err(CometError::Light(LightError::Unlinked { height: 9, .. }))
    ));
    assert!(node.asked().is_empty());
}

#[test]
fn a_node_without_the_data_is_unavailable_never_a_proof() {
    let (chain, _) = comet();
    let rpc = rpc();
    let top = trusted_at(&chain[8].block);
    let tx = chain[2].tx_hashes[0];

    // Odpowiedź węzła bez danych postawiona tam, o co pyta dowód bloku 2.
    for (name, path) in [
        ("future", "/block?height=2"),
        ("pruned", "/block_results?height=2"),
        ("no block", "/block?height=2"),
        ("no header", "/header?height=3"),
    ] {
        let node = Node::new();
        let refusal = rpc.refusals[name].clone();
        node.answer(path, refusal.status, refusal.body.clone());
        match block_on(Source::new(&node).prove(&Linked::from(&top), 2, &tx)) {
            Err(CometError::Unavailable { path: got, .. }) if got == path => {}
            other => panic!("{name}: {other:?}"),
        }
    }

    // Błąd JSON-RPC z HTTP 500 i z HTTP 404 to brak danych z tekstem węzła, oczyszczonym.
    for status in [500, 404] {
        let node = Node::new();
        node.answer(
            "/commit?height=1",
            status,
            "{\"jsonrpc\":\"2.0\",\"id\":-1,\"error\":{\"code\":-32603,\"message\":\"Internal error\",\"data\":\"height 1 is not available\\u001b[31m, lowest height is 3\"}}",
        );
        let error =
            block_on(Source::new(&node).enter(&checkpoint(&chain[1].block), period(), comet_now()));
        assert_eq!(
            error,
            Err(CometError::Unavailable {
                path: "/commit?height=1".to_owned(),
                reason: "Internal error height 1 is not available[31m, lowest height is 3"
                    .to_owned(),
            })
        );
    }
}

#[test]
fn only_a_strict_json_rpc_answer_is_read() {
    let (chain, _) = comet();
    let point = checkpoint(&chain[1].block);
    let enter = |status: u16, body: String| {
        let node = Node::new();
        node.answer("/commit?height=1", status, body);
        match block_on(Source::new(&node).enter(&point, period(), comet_now())) {
            Err(CometError::Invalid { reason, .. }) => reason,
            other => panic!("{other:?}"),
        }
    };
    let good = Node::new().body("/commit?height=1");
    let result = good["result"].to_string();

    assert!(
        enter(
            200,
            format!("{{\"jsonrpc\":\"1.0\",\"id\":-1,\"result\":{result}}}")
        )
        .contains("not JSON-RPC 2.0")
    );
    assert!(enter(200, format!("{{\"id\":-1,\"result\":{result}}}")).contains("not JSON-RPC 2.0"));
    assert!(enter(200, "{\"jsonrpc\":\"2.0\",\"id\":-1}".to_owned()).contains("neither"));
    assert!(
        enter(
            200,
            format!("{{\"jsonrpc\":\"2.0\",\"id\":-1,\"result\":{result},\"error\":{{\"message\":\"x\"}}}}")
        )
        .contains("both")
    );
    assert!(
        enter(
            200,
            format!("{{\"jsonrpc\":\"2.0\",\"id\":-1,\"error\":{{\"message\":\"x\"}},\"result\":{result}}}")
        )
        .contains("both")
    );
    assert!(
        enter(
            200,
            format!("{{\"jsonrpc\":\"2.0\",\"id\":-1,\"result\":{result}}} trailing")
        )
        .contains("trailing")
    );
    // Wynik z HTTP innym niż 200 i status nieznany.
    assert!(enter(500, good.to_string()).contains("status 500"));
    assert!(enter(302, good.to_string()).contains("status 302"));
    // Wynik null to brak danych, nie odpowiedź.
    let node = Node::new();
    node.answer(
        "/commit?height=1",
        200,
        "{\"jsonrpc\":\"2.0\",\"id\":-1,\"result\":null}",
    );
    assert!(matches!(
        block_on(Source::new(&node).enter(&point, period(), comet_now())),
        Err(CometError::Unavailable { .. })
    ));
}

#[test]
fn the_validators_answer_must_be_whole_and_of_its_height() {
    let (chain, _) = comet();
    let point = checkpoint(&chain[1].block);
    let path = validators_path(1);
    let refused = |change: &dyn Fn(&mut serde_json::Value)| {
        let node = Node::new();
        node.change(&path, change);
        block_on(Source::new(&node).enter(&point, period(), comet_now())).unwrap_err()
    };
    let invalid = |error: CometError, text: &str| match error {
        CometError::Invalid { reason, .. } if reason.contains(text) => {}
        error => panic!("{text}: {error:?}"),
    };

    invalid(
        refused(&|result| result["block_height"] = "2".into()),
        "the height 2",
    );
    invalid(refused(&|result| result["count"] = "2".into()), "count 2");
    invalid(
        refused(&|result| result["total"] = "0".into()),
        "the total 0",
    );
    invalid(
        refused(&|result| result["total"] = (MAX_VALIDATORS + 1).to_string().into()),
        &format!("the total {}", MAX_VALIDATORS + 1),
    );
    // Strona niepełna, a do sumy brakuje: nie ma następnej strony do zaufania.
    invalid(
        refused(&|result| result["total"] = "4".into()),
        "before the last one",
    );
    invalid(
        refused(&|result| result["count"] = "x".into()),
        "not an integer",
    );

    // Moc, przy której `Set::new` by spanikował: odmowa rdzenia.
    let error =
        refused(&|result| result["validators"][0]["voting_power"] = i64::MAX.to_string().into());
    assert!(matches!(
        error,
        CometError::Light(LightError::Validators { height: 1, .. })
    ));
    // Zbiór inny niż w nagłówku: odmowa weryfikatora.
    let error = refused(&|result| {
        result["validators"].as_array_mut().unwrap().pop();
        result["count"] = "2".into();
        result["total"] = "2".into();
    });
    assert!(matches!(
        error,
        CometError::Light(LightError::Invalid { height: 1, .. })
    ));

    // Commit innej wysokości.
    let node = Node::new();
    let two = node.answers.borrow()["/commit?height=2"].clone();
    node.answers
        .borrow_mut()
        .insert("/commit?height=1".to_owned(), two);
    invalid(
        block_on(Source::new(&node).enter(&point, period(), comet_now())).unwrap_err(),
        "the height 2",
    );
}

#[test]
fn an_answer_above_its_limit_is_too_large() {
    let (chain, _) = comet();
    let node = Node::new();
    node.answer("/commit?height=1", 200, vec![b' '; COMMIT_LIMIT + 1]);
    assert_eq!(
        block_on(Source::new(&node).enter(&checkpoint(&chain[1].block), period(), comet_now())),
        Err(CometError::TooLarge {
            path: "/commit?height=1".to_owned(),
            limit: COMMIT_LIMIT
        })
    );
    // Dokładnie na limicie przechodzi limit (i odpada jako zła odpowiedź).
    let mut padded = node_body("/header");
    padded.resize(HEADER_LIMIT, b' ');
    let node = Node::new();
    node.answer("/header", 200, padded);
    assert_eq!(block_on(Source::new(&node).latest()), Ok(8));
}

#[test]
fn the_first_header_is_the_one_of_height_one() {
    let (chain, _) = comet();
    let node = Node::new();
    let hash = chain[1].block.signed_header.header.hash();
    let read = block_on(Source::new(&node).first()).unwrap();
    assert_eq!(read, hash.as_bytes());
    // Inny nagłówek pod tym pytaniem.
    node.answer("/header?height=1", 200, node_body("/header?height=2"));
    assert!(matches!(
        block_on(Source::new(&node).first()),
        Err(CometError::Invalid { reason, .. }) if reason == "the height 2"
    ));
}

fn node_body(path: &str) -> Vec<u8> {
    Node::new().answers.borrow()[path].body.clone()
}

/// Strona `/validators` wysokości 1 z `count` kopiami pierwszego walidatora wektora i sumą
/// `total`.
fn page(node: &Node, page: usize, count: usize, total: usize) {
    let mut body = node.body(&validators_path(1));
    let first = body["result"]["validators"][0].clone();
    body["result"]["validators"] = serde_json::Value::Array(vec![first; count]);
    body["result"]["count"] = count.to_string().into();
    body["result"]["total"] = total.to_string().into();
    node.answer(
        &format!("/validators?height=1&page={page}&per_page={PER_PAGE}"),
        200,
        serde_json::to_vec(&body).unwrap(),
    );
}

#[test]
fn the_validators_are_gathered_from_full_pages_with_one_total() {
    let (chain, _) = comet();
    let point = checkpoint(&chain[1].block);
    let enter =
        |node: &Node| block_on(Source::new(node).enter(&point, period(), comet_now())).unwrap_err();
    let invalid = |error: CometError, text: &str| match error {
        CometError::Invalid { reason, .. } if reason.contains(text) => {}
        error => panic!("{text}: {error:?}"),
    };

    // Strona większa niż PER_PAGE.
    let node = Node::new();
    page(&node, 1, PER_PAGE + 1, PER_PAGE + 1);
    invalid(enter(&node), &format!("{} validators", PER_PAGE + 1));

    // Dwie strony składają cały zbiór (tu z powtórzeniami, więc odmawia rdzeń, ale dopiero po
    // zebraniu obu stron).
    let node = Node::new();
    page(&node, 1, PER_PAGE, 150);
    page(&node, 2, 50, 150);
    assert!(matches!(
        enter(&node),
        CometError::Light(LightError::Validators { height: 1, reason }) if reason.contains("twice")
    ));
    assert_eq!(
        node.asked()[1..],
        [
            validators_path(1),
            format!("/validators?height=1&page=2&per_page={PER_PAGE}")
        ]
    );

    // Suma zmieniona na drugiej stronie.
    let node = Node::new();
    page(&node, 1, PER_PAGE, 150);
    page(&node, 2, 50, 151);
    invalid(enter(&node), "the total 151");

    // Druga strona pełna, a razem więcej niż suma: odmowa bez pytania o trzecią.
    let node = Node::new();
    page(&node, 1, PER_PAGE, 150);
    page(&node, 2, PER_PAGE, 150);
    invalid(enter(&node), "before the last one");
    assert_eq!(node.asked().len(), 3);

    // Druga strona za długa albo za krótka (a trzeciej nie ma, bo pierwsza i druga muszą być
    // pełne).
    let node = Node::new();
    page(&node, 1, PER_PAGE, 150);
    page(&node, 2, 60, 150);
    invalid(enter(&node), "before the last one");
    let node = Node::new();
    page(&node, 1, PER_PAGE, 150);
    page(&node, 2, 40, 150);
    invalid(enter(&node), "before the last one");
}

/// Atrapa transportu, która nie pilnuje limitu (łamie kontrakt [`Fetch`]).
struct Careless(Answer);

impl Fetch for Careless {
    async fn get(&self, _: &str, _: usize) -> Result<Answer, FetchError> {
        Ok(self.0.clone())
    }
}

#[test]
fn an_answer_above_its_limit_is_refused_even_from_a_careless_transport() {
    let mut body = node_body("/header");
    body.resize(HEADER_LIMIT + 1, b' ');
    let source = Source::new(Careless(Answer { status: 200, body }));
    assert_eq!(
        block_on(source.latest()),
        Err(CometError::TooLarge {
            path: "/header".to_owned(),
            limit: HEADER_LIMIT
        })
    );
}

#[test]
fn the_text_of_the_node_is_cut() {
    let node = Node::new();
    let long = "x".repeat(1000);
    node.answer(
        "/header",
        500,
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":-1,\"error\":{{\"message\":\"{long}\",\"data\":\"\"}}}}"
        ),
    );
    match block_on(Source::new(&node).latest()) {
        Err(CometError::Unavailable { reason, .. }) => assert_eq!(reason.chars().count(), 200),
        other => panic!("{other:?}"),
    }
    // Znak odwrócenia kierunku pisma i znak zerowej szerokości to `?`.
    let node = Node::new();
    node.answer(
        "/header",
        500,
        "{\"jsonrpc\":\"2.0\",\"id\":-1,\"error\":{\"message\":\"a\\u202eb\\u200bc\",\"data\":\"\"}}",
    );
    match block_on(Source::new(&node).latest()) {
        Err(CometError::Unavailable { reason, .. }) => assert_eq!(reason, "a?b?c "),
        other => panic!("{other:?}"),
    }
}

/// Węzeł z odpowiedziami zbudowanymi z bloków testgen (serde tendermint pisze JSON jak
/// CometBFT), każda odpowiedź `/commit` dopełniona spacjami do `padding` bajtów.
fn testgen_node(chain: &[LightBlock], padding: usize) -> Node {
    let node = Node {
        answers: RefCell::new(HashMap::new()),
        asked: RefCell::new(Vec::new()),
    };
    let envelope = |result: serde_json::Value| {
        serde_json::to_vec(&serde_json::json!({"jsonrpc": "2.0", "id": -1, "result": result}))
            .unwrap()
    };
    for block in &chain[1..] {
        let height = block.signed_header.header.height.value();
        let mut commit = envelope(serde_json::json!({
            "signed_header": block.signed_header,
            "canonical": true,
        }));
        commit.resize(commit.len().max(padding), b' ');
        node.answer(&format!("/commit?height={height}"), 200, commit);
        for (height, set) in [
            (height, &block.validators),
            (height + 1, &block.next_validators),
        ] {
            let count = set.validators().len().to_string();
            node.answer(
                &validators_path(height),
                200,
                envelope(serde_json::json!({
                    "block_height": height.to_string(),
                    "validators": set.validators(),
                    "count": count,
                    "total": count,
                })),
            );
        }
    }
    node
}

#[test]
fn an_update_stops_at_its_byte_budget_and_keeps_its_progress() {
    // Każda wysokość ma nowy zbiór, więc bisekcja pobiera wiele bloków, a każdy commit ma prawie
    // COMMIT_LIMIT bajtów.
    let last = light::MAX_BLOCKS as u64 + 2;
    let sets: Vec<Vec<Validator>> = (0..=last + 1)
        .map(|height| validators(&[&format!("v{height}a"), &format!("v{height}b")]))
        .collect();
    let chain: Vec<LightBlock> = (0..=last)
        .map(|height| {
            let height = height.max(1);
            block(height, &sets[height as usize], &sets[height as usize + 1])
        })
        .collect();

    // Bez dopełnienia odpowiedzi węzła dają ten sam łańcuch co bloki.
    let node = testgen_node(&chain, 0);
    let done = block_on(Source::new(&node).update(
        trusted(chain[1].clone()),
        5,
        period(),
        UPDATE_BUDGET,
        || after(5, 1),
        || false,
    ))
    .unwrap();
    assert_eq!(done, trusted(chain[5].clone()));

    let node = testgen_node(&chain, COMMIT_LIMIT - 1024);
    let stopped = block_on(Source::new(&node).update(
        trusted(chain[1].clone()),
        last,
        period(),
        UPDATE_BUDGET,
        || after(last, 1),
        || false,
    ))
    .unwrap_err();
    assert_eq!(
        stopped.error,
        CometError::Budget {
            limit: UPDATE_BUDGET
        }
    );
    let commits = node
        .asked()
        .iter()
        .filter(|path| path.starts_with("/commit"))
        .count();
    assert_eq!(commits, UPDATE_BUDGET / (COMMIT_LIMIT - 1024) + 1);
    assert!(stopped.trusted.height() > 1);
    assert_eq!(
        stopped.trusted,
        trusted(chain[stopped.trusted.height() as usize].clone())
    );
}

#[test]
fn an_update_may_spend_exactly_its_byte_budget() {
    let last = 24;
    let sets: Vec<Vec<Validator>> = (0..=last + 1)
        .map(|height| validators(&[&format!("v{height}a"), &format!("v{height}b")]))
        .collect();
    let chain: Vec<LightBlock> = (0..=last)
        .map(|height| {
            let height = height.max(1);
            block(height, &sets[height as usize], &sets[height as usize + 1])
        })
        .collect();
    let update = |node: &Node| {
        node.asked.borrow_mut().clear();
        block_on(Source::new(node).update(
            trusted(chain[1].clone()),
            last,
            period(),
            UPDATE_BUDGET,
            || after(last, 1),
            || false,
        ))
    };

    // Odpowiedzi bez dopełnienia, potem dopełnione spacjami do sumy równej budżetowi.
    let node = testgen_node(&chain, 0);
    assert_eq!(
        update(&node).unwrap(),
        trusted(chain[last as usize].clone())
    );
    let asked = node.asked();
    let once: Vec<&String> = asked
        .iter()
        .filter(|path| {
            path.starts_with("/commit") && asked.iter().filter(|p| p == path).count() == 1
        })
        .collect();
    let spent: usize = asked
        .iter()
        .map(|path| node.answers.borrow()[path].body.len())
        .sum();
    let mut missing = UPDATE_BUDGET - spent;
    for path in &once {
        let mut answers = node.answers.borrow_mut();
        let body = &mut answers.get_mut(*path).unwrap().body;
        let more = missing.min(COMMIT_LIMIT - body.len());
        body.resize(body.len() + more, b' ');
        missing -= more;
    }
    assert_eq!(missing, 0, "{} commits are too few", once.len());
    assert_eq!(
        update(&node).unwrap(),
        trusted(chain[last as usize].clone())
    );
    assert_eq!(node.asked(), asked);

    // Jeden bajt więcej: budżet przekroczony.
    let path = once
        .iter()
        .find(|path| node.answers.borrow()[**path].body.len() < COMMIT_LIMIT)
        .expect("a commit below its limit");
    node.answers
        .borrow_mut()
        .get_mut(*path)
        .unwrap()
        .body
        .push(b' ');
    assert_eq!(
        update(&node).unwrap_err().error,
        CometError::Budget {
            limit: UPDATE_BUDGET
        }
    );
}

#[test]
fn a_proof_may_reach_exactly_max_back_headers_back() {
    // Zaufany nagłówek MAX_BACK + 1 nad wysokością h + 1: węzeł jest pytany o MAX_BACK nagłówków
    // (każdy ten sam, więc pierwsze ogniwo jest zerwane).
    let a = validators(&["a1", "a2", "a3"]);
    let height = 8;
    let top = trusted(block(height + 1 + MAX_BACK as u64, &a, &a));
    let node = Node::new();
    let header = node.answers.borrow()["/header?height=7"].body.clone();
    for below in height + 1..top.height() {
        node.answer(&format!("/header?height={below}"), 200, header.clone());
    }
    let error =
        block_on(Source::new(&node).prove(&Linked::from(&top), height, &[0; 32])).unwrap_err();
    let link = format!("the header of height {}", top.height());
    assert!(
        matches!(&error, CometError::Light(LightError::Unlinked { reason, .. }) if reason.ends_with(&link)),
        "{error:?}"
    );
    assert_eq!(node.asked().len(), MAX_BACK);
}

#[test]
fn a_set_larger_than_a_page_is_gathered_as_cometbft_cuts_it() {
    let pages = rpc().pages;
    let node = Node {
        answers: RefCell::new(
            pages
                .answers
                .into_iter()
                .map(|vector| (vector.path.clone(), vector.into()))
                .collect(),
        ),
        asked: RefCell::new(Vec::new()),
    };
    let mut hash = [0; 32];
    hex::decode_to_slice(&pages.hash, &mut hash).unwrap();
    let point = light::Checkpoint {
        chain_id: pages.chain_id,
        height: pages.height,
        hash,
    };
    let trusted = block_on(Source::new(&node).enter(&point, period(), comet_now())).unwrap();
    assert_eq!(trusted.block().validators.validators().len(), 150);
    assert_eq!(
        node.asked(),
        [
            "/commit?height=7".to_owned(),
            format!("/validators?height=7&page=1&per_page={PER_PAGE}"),
            format!("/validators?height=7&page=2&per_page={PER_PAGE}"),
        ]
    );
}

#[test]
fn a_height_without_a_next_one_is_not_trusted() {
    let (chain, _) = comet();
    let node = Node::new();
    assert_eq!(
        block_on(Source::new(&node).prove(
            &Linked::from(&trusted_at(&chain[8].block)),
            u64::MAX,
            &[0; 32]
        )),
        Err(CometError::NotTrusted {
            height: u64::MAX,
            trusted: 8
        })
    );
    assert!(node.asked().is_empty());
}

#[test]
fn a_block_whose_transactions_take_more_than_a_block_is_refused_while_read() {
    let (chain, _) = comet();
    let top = trusted_at(&chain[8].block);
    let refused = |txs: serde_json::Value| {
        let node = Node::new();
        node.change("/block?height=5", |result| {
            result["block"]["data"]["txs"] = txs
        });
        match block_on(Source::new(&node).prove(&Linked::from(&top), 5, &[0; 32])) {
            Err(CometError::Invalid { reason, .. }) => reason,
            other => panic!("{other:?}"),
        }
    };
    let block_bytes = light::BLOCK_MAX_BYTES as usize;
    // Więcej transakcji niż FW-303, choć w bajtach bloku.
    let many = serde_json::Value::Array(vec!["".into(); light::BLOCK_MAX_TXS + 1]);
    assert!(refused(many).contains("more than the 10000 transactions"));
    // Najwięcej transakcji przechodzi czytanie (i odpada dopiero na liczbie wyników).
    let node = Node::new();
    node.change("/block?height=5", |result| {
        result["block"]["data"]["txs"] =
            serde_json::Value::Array(vec!["".into(); light::BLOCK_MAX_TXS])
    });
    node.change("/block_results?height=5", |result| {
        result["txs_results"] = serde_json::json!([{}])
    });
    assert_eq!(
        block_on(Source::new(&node).prove(&Linked::from(&top), 5, &[0; 32])),
        Err(OutcomeError::Count {
            height: 5,
            txs: light::BLOCK_MAX_TXS,
            results: 1
        }
        .into())
    );
    // Jedna transakcja wielkości bloku z tagiem i długością przekracza blok.
    let whole = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        vec![7; block_bytes - 3],
    );
    assert!(refused(serde_json::json!([whole])).contains("take more than"));
    // Ta sama bez jednego bajtu mieści się w bloku (i odpada dopiero na skrócie bloku).
    let fits = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        vec![7; block_bytes - 4],
    );
    let node = Node::new();
    node.change("/block?height=5", |result| {
        result["block"]["data"]["txs"] = serde_json::json!([fits])
    });
    node.change("/block_results?height=5", |result| {
        result["txs_results"] = serde_json::json!([{}])
    });
    assert_eq!(
        block_on(Source::new(&node).prove(&Linked::from(&top), 5, &[0; 32])),
        Err(OutcomeError::DataHash { height: 5 }.into())
    );
}

#[test]
fn an_update_past_its_deadline_keeps_every_block_it_took_and_goes_on_from_them() {
    // Każda wysokość ma nowy zbiór: odświeżenie od 1 do 24 idzie blok po bloku przez bisekcję.
    let last = 24;
    let sets: Vec<Vec<Validator>> = (0..=last + 1)
        .map(|height| validators(&[&format!("v{height}a"), &format!("v{height}b")]))
        .collect();
    let chain: Vec<LightBlock> = (0..=last)
        .map(|height| {
            let height = height.max(1);
            block(height, &sets[height as usize], &sets[height as usize + 1])
        })
        .collect();
    let node = testgen_node(&chain, 0);
    let source = Source::new(&node);

    // Termin mija po sześciu pobranych blokach, po trzy żądania (commit i dwa zbiory; bisekcja
    // odstępu 23 bez wspólnych walidatorów potrzebuje pięciu bloków do pierwszego przyjętego);
    // każde następne odświeżenie zaczyna od postępu.
    let mut trusted = trusted(chain[1].clone());
    let mut rounds = 0;
    let done = loop {
        rounds += 1;
        let requests = std::cell::Cell::new(0);
        let expired = || {
            requests.set(requests.get() + 1);
            requests.get() > 18
        };
        match block_on(source.update(
            trusted.clone(),
            last,
            period(),
            UPDATE_BUDGET,
            || after(last, 1),
            expired,
        )) {
            Ok(done) => break done,
            Err(stopped) => {
                assert_eq!(stopped.error, CometError::Deadline);
                assert!(stopped.trusted.height() >= trusted.height());
                trusted = stopped.trusted;
            }
        }
        assert!(rounds < 20, "no progress");
    };
    assert_eq!(done, trusted_fn(&chain, last));
    assert!(rounds > 1);

    // Termin na dwa bloki: bisekcja od celu nie zdąży do bloku, który przyjmie, ale cel we froncie
    // poprzedniej próby idzie dalej.
    let mut trusted = trusted_fn(&chain, 1);
    let mut frontier = None;
    let mut rounds = 0;
    while trusted.height() < last {
        rounds += 1;
        let requests = std::cell::Cell::new(0);
        let target = frontier.unwrap_or(last);
        match block_on(source.update(
            trusted.clone(),
            target,
            period(),
            UPDATE_BUDGET,
            || after(last, 1),
            || {
                requests.set(requests.get() + 1);
                requests.get() > 6
            },
        )) {
            Ok(done) => {
                trusted = done;
                frontier = None;
            }
            Err(stopped) => {
                assert_eq!(stopped.error, CometError::Deadline);
                assert!(stopped.frontier.is_some_and(|height| height <= target));
                trusted = stopped.trusted;
                frontier = stopped.frontier;
            }
        }
        assert!(rounds < 200, "no progress");
    }

    // Termin, który minął od razu: pierwszy blok idzie i tak (cel, któremu zaufany zbiór nie
    // ufa), a front to następny blok bisekcji; postęp to stan wejściowy.
    node.asked.borrow_mut().clear();
    let start = trusted_fn(&chain, 1);
    let stopped = block_on(source.update(
        start.clone(),
        last,
        period(),
        UPDATE_BUDGET,
        || after(last, 1),
        || true,
    ))
    .unwrap_err();
    let pivot = stopped.frontier.expect("a frontier");
    assert!((2..last).contains(&pivot), "{pivot}");
    assert_eq!(
        (stopped.error, stopped.trusted),
        (CometError::Deadline, start.clone())
    );
    let first = [
        format!("/commit?height={last}"),
        format!("/validators?height={last}&page=1&per_page={PER_PAGE}"),
        format!("/validators?height={}&page=1&per_page={PER_PAGE}", last + 1),
    ];
    assert_eq!(node.asked(), first);
    node.asked.borrow_mut().clear();

    // Termin, który mija w środku drugiego bloku: po commicie i zbiorze, przed zbiorem
    // następnym.
    let requests = std::cell::Cell::new(0);
    let stopped = block_on(source.update(
        start.clone(),
        last,
        period(),
        UPDATE_BUDGET,
        || after(last, 1),
        || {
            requests.set(requests.get() + 1);
            requests.get() > 2
        },
    ))
    .unwrap_err();
    assert_eq!(
        (stopped.error, stopped.trusted, stopped.frontier),
        (CometError::Deadline, start.clone(), Some(pivot))
    );
    let mut asked = first.to_vec();
    asked.push(format!("/commit?height={pivot}"));
    asked.push(format!(
        "/validators?height={pivot}&page=1&per_page={PER_PAGE}"
    ));
    assert_eq!(node.asked(), asked);

    // Mniejszy budżet wołającego.
    let stopped = block_on(source.update(
        trusted_fn(&chain, 1),
        last,
        period(),
        1024,
        || after(last, 1),
        || false,
    ))
    .unwrap_err();
    assert_eq!(stopped.error, CometError::Budget { limit: 1024 });
    assert_eq!(stopped.frontier, Some(last));

    // Inny błąd węzła: bez frontu, bo pierwotny cel się mieścił.
    node.answers.borrow_mut().insert(
        format!("/commit?height={last}"),
        Answer {
            status: 500,
            body: b"{}".to_vec(),
        },
    );
    let stopped = block_on(source.update(
        trusted_fn(&chain, 1),
        last,
        period(),
        UPDATE_BUDGET,
        || after(last, 1),
        || false,
    ))
    .unwrap_err();
    assert!(
        !matches!(
            stopped.error,
            CometError::Deadline | CometError::Budget { .. }
        ),
        "{:?}",
        stopped.error
    );
    assert_eq!(stopped.frontier, None);
}

fn trusted_fn(chain: &[LightBlock], height: u64) -> light::Trusted {
    trusted(chain[height as usize].clone())
}
