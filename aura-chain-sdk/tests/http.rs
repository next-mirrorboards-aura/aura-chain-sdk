//! `comet::HttpFetch` przeciw serwerowi TCP, który odpowiada surowymi bajtami HTTP/1.1.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aura_chain_sdk::comet::{Answer, Fetch, FetchError, HttpFetch};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// Serwer, który na każde żądanie odpisuje kolejną odpowiedź z `answers` (bajty po nagłówkach
/// i przerwa przed resztą; pusta to zamknięcie połączenia bez odpowiedzi), liczy połączenia
/// i oddaje głowy żądań.
async fn serve(
    answers: Vec<(Vec<u8>, Duration, Vec<u8>)>,
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    mpsc::UnboundedReceiver<String>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let (heads, received) = mpsc::unbounded_channel();
    let counted = connections.clone();
    let answers = Arc::new(std::sync::Mutex::new(answers.into_iter()));
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            counted.fetch_add(1, Ordering::SeqCst);
            let (answers, heads) = (answers.clone(), heads.clone());
            tokio::spawn(async move {
                loop {
                    let mut head = Vec::new();
                    let mut byte = [0; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                            break;
                        }
                        head.push(byte[0]);
                    }
                    if !head.ends_with(b"\r\n\r\n") {
                        return;
                    }
                    let _ = heads.send(String::from_utf8(head).unwrap());
                    let Some((first, pause, rest)) = answers.lock().unwrap().next() else {
                        return;
                    };
                    // Pusta odpowiedź: serwer zamyka połączenie bez odpowiedzi.
                    if first.is_empty() {
                        return;
                    }
                    if stream.write_all(&first).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(pause).await;
                    if stream.write_all(&rest).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (address, connections, received)
}

fn response(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

fn now(bytes: Vec<u8>) -> (Vec<u8>, Duration, Vec<u8>) {
    (bytes, Duration::ZERO, Vec::new())
}

#[tokio::test]
async fn answers_come_back_with_their_status_over_one_connection() {
    let (address, connections, mut heads) = serve(vec![
        now(response("200 OK", "", b"{\"a\":1}")),
        now(response("500 Internal Server Error", "", b"{\"error\":1}")),
        now(response(
            "302 Found",
            "Location: http://elsewhere/\r\n",
            b"",
        )),
    ])
    .await;
    let fetch = HttpFetch::new(address, Duration::from_secs(5));

    assert_eq!(
        fetch.get("/header?height=5", 64).await,
        Ok(Answer {
            status: 200,
            body: b"{\"a\":1}".to_vec()
        })
    );
    let head = heads.recv().await.unwrap();
    assert!(
        head.starts_with("GET /header?height=5 HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.to_lowercase()
            .contains(&format!("host: {address}\r\n")),
        "{head}"
    );
    assert!(!head.to_lowercase().contains("accept-encoding"), "{head}");

    assert_eq!(fetch.get("/commit", 64).await.unwrap().status, 500);
    // Przekierowanie wraca ze swoim statusem, bez podążania.
    assert_eq!(fetch.get("/block", 64).await.unwrap().status, 302);
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_body_above_the_limit_is_too_large_and_at_the_limit_it_passes() {
    let body = vec![b'x'; 100];
    let (address, _, _) = serve(vec![
        now(response("200 OK", "", &body)),
        now(response("200 OK", "", &body)),
    ])
    .await;
    let fetch = HttpFetch::new(address, Duration::from_secs(5));
    assert_eq!(fetch.get("/", 100).await.unwrap().body, body);
    assert_eq!(
        fetch.get("/", 99).await,
        Err(FetchError::TooLarge { limit: 99 })
    );
}

#[tokio::test]
async fn an_encoded_body_is_refused() {
    let (address, _, _) = serve(vec![now(response(
        "200 OK",
        "Content-Encoding: gzip\r\n",
        b"x",
    ))])
    .await;
    let fetch = HttpFetch::new(address, Duration::from_secs(5));
    assert!(matches!(
        fetch.get("/", 64).await,
        Err(FetchError::Failed(reason)) if reason.contains("encoded")
    ));
}

#[tokio::test]
async fn a_slow_body_runs_into_the_timeout_of_the_whole_request() {
    let full = response("200 OK", "", b"0123456789");
    let (head, body) = full.split_at(full.len() - 10);
    let (address, connections, _) = serve(vec![
        (head.to_vec(), Duration::from_secs(5), body.to_vec()),
        now(response("200 OK", "", b"ok")),
    ])
    .await;
    let fetch = HttpFetch::new(address, Duration::from_millis(300));
    assert!(matches!(
        fetch.get("/slow", 64).await,
        Err(FetchError::Failed(reason)) if reason.contains("no answer in")
    ));
    // Przerwane połączenie jest porzucone; następne żądanie łączy się od nowa.
    assert_eq!(fetch.get("/", 64).await.unwrap().body, b"ok");
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_closed_connection_is_opened_again() {
    let (address, connections, _) = serve(vec![
        now(response("200 OK", "Connection: close\r\n", b"one")),
        now(response("200 OK", "", b"two")),
    ])
    .await;
    let fetch = HttpFetch::new(address, Duration::from_secs(5));
    assert_eq!(fetch.get("/", 64).await.unwrap().body, b"one");
    assert_eq!(fetch.get("/", 64).await.unwrap().body, b"two");
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn no_server_is_a_failure() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let fetch = HttpFetch::new(address, Duration::from_secs(5));
    assert!(matches!(
        fetch.get("/", 64).await,
        Err(FetchError::Failed(reason)) if reason.contains("connect")
    ));
}

#[tokio::test]
async fn a_reused_connection_closed_by_the_node_is_tried_once_more_on_a_fresh_one() {
    let (address, connections, _) = serve(vec![
        now(response("200 OK", "", b"one")),
        now(Vec::new()),
        now(response("200 OK", "", b"two")),
    ])
    .await;
    let fetch = HttpFetch::new(address, Duration::from_secs(5));
    assert_eq!(fetch.get("/", 64).await.unwrap().body, b"one");
    assert_eq!(fetch.get("/", 64).await.unwrap().body, b"two");
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_fresh_connection_closed_by_the_node_is_a_failure() {
    let (address, connections, _) = serve(vec![now(Vec::new()), now(Vec::new())]).await;
    let fetch = HttpFetch::new(address, Duration::from_secs(5));
    assert!(matches!(
        fetch.get("/", 64).await,
        Err(FetchError::Failed(reason)) if reason.contains("request")
    ));
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_refused_answer_leaves_no_connection_behind() {
    let (address, connections, _) = serve(vec![
        now(response("200 OK", "", &[b'x'; 100])),
        now(response("200 OK", "Content-Encoding: gzip\r\n", b"x")),
        now(response("200 OK", "", b"ok")),
    ])
    .await;
    let fetch = HttpFetch::new(address, Duration::from_secs(5));
    assert_eq!(
        fetch.get("/", 10).await,
        Err(FetchError::TooLarge { limit: 10 })
    );
    assert!(fetch.get("/", 64).await.is_err());
    assert_eq!(fetch.get("/", 64).await.unwrap().body, b"ok");
    assert_eq!(connections.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_chunked_body_above_the_limit_is_too_large() {
    let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..4 {
        chunked.extend_from_slice(b"10\r\n0123456789abcdef\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let (address, _, _) = serve(vec![now(chunked.clone()), now(chunked)]).await;
    let fetch = HttpFetch::new(address, Duration::from_secs(5));
    assert_eq!(
        fetch.get("/", 63).await,
        Err(FetchError::TooLarge { limit: 63 })
    );
    assert_eq!(fetch.get("/", 64).await.unwrap().body.len(), 64);
}

#[tokio::test]
async fn requests_at_the_same_time_take_turns() {
    let (address, connections, _) = serve(vec![
        now(response("200 OK", "", b"a")),
        now(response("200 OK", "", b"a")),
    ])
    .await;
    let fetch = HttpFetch::new(address, Duration::from_secs(5));
    let (first, second) = tokio::join!(fetch.get("/", 64), fetch.get("/", 64));
    assert_eq!(first.unwrap().body, b"a");
    assert_eq!(second.unwrap().body, b"a");
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}
