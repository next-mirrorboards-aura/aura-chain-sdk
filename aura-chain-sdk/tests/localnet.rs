//! Klient zapytań aura chaina na localnecie z `axmx localnet up`: echo jest w katalogu z bajtami
//! wpisu z kitu. Wymaga działającego localnetu, więc uruchamia się jawnie, na własnym świeżym
//! localnecie:
//!
//! ```text
//! axmx localnet up
//! cargo test -p aura-chain-sdk --test localnet -- --ignored
//! axmx localnet down
//! ```
//!
//! Port: gRPC aury z `axmx localnet up` (9190) albo szósty port jednego zakresu `AXMX_E2E_PORTS` (szesnaście portów).

use aura_chain_sdk::chain::Chain;
use connectrpc::Protocol;
use connectrpc::client::{ClientConfig, Http2Connection};

fn aura_grpc() -> http::Uri {
    let port = match std::env::var("AXMX_E2E_PORTS") {
        Ok(range) => {
            let (first, last) = range
                .split_once('-')
                .expect("AXMX_E2E_PORTS is a range first-last");
            let first: u16 = first.parse().expect("AXMX_E2E_PORTS starts with a port");
            let last: u16 = last.parse().expect("AXMX_E2E_PORTS ends with a port");
            assert_eq!(last - first + 1, 16, "AXMX_E2E_PORTS has exactly 16 ports");
            first + 5
        }
        Err(_) => 9190,
    };
    format!("http://127.0.0.1:{port}").parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs `axmx localnet up` on this computer"]
async fn the_localnet_catalog_has_echo_from_the_kit() {
    let uri = aura_grpc();
    let connection = Http2Connection::connect_plaintext(uri.clone())
        .await
        .expect("the aura gRPC answers")
        .shared(4);
    let chain = Chain::new(
        connection,
        ClientConfig::new(uri).with_protocol(Protocol::Grpc),
    );

    let entry = chain
        .latest(xboards_echo_api::ECHO_SERVICE_NAME)
        .await
        .unwrap()
        .expect("echo is in the catalog");
    assert_eq!(entry.r#type, xboards_echo_api::ECHO_SERVICE_NAME);
    assert!(entry.version >= 1);
    assert_eq!(entry.descriptor_set, xboards_echo_api::CATALOG_ENTRY);

    assert_eq!(
        chain.latest("xboards.nothing.v1.Nothing").await.unwrap(),
        None
    );
}
