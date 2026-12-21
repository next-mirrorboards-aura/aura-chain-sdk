//! Klient zapytań aura chaina na localnecie z `axmx localnet up`: echo jest w katalogu z bajtami
//! wpisu z kitu, z dowodem względem nagłówka, któremu ufa lekki klient. Wymaga działającego localnetu, więc uruchamia się jawnie, na własnym świeżym
//! localnecie:
//!
//! ```text
//! axmx localnet up
//! cargo test -p aura-chain-sdk --test localnet -- --ignored
//! axmx localnet down
//! ```
//!
//! Porty: gRPC aury z `axmx localnet up` (9190) albo szósty port jednego zakresu `AXMX_E2E_PORTS`
//! (szesnaście portów), CometBFT RPC aury (26757) albo piąty.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aura_chain_sdk::catalog;
use aura_chain_sdk::chain::Chain;
use aura_chain_sdk::comet::{Fetch as _, HttpFetch, Source, UPDATE_BUDGET};
use aura_chain_sdk::light::{Checkpoint, TrustPeriod, Trusted};
use connectrpc::client::Http2Connection;
use tendermint::Time;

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

/// Port CometBFT RPC aury: z `axmx localnet up` (26757) albo piąty port `AXMX_E2E_PORTS`.
fn aura_rpc() -> std::net::SocketAddr {
    let port = match std::env::var("AXMX_E2E_PORTS") {
        Ok(range) => {
            let (first, _) = range
                .split_once('-')
                .expect("AXMX_E2E_PORTS is a range first-last");
            first
                .parse::<u16>()
                .expect("AXMX_E2E_PORTS starts with a port")
                + 4
        }
        Err(_) => 26757,
    };
    std::net::SocketAddr::from(([127, 0, 0, 1], port))
}

fn now() -> Time {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    Time::from_unix_timestamp(since.as_secs() as i64, since.subsec_nanos()).unwrap()
}

/// Najnowszy nagłówek, któremu ufa lekki klient od najnowszego nagłówka węzła jako punktu
/// (jak u axmx), odświeżony o kilka bloków.
async fn trusted() -> Trusted {
    let fetch = HttpFetch::new(aura_rpc(), Duration::from_secs(5));
    let answer = fetch
        .get("/commit", 1024 * 1024)
        .await
        .expect("aura answers /commit");
    let commit: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
    let signed = &commit["result"]["signed_header"];
    let mut hash = [0; 32];
    hex::decode_to_slice(
        signed["commit"]["block_id"]["hash"].as_str().unwrap(),
        &mut hash,
    )
    .unwrap();
    let checkpoint = Checkpoint {
        chain_id: "aura-localnet".to_owned(),
        height: signed["header"]["height"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap(),
        hash,
    };
    let source = Source::new(fetch);
    let period = TrustPeriod::of_unbonding(Duration::MAX);
    let entered = source.enter(&checkpoint, period, now()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let latest = source.latest().await.unwrap();
    source
        .update(entered, latest, period, UPDATE_BUDGET, now, || false)
        .await
        .unwrap()
}

/// Echo jest w katalogu localnetu z bajtami wpisu z kitu, z dowodem względem nagłówka, któremu
/// ufa lekki klient, a typu, którego nie ma, brak też ma dowód (FW-296).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs `axmx localnet up` on this computer"]
async fn the_localnet_catalog_proves_echo_from_the_kit() {
    let uri = aura_grpc();
    let connection = Http2Connection::connect_plaintext(uri.clone())
        .await
        .expect("the aura gRPC answers")
        .shared(4);
    let chain = Chain::new(
        connection,
        mirrorboards_chain_sdk::chain::node_config(
            uri,
            aura_chain_sdk::chain::CATALOG_MESSAGE_LIMIT,
        ),
    );
    let trusted = trusted().await;
    let below = i64::try_from(trusted.height() - 1).unwrap();
    let echo = xboards_echo_api::ECHO_SERVICE_NAME;

    let proven = chain
        .proven(catalog::STORE_KEY, &catalog::latest_key(echo), below)
        .await
        .unwrap();
    let version = catalog::proven_latest(trusted.app_hash(), echo, &proven)
        .unwrap()
        .expect("echo is in the catalog");
    assert!(version >= 1);
    let proven = chain
        .proven(
            catalog::STORE_KEY,
            &catalog::entry_key(echo, version),
            below,
        )
        .await
        .unwrap();
    let entry = catalog::proven_entry(trusted.app_hash(), echo, version, &proven)
        .unwrap()
        .expect("the latest version of echo has its entry");
    assert_eq!(entry.descriptor_set, xboards_echo_api::CATALOG_ENTRY);

    let nothing = "xboards.nothing.v1.Nothing";
    let proven = chain
        .proven(catalog::STORE_KEY, &catalog::latest_key(nothing), below)
        .await
        .unwrap();
    assert_eq!(
        catalog::proven_latest(trusted.app_hash(), nothing, &proven),
        Ok(None)
    );
}
