//! Klient zapytań aura chaina przeciw atrapie usługi `aura.catalog.v1.Query` na serwerze Korei.

use std::sync::Arc;

use aura_chain_sdk::chain::{Chain, ChainError};
use aura_chain_sdk::proto::aura::catalog::v1::{
    Entry, Query, QueryEntriesRequest, QueryEntriesResponse, QueryEntryRequest, QueryEntryResponse,
    QueryExt, QueryLatestRequest, QueryLatestResponse, QueryParamsRequest, QueryParamsResponse,
};
use connectrpc::client::{ClientConfig, Http2Connection};
use connectrpc::{ConnectError, Protocol, RequestContext, ServiceRequest, ServiceResult};
use korea::envelope::{Envelope, Variables};
use korea::server::{Server, ServerEnvelope};

const ECHO: &str = "xboards.echo.v1.Echo";
const EMPTY: &str = "xboards.empty.v1.Empty";
const BROKEN: &str = "xboards.broken.v1.Broken";

/// Atrapa: echo w wersji 3, pusta odpowiedź dla `EMPTY`, błąd węzła dla `BROKEN`.
struct FakeCatalog;

#[allow(refining_impl_trait)]
impl Query for FakeCatalog {
    async fn latest(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, QueryLatestRequest>,
    ) -> ServiceResult<QueryLatestResponse> {
        match request.r#type {
            ECHO => Ok(QueryLatestResponse {
                entry: Entry {
                    r#type: ECHO.to_owned(),
                    version: 3,
                    publisher: "akash1publisher".to_owned(),
                    descriptor_set: vec![1, 2, 3],
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            }
            .into()),
            EMPTY => Ok(QueryLatestResponse::default().into()),
            BROKEN => Err(ConnectError::internal("the store is broken")),
            other => Err(ConnectError::not_found(format!(
                "catalog entry not found: {other}"
            ))),
        }
    }

    async fn entry(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, QueryEntryRequest>,
    ) -> ServiceResult<QueryEntryResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn entries(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, QueryEntriesRequest>,
    ) -> ServiceResult<QueryEntriesResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn params(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, QueryParamsRequest>,
    ) -> ServiceResult<QueryParamsResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn latest_reads_the_newest_entry_of_a_type() {
    let envelope = ServerEnvelope::read(&Variables::from_pairs([
        ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
        ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
    ]))
    .unwrap();
    let server = Server::bind(&envelope).await.unwrap();
    let uri: http::Uri = format!("http://{}", server.local_addr()).parse().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let router = Arc::new(FakeCatalog).register(connectrpc::Router::new());
    let served = tokio::spawn(server.serve(router, &[], async move {
        let _ = stopped.await;
    }));

    let connection = Http2Connection::connect_plaintext(uri.clone())
        .await
        .unwrap()
        .shared(4);
    let chain = Chain::new(
        connection,
        ClientConfig::new(uri).with_protocol(Protocol::Grpc),
    );

    let entry = chain.latest(ECHO).await.unwrap().expect("echo is there");
    assert_eq!(
        (
            entry.r#type.as_str(),
            entry.version,
            entry.descriptor_set.as_slice()
        ),
        (ECHO, 3, &[1u8, 2, 3][..])
    );
    assert_eq!(
        chain.latest("xboards.nothing.v1.Nothing").await.unwrap(),
        None
    );
    assert!(matches!(
        chain.latest(EMPTY).await,
        Err(ChainError::Unreadable(_))
    ));
    assert!(matches!(
        chain.latest(BROKEN).await,
        Err(ChainError::Call(_))
    ));

    drop(stop);
    served.await.unwrap().unwrap();
}
