//! Klient zapytań aura chaina przeciw atrapom usług `aura.catalog.v1.Query`
//! i `aura.policy.v1.Query` oraz węzła (`cosmos.base.tendermint.v1beta1.Service`) na serwerze Korei.

use std::sync::Arc;

use aura_chain_sdk::chain::{Chain, ChainError};
use aura_chain_sdk::proto::aura::catalog::v1::{
    Entry, Query, QueryEntriesRequest, QueryEntriesResponse, QueryEntryRequest, QueryEntryResponse,
    QueryExt, QueryLatestRequest, QueryLatestResponse, QueryParamsRequest, QueryParamsResponse,
};
use aura_chain_sdk::proto::aura::policy::v1::{
    PolicyHead, Query as PolicyQuery, QueryExt as PolicyQueryExt, QueryPoliciesRequest,
    QueryPoliciesResponse, QueryPolicyHeadRequest, QueryPolicyHeadResponse, QueryPolicyRequest,
    QueryPolicyResponse,
};
use connectrpc::client::{ClientConfig, Http2Connection};
use connectrpc::{ConnectError, Protocol, RequestContext, ServiceRequest, ServiceResult};
use korea::envelope::{Envelope, Variables};
use korea::server::{Server, ServerEnvelope};
use mirrorboards_chain_sdk::proto::cosmos::base::tendermint::v1beta1::{
    ABCIQueryRequest, ABCIQueryResponse, GetBlockByHeightRequest, GetBlockByHeightResponse,
    GetLatestBlockRequest, GetLatestBlockResponse, GetLatestValidatorSetRequest,
    GetLatestValidatorSetResponse, GetNodeInfoRequest, GetNodeInfoResponse, GetSyncingRequest,
    GetSyncingResponse, GetValidatorSetByHeightRequest, GetValidatorSetByHeightResponse,
    Service as NodeService, ServiceExt as NodeServiceExt,
};
use mirrorboards_chain_sdk::proto::tendermint::p2p::DefaultNodeInfo;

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

    async fn pin(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, aura_chain_sdk::proto::aura::catalog::v1::QueryPinRequest>,
    ) -> ServiceResult<aura_chain_sdk::proto::aura::catalog::v1::QueryPinResponse> {
        use aura_chain_sdk::proto::aura::catalog::v1::{Pin, QueryPinResponse};
        // Usługa 12 ma przypięcie, 13 nie ma (licznik 0), 14 odpowiada bez przypięcia.
        let service = request.service;
        let pin = match service {
            12 => Pin {
                policy: 1,
                sequence: 4,
                ..Default::default()
            }
            .into(),
            13 => Pin::default().into(),
            _ => Default::default(),
        };
        Ok(QueryPinResponse {
            pin,
            ..Default::default()
        }
        .into())
    }
}

/// Atrapa polityk: wpis 1 ma głowę, wpisu 2 nie ma (NotFound), wpis 3 odpowiada bez głowy.
struct FakePolicy;

#[allow(refining_impl_trait)]
impl PolicyQuery for FakePolicy {
    async fn policy(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, QueryPolicyRequest>,
    ) -> ServiceResult<QueryPolicyResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn policy_head(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, QueryPolicyHeadRequest>,
    ) -> ServiceResult<QueryPolicyHeadResponse> {
        let head = match request.id {
            1 => PolicyHead {
                admin: "akash1admin".to_owned(),
                owner: 7,
                version: 2,
                ..Default::default()
            }
            .into(),
            2 => return Err(ConnectError::not_found("policy 2: policy not found")),
            _ => Default::default(),
        };
        Ok(QueryPolicyHeadResponse {
            head,
            ..Default::default()
        }
        .into())
    }

    async fn policies(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, QueryPoliciesRequest>,
    ) -> ServiceResult<QueryPoliciesResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }
}

/// Atrapa węzła: podaje o sobie chain-id `network`, a z pustym `None` odpowiada bez węzła.
struct FakeNode {
    network: Option<&'static str>,
}

#[allow(refining_impl_trait)]
impl NodeService for FakeNode {
    async fn get_node_info(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, GetNodeInfoRequest>,
    ) -> ServiceResult<GetNodeInfoResponse> {
        let default_node_info = match self.network {
            Some(network) => DefaultNodeInfo {
                network: network.to_owned(),
                ..Default::default()
            }
            .into(),
            None => Default::default(),
        };
        Ok(GetNodeInfoResponse {
            default_node_info,
            ..Default::default()
        }
        .into())
    }

    async fn get_syncing(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, GetSyncingRequest>,
    ) -> ServiceResult<GetSyncingResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn get_latest_block(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, GetLatestBlockRequest>,
    ) -> ServiceResult<GetLatestBlockResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn get_block_by_height(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, GetBlockByHeightRequest>,
    ) -> ServiceResult<GetBlockByHeightResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn get_latest_validator_set(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, GetLatestValidatorSetRequest>,
    ) -> ServiceResult<GetLatestValidatorSetResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn get_validator_set_by_height(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, GetValidatorSetByHeightRequest>,
    ) -> ServiceResult<GetValidatorSetByHeightResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn abci_query(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, ABCIQueryRequest>,
    ) -> ServiceResult<ABCIQueryResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }
}

/// Chain-id węzła: ten, który podaje, a odpowiedź bez węzła albo bez chain-id to błąd.
#[tokio::test(flavor = "multi_thread")]
async fn the_node_tells_its_chain_id() {
    for (network, wanted) in [
        (Some("aura-localnet"), Some("aura-localnet")),
        (Some(""), None),
        (None, None),
    ] {
        let envelope = ServerEnvelope::read(&Variables::from_pairs([
            ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
            ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
        ]))
        .unwrap();
        let server = Server::bind(&envelope).await.unwrap();
        let uri: http::Uri = format!("http://{}", server.local_addr()).parse().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let router = Arc::new(FakeNode { network }).register(connectrpc::Router::new());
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

        match (chain.chain_id().await, wanted) {
            (Ok(found), Some(wanted)) => assert_eq!(found, wanted),
            (Err(ChainError::Node(_)), None) => {}
            (other, _) => panic!("{network:?}: {other:?}"),
        }

        stop.send(()).unwrap();
        served.await.unwrap().unwrap();
    }
}

/// Przypięcie usługi i głowa polityki: wpis, brak (licznik 0, `NotFound`) albo odpowiedź bez
/// wpisu, której nie da się przeczytać.
#[tokio::test(flavor = "multi_thread")]
async fn the_pin_and_the_policy_head_are_present_absent_or_unreadable() {
    let envelope = ServerEnvelope::read(&Variables::from_pairs([
        ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
        ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
    ]))
    .unwrap();
    let server = Server::bind(&envelope).await.unwrap();
    let uri: http::Uri = format!("http://{}", server.local_addr()).parse().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let router = Arc::new(FakeCatalog).register(connectrpc::Router::new());
    let router = Arc::new(FakePolicy).register(router);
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

    let pin = chain.pin(12).await.unwrap().expect("service 12 has a pin");
    assert_eq!((pin.policy, pin.sequence), (1, 4));
    assert_eq!(chain.pin(13).await.unwrap(), None);
    assert!(matches!(
        chain.pin(14).await,
        Err(ChainError::Unreadable(_))
    ));

    let head = chain
        .policy_head(1)
        .await
        .unwrap()
        .expect("policy 1 is there");
    assert_eq!(
        (head.admin.as_str(), head.owner, head.version),
        ("akash1admin", 7, 2)
    );
    assert_eq!(chain.policy_head(2).await.unwrap(), None);
    assert!(matches!(
        chain.policy_head(3).await,
        Err(ChainError::Unreadable(_))
    ));

    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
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
    let router = Arc::new(FakePolicy).register(router);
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

/// Atrapa `aura.mirrorlink.v1.Query`: najnowszy korzeń z przypięciem albo, gdy `pin` jest
/// fałszem, bez niego.
struct FakeMirrorlink {
    pin: bool,
}

#[allow(refining_impl_trait)]
impl aura_chain_sdk::proto::aura::mirrorlink::v1::Query for FakeMirrorlink {
    async fn latest(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, aura_chain_sdk::proto::aura::mirrorlink::v1::QueryLatestRequest>,
    ) -> ServiceResult<aura_chain_sdk::proto::aura::mirrorlink::v1::QueryLatestResponse> {
        use aura_chain_sdk::proto::aura::mirrorlink::v1::{Params, QueryLatestResponse, Root};
        Ok(QueryLatestResponse {
            root: Root {
                revision_height: 11,
                root: vec![3; 32],
                ..Default::default()
            }
            .into(),
            params: if self.pin {
                Params {
                    client_id: "07-tendermint-0".to_owned(),
                    chain_id: "mirrorboards-localnet".to_owned(),
                    max_age_seconds: 60,
                    ..Default::default()
                }
                .into()
            } else {
                Default::default()
            },
            ..Default::default()
        }
        .into())
    }

    async fn root(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, aura_chain_sdk::proto::aura::mirrorlink::v1::QueryRootRequest>,
    ) -> ServiceResult<aura_chain_sdk::proto::aura::mirrorlink::v1::QueryRootResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn params(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, aura_chain_sdk::proto::aura::mirrorlink::v1::QueryParamsRequest>,
    ) -> ServiceResult<aura_chain_sdk::proto::aura::mirrorlink::v1::QueryParamsResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }
}

/// Korzeń przychodzi razem z przypięciem z jednej odpowiedzi; odpowiedź bez przypięcia to błąd.
#[tokio::test(flavor = "multi_thread")]
async fn the_root_comes_with_the_pin_it_belongs_to() {
    use aura_chain_sdk::proto::aura::mirrorlink::v1::QueryExt as _;

    for pin in [true, false] {
        let envelope = ServerEnvelope::read(&Variables::from_pairs([
            ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
            ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
        ]))
        .unwrap();
        let server = Server::bind(&envelope).await.unwrap();
        let uri: http::Uri = format!("http://{}", server.local_addr()).parse().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let router = Arc::new(FakeMirrorlink { pin }).register(connectrpc::Router::new());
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

        let answer = chain.mirrorboards_root().await;
        if pin {
            let pinned = answer.unwrap();
            assert_eq!(pinned.root.revision_height, 11);
            assert_eq!(pinned.params.client_id, "07-tendermint-0");
            assert_eq!(pinned.params.max_age_seconds, 60);
        } else {
            assert!(
                matches!(answer, Err(ChainError::Unreadable(_))),
                "{answer:?}"
            );
        }

        stop.send(()).unwrap();
        served.await.unwrap().unwrap();
    }
}
