//! Klient zapytań aura chaina przeciw atrapom usług `aura.catalog.v1.Query`
//! i `aura.policy.v1.Query` oraz węzła (`cosmos.base.tendermint.v1beta1.Service`) na serwerze Korei.

mod common;

use std::sync::Arc;

use aura_chain_sdk::chain;
use aura_chain_sdk::chain::{Chain, ChainError};
use aura_chain_sdk::comet::{CometError, Outcomes as _, OutcomesError, Source};
use aura_chain_sdk::light::{self, Linked};
use aura_chain_sdk::outcome::{InBlock, Outcome};
use aura_chain_sdk::proto::aura::catalog::v1::{
    Query, QueryEntriesRequest, QueryEntriesResponse, QueryEntryRequest, QueryEntryResponse,
    QueryExt, QueryLatestRequest, QueryLatestResponse, QueryParamsRequest, QueryParamsResponse,
};
use aura_chain_sdk::proto::aura::policy::v1::{
    PolicyHead, Query as PolicyQuery, QueryExt as PolicyQueryExt, QueryPoliciesRequest,
    QueryPoliciesResponse, QueryPolicyHeadRequest, QueryPolicyHeadResponse, QueryPolicyRequest,
    QueryPolicyResponse,
};
use aura_chain_sdk::proto::aura::results::v1::{
    Query as ResultsQuery, QueryExt as ResultsQueryExt, QueryOutcomesRequest, QueryOutcomesResponse,
};
use aura_chain_testing::blocks::{Content, checkpoint};
use aura_chain_testing::node::{Node, honest, raw};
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
use mirrorboards_chain_sdk::wire;
use sha2::Digest as _;

/// Najwięcej wpisów strony wiązań w limicie bajtów odpowiedzi z treścią.
const MOST_ENTRIES: usize = chain::CONTENT_MESSAGE_LIMIT / 2;

/// Wiązanie usługi `service` z każdym polem.
fn full_binding(service: u64) -> aura_chain_sdk::proto::aura::catalog::v1::Binding {
    aura_chain_sdk::proto::aura::catalog::v1::Binding {
        lease: format!("akash1lease/{service}/1/1/akash1provider"),
        manifest_service: "web".to_owned(),
        place: "1.2.3".to_owned(),
        address: "https://service.example:8443".to_owned(),
        sealing_key: vec![1; 32],
        guard_config_hash: vec![2; 32],
        sequence: service,
        mirrorboards_chain_id: "mirrorboards-1".to_owned(),
        client_id: "07-tendermint-0".to_owned(),
        key: vec![3; 33],
        min_identity_height: 7,
        ..Default::default()
    }
}

/// Atrapa katalogu: przypięcia usług.
struct FakeCatalog;

#[allow(refining_impl_trait)]
impl Query for FakeCatalog {
    async fn latest(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, QueryLatestRequest>,
    ) -> ServiceResult<QueryLatestResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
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

    async fn binding(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, aura_chain_sdk::proto::aura::catalog::v1::QueryBindingRequest>,
    ) -> ServiceResult<aura_chain_sdk::proto::aura::catalog::v1::QueryBindingResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn bindings(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, aura_chain_sdk::proto::aura::catalog::v1::QueryBindingsRequest>,
    ) -> ServiceResult<aura_chain_sdk::proto::aura::catalog::v1::QueryBindingsResponse> {
        use aura_chain_sdk::proto::aura::catalog::v1::{QueryBindingsResponse, ServiceBinding};
        use aura_chain_sdk::proto::cosmos::base::query::v1beta1::PageResponse;
        // Pierwsza strona: 1–3 i klucz [9]; po [9] ostatnia: 4 i 5. Klucze [1]–[5], [7] i [8]
        // dają strony, których nie da się przeczytać: [7] i [8] wracają do siebie albo wstecz.
        // [6] to 100 wpisów z wiązaniami o wszystkich polach, [10] strona w limicie bajtów
        // z największą liczbą wpisów.
        let page = request.pagination.as_option().cloned().unwrap_or_default();
        if page.limit != 100 || page.offset != 0 || page.count_total {
            return Err(ConnectError::invalid_argument("not the page of the client"));
        }
        let (services, next): (Vec<u64>, Vec<u8>) = match page.key {
            [] => (vec![1, 2, 3], vec![9]),
            [9] => (vec![4, 5], vec![]),
            [1] => (vec![0, 1], vec![]),
            [2] => (vec![3, 3], vec![]),
            [3] => ((1..=101).collect(), vec![]),
            [4] => (vec![1], vec![7; 65]),
            [5] => (vec![], vec![9]),
            [6] => ((1..=100).collect(), vec![7; 64]),
            [7] => (vec![1], vec![7]),
            [8] => (vec![1], vec![7, 255]),
            [10] => {
                return Ok(QueryBindingsResponse {
                    bindings: vec![ServiceBinding::default(); MOST_ENTRIES],
                    ..Default::default()
                }
                .into());
            }
            _ => return Err(ConnectError::invalid_argument("no such page")),
        };
        let full = page.key == [6];
        Ok(QueryBindingsResponse {
            bindings: services
                .into_iter()
                .map(|service| ServiceBinding {
                    service,
                    binding: if full {
                        full_binding(service).into()
                    } else {
                        Default::default()
                    },
                    ..Default::default()
                })
                .collect(),
            pagination: PageResponse {
                next_key: next,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }
        .into())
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
        request: ServiceRequest<'_, QueryPolicyRequest>,
    ) -> ServiceResult<QueryPolicyResponse> {
        use sha2::Digest as _;

        let head = |version: u64, hash: Vec<u8>| PolicyHead {
            admin: "akash1admin".to_owned(),
            owner: 7,
            version,
            hash,
            ..Default::default()
        };
        let (head, policy, offered_admin) = match request.id {
            1 => (
                head(2, sha2::Sha256::digest(b"bytes").to_vec()).into(),
                b"bytes".to_vec(),
                "akash1next".to_owned(),
            ),
            2 => return Err(ConnectError::not_found("policy 2: policy not found")),
            4 => (head(0, Vec::new()).into(), Vec::new(), String::new()),
            // Wersja 0 z treścią albo ze skrótem: treść, której nie ma.
            6 => (head(0, Vec::new()).into(), b"bytes".to_vec(), String::new()),
            7 => (
                head(0, sha2::Sha256::digest(b"").to_vec()).into(),
                Vec::new(),
                String::new(),
            ),
            5 => (
                head(2, sha2::Sha256::digest(b"older").to_vec()).into(),
                b"bytes".to_vec(),
                String::new(),
            ),
            _ => (Default::default(), Vec::new(), String::new()),
        };
        Ok(QueryPolicyResponse {
            head,
            policy,
            offered_admin,
            ..Default::default()
        }
        .into())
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

    /// `akash1many`: 25 wpisów po 10 na stronie, kluczem strony jest numer pierwszego wpisu;
    /// `akash1few`: 3 wpisy na jednej stronie; `akash1empty`: pusta strona z następnym kluczem;
    /// `akash1again`: zawsze pierwsza strona `akash1many` (węzeł bez klucza strony);
    /// `akash1other`: wpisy innego admina.
    async fn policies(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, QueryPoliciesRequest>,
    ) -> ServiceResult<QueryPoliciesResponse> {
        use aura_chain_sdk::proto::aura::policy::v1::PolicyEntry;
        use aura_chain_sdk::proto::cosmos::base::query::v1beta1::PageResponse;

        let request = request.to_owned_message();
        // Klient sam ustawia długość strony, bo z niej wynika granica odpowiedzi.
        assert_eq!(
            request.pagination.as_option().map(|page| page.limit),
            Some(chain::POLICIES_PER_PAGE)
        );
        let first = request
            .pagination
            .as_option()
            .and_then(|page| page.key.first().copied())
            .unwrap_or(0) as u64;
        let first = if request.admin == "akash1again" {
            0
        } else {
            first
        };
        let (total, next): (u64, Vec<u8>) = match request.admin.as_str() {
            "akash1many" => (
                25,
                if first + 10 < 25 {
                    vec![(first + 10) as u8]
                } else {
                    Vec::new()
                },
            ),
            "akash1few" | "akash1other" => (3, Vec::new()),
            "akash1again" => (25, vec![10]),
            "akash1empty" => (0, vec![1]),
            _ => (0, Vec::new()),
        };
        let policies = (first..total.min(first + 10))
            .map(|id| PolicyEntry {
                id: id + 1,
                head: PolicyHead {
                    admin: if request.admin == "akash1other" {
                        "akash1admin".to_owned()
                    } else {
                        request.admin.clone()
                    },
                    ..Default::default()
                }
                .into(),
                ..Default::default()
            })
            .collect();
        Ok(QueryPoliciesResponse {
            policies,
            pagination: PageResponse {
                next_key: next,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        }
        .into())
    }
}

/// Atrapa węzła: podaje o sobie chain-id `network`, a z pustym `None` odpowiada bez węzła. Na
/// zapytanie ABCI odpowiada wpisem `entry` (bez wpisu: błędem węzła) na pytanej wysokości albo,
/// bez wysokości, na najnowszej 12, z `ops` operacjami dowodu, i zapisuje pytanie w `asked`.
struct FakeNode {
    network: Option<&'static str>,
    entry: Option<Vec<u8>>,
    ops: usize,
    asked: std::sync::Mutex<Vec<Asked>>,
}

/// Pytanie ABCI, które dostała atrapa: ścieżka, wysokość, klucz i czy z dowodem.
type Asked = (String, i64, Vec<u8>, bool);

impl FakeNode {
    fn of(network: Option<&'static str>) -> Self {
        Self {
            network,
            entry: None,
            ops: 1,
            asked: std::sync::Mutex::new(Vec::new()),
        }
    }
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
        request: ServiceRequest<'_, ABCIQueryRequest>,
    ) -> ServiceResult<ABCIQueryResponse> {
        use mirrorboards_chain_sdk::proto::cosmos::base::tendermint::v1beta1::{ProofOp, ProofOps};

        let request = request.to_owned_message();
        self.asked.lock().unwrap().push((
            request.path.clone(),
            request.height,
            request.data.clone(),
            request.prove,
        ));
        let entry = self
            .entry
            .clone()
            .ok_or_else(|| ConnectError::unavailable("the fake has no entry"))?;
        let proof_ops = if entry.is_empty() {
            Default::default()
        } else {
            ProofOps {
                ops: vec![
                    ProofOp {
                        r#type: "ics23:iavl".to_owned(),
                        key: request.data.clone(),
                        data: vec![7, 7],
                        ..Default::default()
                    };
                    self.ops
                ],
                ..Default::default()
            }
            .into()
        };
        Ok(ABCIQueryResponse {
            key: request.data,
            value: entry,
            height: if request.height == 0 {
                12
            } else {
                request.height
            },
            proof_ops,
            ..Default::default()
        }
        .into())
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
        let router = Arc::new(FakeNode::of(network)).register(connectrpc::Router::new());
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

    // Wpis z treścią i ofertą z jednej odpowiedzi; bajty muszą mieć skrót z głowy.
    let stored = chain.policy(1).await.unwrap().expect("policy 1 is there");
    assert_eq!(
        (
            stored.head.version,
            stored.policy.as_slice(),
            stored.offered_admin.as_str()
        ),
        (2, &b"bytes"[..], "akash1next")
    );
    let empty = chain.policy(4).await.unwrap().expect("policy 4 is there");
    assert_eq!((empty.head.version, empty.policy.len()), (0, 0));
    assert_eq!(chain.policy(2).await.unwrap(), None);
    for id in [3, 5, 6, 7] {
        assert!(
            matches!(chain.policy(id).await, Err(ChainError::Unreadable(_))),
            "policy {id}"
        );
    }

    // Liczba wpisów admina po stronach, najwyżej `most`; pusta strona z kluczem, strona
    // powtórzona i wpisy innego admina to błąd.
    assert_eq!(chain.policy_count("akash1many", 64).await.unwrap(), 25);
    assert_eq!(chain.policy_count("akash1many", 12).await.unwrap(), 12);
    assert_eq!(chain.policy_count("akash1many", 20).await.unwrap(), 20);
    assert_eq!(chain.policy_count("akash1many", 22).await.unwrap(), 22);
    assert_eq!(chain.policy_count("akash1few", 64).await.unwrap(), 3);
    assert_eq!(chain.policy_count("akash1none", 64).await.unwrap(), 0);
    for admin in ["akash1empty", "akash1again", "akash1other"] {
        assert!(
            matches!(
                chain.policy_count(admin, 64).await,
                Err(ChainError::Unreadable(_))
            ),
            "{admin}"
        );
    }

    // Strony wiązań: rosnąco, od 1, najwyżej 100, z kluczem najwyżej 64 bajtów i dalej niż
    // poprzedni; inna strona to błąd, nigdy przycięta lista ani pętla.
    let first = chain.bindings(&[]).await.unwrap();
    assert_eq!(
        (first.services, first.next.clone()),
        (vec![1, 2, 3], vec![9])
    );
    let last = chain.bindings(&first.next).await.unwrap();
    assert_eq!((last.services, last.next), (vec![4, 5], vec![]));
    let full = chain.bindings(&[6]).await.unwrap();
    assert_eq!((full.services.len(), full.next.len()), (100, 64));
    // Strona ponad 100 wpisów, także w limicie bajtów z największą liczbą wpisów, jest poza
    // granicą odczytu: [3] ma w każdym wpisie numer usługi, [10] same wpisy.
    for (key, read) in [(3, 201), (10, 101)] {
        let exceeded = wire::Exceeded::Entries {
            number: 1,
            most: 100,
            read,
        };
        assert!(
            matches!(chain.bindings(&[key]).await, Err(ChainError::Bound(refused)) if refused == exceeded),
            "page {key}"
        );
    }
    for key in [1, 2, 4, 5, 7, 8] {
        assert!(
            matches!(chain.bindings(&[key]).await, Err(ChainError::Unreadable(_))),
            "page {key}"
        );
    }

    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
}

/// Atrapa `aura.mirrorlink.v1.Query`: najnowszy korzeń na wysokości nagłówka `height`
/// z przypięciem albo, gdy `pin` jest fałszem, bez niego.
/// Mirrorlink atrapy: korzeń z nagłówkiem `height` na najnowszym stanie i w stanie 11 (pod
/// najnowszym stanem 12 atrapy węzła), a o 100 nowszy w każdym innym wskazanym stanie, więc test
/// widzi, z którego stanu SDK go wziął.
/// `echo` mówi, czy odpowiedź podaje swój stan w nagłówku wysokości.
struct FakeMirrorlink {
    pin: bool,
    height: u64,
    echo: bool,
}

#[allow(refining_impl_trait)]
impl aura_chain_sdk::proto::aura::mirrorlink::v1::Query for FakeMirrorlink {
    async fn latest(
        &self,
        context: RequestContext,
        _: ServiceRequest<'_, aura_chain_sdk::proto::aura::mirrorlink::v1::QueryLatestRequest>,
    ) -> ServiceResult<aura_chain_sdk::proto::aura::mirrorlink::v1::QueryLatestResponse> {
        use aura_chain_sdk::chain::HEIGHT_HEADER;
        use aura_chain_sdk::proto::aura::mirrorlink::v1::{Params, QueryLatestResponse, Root};
        let state = context
            .header(HEIGHT_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let revision_height = match state.as_deref() {
            None | Some("11") => self.height,
            Some(_) => self.height + 100,
        };
        let response = connectrpc::Response::new(QueryLatestResponse {
            root: Root {
                revision_height,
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
        });
        Ok(match state {
            Some(state) if self.echo => response.with_header(HEIGHT_HEADER, state),
            _ => response,
        })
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
        let router = Arc::new(FakeMirrorlink {
            pin,
            height: 11,
            echo: true,
        })
        .register(connectrpc::Router::new());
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

/// Dowód tożsamości usługi do przypięcia: wpis z dowodem ze stanu tuż pod nagłówkiem
/// najnowszego korzenia; `None`, gdy ten stan nie ma jeszcze tożsamości albo ma ją z innym
/// kluczem; wpis innej tożsamości, nieczytelny albo korzeń na wysokości 0 to błąd.
#[tokio::test(flavor = "multi_thread")]
async fn the_proof_of_a_service_comes_from_the_state_below_the_latest_root() {
    use aura_chain_sdk::chain::ServiceProofError;
    use aura_chain_sdk::proto::aura::mirrorlink::v1::QueryExt as _;
    use buffa::Message as _;
    use mirrorboards_chain_sdk::identity::identity_key;
    use mirrorboards_chain_sdk::proto::mirrorboards::identity::v1::Identity;

    let identity = |number: u64, key: &[u8]| {
        Identity {
            number,
            key: key.to_vec(),
            ..Default::default()
        }
        .encode_to_vec()
    };
    let key = [2u8; 33];
    enum Wanted {
        Proof,
        None,
        WrongIdentity,
        NoRoot,
        Node,
        OtherState,
    }
    for (height, entry, echo, wanted) in [
        (11, Some(identity(5, &key)), true, Wanted::Proof),
        (11, Some(Vec::new()), true, Wanted::None),
        (11, Some(identity(5, &[3u8; 33])), true, Wanted::None),
        (11, Some(identity(6, &key)), true, Wanted::WrongIdentity),
        (11, Some(vec![0xff, 0xff]), true, Wanted::WrongIdentity),
        (0, Some(identity(5, &key)), true, Wanted::NoRoot),
        (11, None, true, Wanted::Node),
        (11, Some(identity(5, &key)), false, Wanted::OtherState),
    ] {
        let envelope = ServerEnvelope::read(&Variables::from_pairs([
            ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
            ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
        ]))
        .unwrap();
        let server = Server::bind(&envelope).await.unwrap();
        let uri: http::Uri = format!("http://{}", server.local_addr()).parse().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let node = Arc::new(FakeNode {
            entry: entry.clone(),
            ..FakeNode::of(Some("mirrorboards-localnet"))
        });
        let router = Arc::new(FakeMirrorlink {
            pin: true,
            height,
            echo,
        })
        .register(connectrpc::Router::new());
        let router = node.clone().register(router);
        let served = tokio::spawn(server.serve(router, &[], async move {
            let _ = stopped.await;
        }));
        let connection = Http2Connection::connect_plaintext(uri.clone())
            .await
            .unwrap()
            .shared(4);
        let config = ClientConfig::new(uri).with_protocol(Protocol::Grpc);
        let aura = Chain::new(connection.clone(), config.clone());
        let mirrorboards = mirrorboards_chain_sdk::chain::Chain::new(connection, config);

        let answer = aura.service_proof(&mirrorboards, 5, &key).await;
        match wanted {
            Wanted::Proof => {
                let proof = answer.unwrap().expect("a proof");
                assert_eq!(proof.identity_height, 10);
                assert_eq!(Some(proof.proven.value), entry);
                assert_eq!(proof.proven.ops.len(), 1);
                assert_eq!(proof.proven.ops[0].kind, "ics23:iavl");
                assert_eq!(proof.proven.ops[0].data, vec![7, 7]);
            }
            Wanted::None => assert!(matches!(answer, Ok(None)), "{answer:?}"),
            Wanted::WrongIdentity => assert!(
                matches!(answer, Err(ServiceProofError::WrongIdentity(5))),
                "{answer:?}"
            ),
            Wanted::NoRoot => assert!(
                matches!(answer, Err(ServiceProofError::NoRoot)),
                "{answer:?}"
            ),
            // Atrapa obsługuje oba łańcuchy jednym węzłem: pierwsze pada pytanie aury o stan.
            Wanted::Node => assert!(
                matches!(answer, Err(ServiceProofError::Aura(_))),
                "{answer:?}"
            ),
            Wanted::OtherState => assert!(
                matches!(
                    answer,
                    Err(ServiceProofError::Aura(ChainError::Unreadable(_)))
                ),
                "{answer:?}"
            ),
        }
        // Najpierw wysokość stanu aury (pytanie o przypięcie bez dowodu na najnowszej wysokości),
        // potem dowód tożsamości ze stanu pod nagłówkiem korzenia ze stanu 11.
        let state = (
            "/store/catalog/key".to_owned(),
            0,
            aura_chain_sdk::catalog::pin_key(5).to_vec(),
            false,
        );
        let asked = node.asked.lock().unwrap().clone();
        match wanted {
            Wanted::NoRoot | Wanted::Node | Wanted::OtherState => {
                assert_eq!(asked, vec![state], "{asked:?}")
            }
            _ => assert_eq!(
                asked,
                vec![
                    state,
                    ("/store/identity/key".to_owned(), 10, identity_key(5), true)
                ]
            ),
        }

        stop.send(()).unwrap();
        served.await.unwrap().unwrap();
    }
}

/// Wpis magazynu aury na najnowszej wysokości przychodzi z nią, z pytaniem bez dowodu.
#[tokio::test(flavor = "multi_thread")]
async fn the_latest_stored_entry_comes_with_its_height() {
    let envelope = ServerEnvelope::read(&Variables::from_pairs([
        ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
        ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
    ]))
    .unwrap();
    let server = Server::bind(&envelope).await.unwrap();
    let uri: http::Uri = format!("http://{}", server.local_addr()).parse().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let node = Arc::new(FakeNode {
        entry: Some(vec![9, 9]),
        ..FakeNode::of(Some("aura-localnet"))
    });
    let router = node.clone().register(connectrpc::Router::new());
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

    let key = aura_chain_sdk::catalog::pin_key(5);
    let stored = chain
        .latest_stored(aura_chain_sdk::catalog::STORE_KEY, &key)
        .await
        .unwrap();
    assert_eq!((stored.height, stored.value), (12, vec![9, 9]));
    assert_eq!(
        node.asked.lock().unwrap().clone(),
        vec![("/store/catalog/key".to_owned(), 0, key.to_vec(), false)]
    );

    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
}

/// Co atrapa usługi wyników odpowiada na pytanie.
#[derive(Clone)]
enum Answer {
    /// Wyniki uczciwego węzła z bloku testu.
    Honest,
    /// Uczciwe wyniki z danymi pierwszego wyniku tak długimi, że odpowiedź ma tyle bajtów.
    Sized(usize),
    /// Największy uczciwy blok: [`light::BLOCK_MAX_TXS`] liści i tyle samo wyników.
    Full,
    /// Liście bez bajtów, o jeden więcej niż [`light::BLOCK_MAX_TXS`].
    Empties,
    /// Odmowa z kodem gRPC.
    Refused(ConnectError),
}

/// Atrapa usługi wyników (`aura.results.v1.Query`) z wynikami `outcomes` bloku testu: odpowiada
/// kolejnymi `answers`, a gdy ich zabraknie, uczciwie; `asked` liczy pytania.
struct FakeResults {
    outcomes: Vec<Outcome>,
    answers: std::sync::Mutex<std::collections::VecDeque<Answer>>,
    asked: std::sync::atomic::AtomicUsize,
}

impl FakeResults {
    fn answering(&self, answers: impl IntoIterator<Item = Answer>) {
        *self.answers.lock().unwrap() = answers.into_iter().collect();
        self.asked.store(0, std::sync::atomic::Ordering::SeqCst);
    }

    fn asked(&self) -> usize {
        self.asked.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[allow(refining_impl_trait)]
impl ResultsQuery for FakeResults {
    async fn outcomes(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, QueryOutcomesRequest>,
    ) -> ServiceResult<QueryOutcomesResponse> {
        use buffa::Message as _;

        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let answer = self
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Answer::Honest);
        let mut response = honest(request.height, &self.outcomes, &request.indices);
        match answer {
            Answer::Honest => {}
            Answer::Sized(bytes) => {
                // Długości pól mają po cztery bajty przy połowie i przy całej odpowiedzi, więc bajt
                // danych to bajt odpowiedzi.
                response.outcomes[0].data = vec![0; bytes / 2];
                let data = bytes / 2 + bytes - response.encode_to_vec().len();
                response.outcomes[0].data = vec![0; data];
                assert_eq!(response.encode_to_vec().len(), bytes);
            }
            Answer::Full => {
                response.result_leaves = vec![vec![1; 32]; light::BLOCK_MAX_TXS];
                response.outcomes = vec![raw(&self.outcomes[1]); light::BLOCK_MAX_TXS];
            }
            Answer::Empties => {
                response.result_leaves = vec![Vec::new(); light::BLOCK_MAX_TXS + 1];
                response.outcomes.clear();
            }
            Answer::Refused(error) => return Err(error),
        }
        Ok(response.into())
    }
}

/// Serwer gRPC z usługami `router` w tym procesie i klient aury do niego.
async fn served(
    router: connectrpc::Router,
) -> (
    Chain<connectrpc::client::SharedHttp2Connection>,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), korea::server::ServerError>>,
) {
    let envelope = ServerEnvelope::read(&Variables::from_pairs([
        ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
        ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
    ]))
    .unwrap();
    let server = Server::bind(&envelope).await.unwrap();
    let uri: http::Uri = format!("http://{}", server.local_addr()).parse().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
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
    (chain, stop, served)
}

/// Wynik transakcji z bloku 2 przez prawdziwy klient gRPC aury: uczciwa odpowiedź to dowód,
/// a każdy kod odmowy węzła, odpowiedź ponad [`light::OUTCOMES_LIMIT`], węzeł bez usługi
/// i zerwane połączenie to błąd z tekstem dla osoby. „Nieznane” tylko tam, gdzie węzeł nie dał
/// odpowiedzi; odrzucone dobre pytanie to odpowiedź nie do przyjęcia. Węzeł zajęty dostaje
/// kolejne próby.
#[tokio::test(flavor = "multi_thread")]
async fn the_outcomes_of_a_block_come_over_grpc_and_every_refusal_is_named() {
    let ours = b"ours".to_vec();
    let tx: [u8; 32] = sha2::Sha256::digest(&ours).into();
    let content = Content {
        txs: vec![b"theirs".to_vec(), ours],
        outcomes: vec![
            Outcome {
                code: 5,
                data: Vec::new(),
                gas_wanted: 10,
                gas_used: 10,
            },
            Outcome {
                code: 0,
                data: vec![7],
                gas_wanted: 20,
                gas_used: 15,
            },
        ],
    };
    let blocks_chain = common::aura();
    let blocks = blocks_chain.linked_blocks_with(
        1..=3,
        |_| vec![1; 32],
        |height| {
            if height == 2 {
                content.clone()
            } else {
                Content::default()
            }
        },
    );
    let next = Linked::from(
        &light::enter(
            &checkpoint(&blocks[&3]),
            blocks[&3].clone(),
            common::period(),
            common::shifted(3, 1),
        )
        .unwrap(),
    );
    let node = Node::new(blocks_chain, blocks, 3);
    node.contents.borrow_mut().insert(2, content.clone());
    let source = Source::new(&node);

    let results = Arc::new(FakeResults {
        outcomes: content.outcomes.clone(),
        answers: std::sync::Mutex::new(std::collections::VecDeque::new()),
        asked: std::sync::atomic::AtomicUsize::new(0),
    });
    let (chain, stop, serving) = served(results.clone().register(connectrpc::Router::new())).await;

    let evidence = source.in_block(&next, &tx, &chain).await.unwrap();
    match evidence.found {
        InBlock::Present(proven) => assert_eq!(
            (proven.height, proven.outcome),
            (2, content.outcomes[1].clone())
        ),
        other => panic!("{other:?}"),
    }

    let path = "aura.results.v1.Query/Outcomes?height=2".to_owned();
    let unavailable = |reason: &str| CometError::Unavailable {
        path: path.clone(),
        reason: reason.to_owned(),
    };
    let busy = || {
        Answer::Refused(ConnectError::resource_exhausted(
            "busy: the node reads the results of 2 blocks at once",
        ))
    };

    // Węzeł zajęty dwa razy, potem z odpowiedzią: dowód po trzecim pytaniu.
    results.answering([busy(), busy()]);
    assert!(source.in_block(&next, &tx, &chain).await.is_ok());
    assert_eq!(results.asked(), 3);

    // Węzeł zajęty przy każdej próbie: po czterech pytaniach „nieznany”.
    results.answering([busy(), busy(), busy(), busy(), busy()]);
    assert_eq!(
        source.in_block(&next, &tx, &chain).await.unwrap_err(),
        unavailable("the node is busy: busy: the node reads the results of 2 blocks at once"),
    );
    assert_eq!(results.asked(), 4);

    // Pozostałe odmowy: jedno pytanie i nazwana przyczyna.
    let cases = [
        (
            ConnectError::not_found("block 2 is below the earliest block 3 the node keeps"),
            unavailable(
                "the node has no results of block 2: block 2 is below the earliest block 3 the \
                 node keeps",
            ),
        ),
        (
            ConnectError::invalid_argument("the positions do not increase at 1"),
            CometError::Invalid {
                path: path.clone(),
                reason: "the node refused a question about the block: the positions do not \
                         increase at 1"
                    .to_owned(),
            },
        ),
    ];
    for (refusal, expected) in cases {
        results.answering([Answer::Refused(refusal)]);
        assert_eq!(
            source.in_block(&next, &tx, &chain).await.unwrap_err(),
            expected
        );
        assert_eq!(results.asked(), 1);
    }

    // Błąd wewnętrzny węzła to porażka transportu z jego tekstem: ani dowód, ani „nie dowodzi”.
    results.answering([Answer::Refused(ConnectError::internal("a broken store"))]);
    match source.in_block(&next, &tx, &chain).await.unwrap_err() {
        CometError::Fetch { path: got, reason }
            if got == path && reason.contains("a broken store") => {}
        other => panic!("internal: {other:?}"),
    }

    // Odpowiedź długości limitu przechodzi, a o bajt dłuższą klient gRPC odrzuca przy czytaniu:
    // porażka transportu.
    results.answering([Answer::Sized(light::OUTCOMES_LIMIT)]);
    assert!(chain.outcomes(2, &[1]).await.is_ok());
    results.answering([Answer::Sized(light::OUTCOMES_LIMIT + 1)]);
    match source.in_block(&next, &tx, &chain).await.unwrap_err() {
        CometError::Fetch { path: got, reason }
            if got == path && reason.contains("exceeds limit 10720011") => {}
        other => panic!("one byte over: {other:?}"),
    }
    assert_eq!(results.asked(), 1);

    // Największy uczciwy blok mieści się w limicie bajtów i w granicy odczytu, a liść więcej niż
    // ma blok jest poza granicą: odmowa przed dekodowaniem, bez kolejnych prób.
    results.answering([Answer::Full]);
    let full = chain.outcomes(2, &[1]).await.unwrap();
    assert_eq!(
        (full.result_leaves.len(), full.outcomes.len()),
        (light::BLOCK_MAX_TXS, light::BLOCK_MAX_TXS)
    );
    results.answering([Answer::Empties]);
    match chain.outcomes(2, &[1]).await {
        Err(OutcomesError::Bound(wire::Exceeded::Entries { number: 2, .. })) => {}
        other => panic!("empties: {other:?}"),
    }
    assert_eq!(results.asked(), 1);

    // Zerwane połączenie: węzeł zniknął.
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
    match source.in_block(&next, &tx, &chain).await.unwrap_err() {
        CometError::Fetch { path: got, .. } if got == path => {}
        other => panic!("gone: {other:?}"),
    }

    // Węzeł bez usługi wyników (sam serwis węzła).
    let (chain, stop, serving) =
        served(Arc::new(FakeNode::of(Some("aura-test"))).register(connectrpc::Router::new())).await;
    assert_eq!(
        source.in_block(&next, &tx, &chain).await.unwrap_err(),
        unavailable("the node does not serve the results of blocks (aura.results.v1)"),
    );
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
    assert!(
        node.asked()
            .iter()
            .all(|asked| !asked.contains("block_results"))
    );
}

/// Dowód z najwyżej `proof::MAX_DEPTH` operacjami przechodzi, o jedną więcej jest poza granicą
/// odczytu, a błąd węzła zostaje błędem wywołania; tak samo przy wpisie bez dowodu.
#[tokio::test(flavor = "multi_thread")]
async fn a_proof_of_more_operations_than_any_path_is_refused_before_decoding() {
    use mirrorboards_chain_sdk::proof::MAX_DEPTH;

    for (ops, readable) in [(MAX_DEPTH, true), (MAX_DEPTH + 1, false), (0, false)] {
        let envelope = ServerEnvelope::read(&Variables::from_pairs([
            ("KOREA_SERVER_LISTEN", "127.0.0.1:0"),
            ("KOREA_SERVER_SHUTDOWN_NOTICE", "50ms"),
        ]))
        .unwrap();
        let server = Server::bind(&envelope).await.unwrap();
        let uri: http::Uri = format!("http://{}", server.local_addr()).parse().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        // Bez operacji atrapa nie ma wpisu i odpowiada błędem węzła.
        let node = Arc::new(FakeNode {
            entry: (ops > 0).then(|| vec![1]),
            ops,
            ..FakeNode::of(Some("aura-localnet"))
        });
        let router = node.register(connectrpc::Router::new());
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

        let proven = chain.proven("catalog", &[1], 5).await;
        if readable {
            assert_eq!(proven.unwrap().ops.len(), MAX_DEPTH);
        } else if ops == 0 {
            assert!(
                matches!(
                    proven,
                    Err(ChainError::Node(
                        mirrorboards_chain_sdk::chain::ChainError::Call(_)
                    ))
                ),
                "{proven:?}"
            );
        } else {
            assert!(
                matches!(
                    proven,
                    Err(ChainError::Node(
                        mirrorboards_chain_sdk::chain::ChainError::Bound(wire::Exceeded::Entries {
                            number: 1,
                            ..
                        })
                    ))
                ),
                "{proven:?}"
            );
        }

        // Wpis bez dowodu idzie przez tę samą granicę odpowiedzi.
        let latest = chain.latest_stored("catalog", &[1]).await;
        if readable {
            assert_eq!(latest.unwrap().height, 12);
        } else if ops == 0 {
            assert!(
                matches!(
                    latest,
                    Err(ChainError::Node(
                        mirrorboards_chain_sdk::chain::ChainError::Call(_)
                    ))
                ),
                "{latest:?}"
            );
        } else {
            assert!(
                matches!(
                    latest,
                    Err(ChainError::Node(
                        mirrorboards_chain_sdk::chain::ChainError::Bound(wire::Exceeded::Entries {
                            number: 1,
                            ..
                        })
                    ))
                ),
                "{latest:?}"
            );
        }

        stop.send(()).unwrap();
        served.await.unwrap().unwrap();
    }
}

/// Strona w limicie bajtów z największą liczbą wpisów odpada na 101. wpisie, a strona 100 wpisów
/// z wiązaniami o wszystkich polach mieści się w granicy rekordów.
#[test]
fn a_page_of_bindings_has_a_bound_checked_before_decoding() {
    use aura_chain_sdk::chain::{PAGE_OF_BINDINGS_RECORDS, PageOfBindings};
    use aura_chain_sdk::proto::aura::catalog::v1::__buffa::view::QueryBindingsResponseView;
    use aura_chain_sdk::proto::aura::catalog::v1::{QueryBindingsResponse, ServiceBinding};
    use aura_chain_sdk::proto::cosmos::base::query::v1beta1::PageResponse;
    use buffa::Message as _;
    use mirrorboards_chain_sdk::wire::{Bounded as _, Exceeded, Refusal};

    let most = [0x0a, 0x00].repeat(MOST_ENTRIES);
    assert_eq!(most.len(), chain::CONTENT_MESSAGE_LIMIT);
    let exceeded = Exceeded::Entries {
        number: 1,
        most: 100,
        read: 101,
    };
    assert_eq!(wire::count(&most, &PageOfBindings::BOUND), Err(exceeded));
    assert!(matches!(
        wire::decode::<QueryBindingsResponseView<'static>, PageOfBindings>(most.into()),
        Err(Refusal::Bound(refused)) if refused == exceeded
    ));
    // Dwa razy strona (pole 2) i dwa razy wiązanie w jednym wpisie (pole 2 pola 1).
    for (twice, read) in [
        (&[0x12, 0x00, 0x12, 0x00][..], 2),
        (&[0x0a, 0x04, 0x12, 0x00, 0x12, 0x00][..], 3),
    ] {
        assert_eq!(
            wire::count(twice, &PageOfBindings::BOUND),
            Err(Exceeded::Entries {
                number: 2,
                most: 1,
                read,
            }),
            "{twice:?}"
        );
    }

    let full = QueryBindingsResponse {
        bindings: (1..=100)
            .map(|service| ServiceBinding {
                service,
                binding: full_binding(service).into(),
                ..Default::default()
            })
            .collect(),
        pagination: PageResponse {
            next_key: vec![7; 64],
            total: 1,
            ..Default::default()
        }
        .into(),
        ..Default::default()
    }
    .encode_to_vec();
    let records = 100 * 14 + 3;
    assert!(records <= PAGE_OF_BINDINGS_RECORDS);
    assert_eq!(wire::count(&full, &PageOfBindings::BOUND), Ok(records));
    let page =
        wire::decode::<QueryBindingsResponseView<'static>, PageOfBindings>(full.into()).unwrap();
    assert_eq!(page.reborrow().bindings.len(), 100);
}
