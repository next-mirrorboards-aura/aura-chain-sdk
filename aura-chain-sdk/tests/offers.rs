//! Oferty i wdrożenia od węzła aury przeciw atrapom `akash.market.v1beta5.Query`
//! i `akash.deployment.v1beta4.Query`: węzeł nie dowodzi listy, więc SDK bierze tylko wpisy, które
//! odpowiadają na pytanie.

use std::sync::Arc;

use aura_chain_sdk::chain::{Chain, ChainError, MAX_DEPLOYMENTS, MAX_OFFERS};
use aura_chain_sdk::market::{DECIMAL, Offer, Price};
use aura_chain_sdk::proto::akash::deployment::v1::{Deployment, DeploymentID};
use aura_chain_sdk::proto::akash::deployment::v1beta4 as deployment;
use aura_chain_sdk::proto::akash::market::v1::BidID;
use aura_chain_sdk::proto::akash::market::v1beta5 as market;
use aura_chain_sdk::proto::akash::market::v1beta5::bid::State;
use aura_chain_sdk::proto::cosmos::base::query::v1beta1::PageResponse;
use aura_chain_sdk::proto::cosmos::base::v1beta1::DecCoin;
use connectrpc::client::{ClientConfig, Http2Connection};
use connectrpc::{ConnectError, Protocol, RequestContext, ServiceRequest, ServiceResult};
use korea::envelope::{Envelope, Variables};
use korea::server::{Server, ServerEnvelope};

const PROVIDER: &str = "akash1365yvmc4s7awdyj3n2sav7xfx76adc6dnmlx63";

/// Węzeł, którego odpowiedź wybiera numer wdrożenia albo konto z pytania.
struct Fake;

/// Oferta na wdrożenie 7 konta `akash1tenant`, zmieniona przez `change`.
fn bid(change: impl FnOnce(&mut BidID, &mut market::Bid)) -> market::QueryBidResponse {
    let mut id = BidID {
        owner: "akash1tenant".to_owned(),
        dseq: 7,
        gseq: 1,
        oseq: 1,
        provider: PROVIDER.to_owned(),
        ..Default::default()
    };
    let mut bid = market::Bid {
        state: State::open.into(),
        price: DecCoin {
            denom: "uact".to_owned(),
            amount: (1530 * DECIMAL).to_string(),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    };
    change(&mut id, &mut bid);
    market::QueryBidResponse {
        bid: market::Bid {
            id: id.into(),
            ..bid
        }
        .into(),
        ..Default::default()
    }
}

#[allow(refining_impl_trait)]
impl market::Query for Fake {
    async fn bids(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, market::QueryBidsRequest>,
    ) -> ServiceResult<market::QueryBidsResponse> {
        let request = request.to_owned_message();
        let filters = request.filters.as_option().expect("filters");
        assert_eq!(filters.owner, "akash1tenant");
        assert_eq!(filters.state, "open");
        assert_eq!(request.pagination.as_option().unwrap().limit, MAX_OFFERS);
        let bids = match filters.dseq {
            // Adres wielkimi literami jest dla łańcucha tym samym adresem i zostaje w ofercie.
            7 => vec![
                bid(|id, _| id.provider = PROVIDER.to_uppercase()),
                bid(|_, _| ()),
                bid(|id, _| id.owner = id.owner.to_uppercase()),
            ],
            // Kolejne zmiany jednej oferty: każda sprawia, że to nie jest oferta na to zlecenie.
            100 => vec![bid(|id, _| id.dseq = 8)],
            101 => vec![bid(|id, _| (id.dseq, id.gseq) = (101, 2))],
            102 => vec![bid(|id, _| (id.dseq, id.oseq) = (102, 2))],
            103 => vec![bid(|id, _| (id.dseq, id.bseq) = (103, 1))],
            104 => vec![bid(|id, _| {
                (id.dseq, id.owner) = (104, "akash1other".to_owned());
            })],
            105 => vec![bid(|id, _| {
                (id.dseq, id.provider) = (105, "provider".to_owned());
            })],
            106 => vec![bid(|id, bid| {
                (id.dseq, bid.state) = (106, State::closed.into());
            })],
            107 => vec![bid(|id, bid| {
                (id.dseq, bid.price) = (107, Default::default());
            })],
            108 => vec![market::QueryBidResponse::default()],
            _ => Vec::new(),
        };
        connectrpc::Response::ok(market::QueryBidsResponse {
            bids,
            ..Default::default()
        })
    }

    async fn orders(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, market::QueryOrdersRequest>,
    ) -> ServiceResult<market::QueryOrdersResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn order(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, market::QueryOrderRequest>,
    ) -> ServiceResult<market::QueryOrderResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn bid(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, market::QueryBidRequest>,
    ) -> ServiceResult<market::QueryBidResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn leases(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, market::QueryLeasesRequest>,
    ) -> ServiceResult<market::QueryLeasesResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn lease(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, market::QueryLeaseRequest>,
    ) -> ServiceResult<market::QueryLeaseResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn params(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, market::QueryParamsRequest>,
    ) -> ServiceResult<market::QueryParamsResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }
}

#[allow(refining_impl_trait)]
impl deployment::Query for Fake {
    async fn deployments(
        &self,
        _: RequestContext,
        request: ServiceRequest<'_, deployment::QueryDeploymentsRequest>,
    ) -> ServiceResult<deployment::QueryDeploymentsResponse> {
        let request = request.to_owned_message();
        let filters = request.filters.as_option().expect("filters");
        assert_eq!(filters.state, "active");
        assert_eq!(
            request.pagination.as_option().unwrap().limit,
            MAX_DEPLOYMENTS
        );
        let owner = filters.owner.as_str();
        let (numbers, there): (&[u64], &str) = match owner {
            "akash1some" => (&[9, 4, 9], owner),
            "akash1more" => (&[1], owner),
            "akash1zero" => (&[0], owner),
            "akash1foreign" => (&[1], "akash1other"),
            _ => (&[], owner),
        };
        let next_key = if owner == "akash1more" {
            vec![1]
        } else {
            Vec::new()
        };
        connectrpc::Response::ok(deployment::QueryDeploymentsResponse {
            deployments: numbers
                .iter()
                .map(|dseq| deployment::QueryDeploymentResponse {
                    deployment: Deployment {
                        id: DeploymentID {
                            owner: there.to_owned(),
                            dseq: *dseq,
                            ..Default::default()
                        }
                        .into(),
                        ..Default::default()
                    }
                    .into(),
                    ..Default::default()
                })
                .collect(),
            pagination: PageResponse {
                next_key,
                ..Default::default()
            }
            .into(),
            ..Default::default()
        })
    }

    async fn deployment(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, deployment::QueryDeploymentRequest>,
    ) -> ServiceResult<deployment::QueryDeploymentResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn group(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, deployment::QueryGroupRequest>,
    ) -> ServiceResult<deployment::QueryGroupResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }

    async fn params(
        &self,
        _: RequestContext,
        _: ServiceRequest<'_, deployment::QueryParamsRequest>,
    ) -> ServiceResult<deployment::QueryParamsResponse> {
        Err(ConnectError::unimplemented("not in the fake"))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_node_lists_only_what_was_asked_for() {
    let router = market::QueryExt::register(Arc::new(Fake), connectrpc::Router::new());
    let router = deployment::QueryExt::register(Arc::new(Fake), router);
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

    assert_eq!(
        chain.offers("akash1tenant", 7).await.unwrap(),
        (
            vec![Offer {
                provider: PROVIDER.to_owned(),
                price: Price {
                    denom: "uact".to_owned(),
                    amount: 1530 * DECIMAL,
                },
            }],
            2
        )
    );
    assert_eq!(chain.offers("akash1tenant", 9).await.unwrap(), (vec![], 0));
    for dseq in 100..=108 {
        let answer = chain.offers("akash1tenant", dseq).await.unwrap();
        assert_eq!(answer, (vec![], 1), "{dseq}");
    }

    for (owner, expected) in [
        ("akash1some", (vec![4, 9], false)),
        ("akash1more", (vec![1], true)),
        ("akash1none", (vec![], false)),
    ] {
        assert_eq!(chain.deployments(owner).await.unwrap(), expected);
    }
    for owner in ["akash1zero", "akash1foreign"] {
        let answer = chain.deployments(owner).await;
        assert!(matches!(answer, Err(ChainError::Unreadable(_))), "{owner}");
    }
    stop.send(()).unwrap();
    served.await.unwrap().unwrap();
}
