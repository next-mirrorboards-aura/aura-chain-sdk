//! Rozmowa z węzłem aura chaina przez gRPC Cosmos SDK: klienci connectrpc nad dowolnym
//! transportem, w kształcie `Chain` z `mirrorboards-chain-sdk`. Odczyt katalogu i kopii
//! nagłówków Mirrorboards (`mirrorlink`).

use connectrpc::client::{ClientConfig, ClientTransport};
use connectrpc::{ConnectError, ErrorCode};

use crate::proto::aura::catalog::v1::{Entry, QueryClient as CatalogClient, QueryLatestRequest};
use crate::proto::aura::mirrorlink::v1::{
    Params, QueryClient as MirrorlinkClient, QueryLatestRequest as QueryLatestRootRequest,
    QueryParamsRequest, Root,
};

/// Klient węzła aura chaina.
pub struct Chain<T> {
    catalog: CatalogClient<T>,
    mirrorlink: MirrorlinkClient<T>,
}

impl<T> std::fmt::Debug for Chain<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chain").finish_non_exhaustive()
    }
}

/// Błąd rozmowy z węzłem.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    /// Wywołanie gRPC nie przeszło.
    #[error("the node call failed: {0}")]
    Call(#[from] ConnectError),
    /// Odpowiedź węzła nie ma oczekiwanego kształtu.
    #[error("the node gave an answer that cannot be read: {0}")]
    Unreadable(&'static str),
}

impl<T> Chain<T>
where
    T: ClientTransport + Clone,
    <T::ResponseBody as http_body::Body>::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    /// Klient nad transportem `transport` z konfiguracją `config` (adres i protokół).
    pub fn new(transport: T, config: ClientConfig) -> Self {
        Self {
            catalog: CatalogClient::new(transport.clone(), config.clone()),
            mirrorlink: MirrorlinkClient::new(transport, config),
        }
    }

    /// Najnowsza wersja typu `type` w katalogu albo `None`, gdy typu nie ma.
    pub async fn latest(&self, r#type: &str) -> Result<Option<Entry>, ChainError> {
        let request = QueryLatestRequest {
            r#type: r#type.to_owned(),
            ..Default::default()
        };
        let response = match self.catalog.latest(request).await {
            Ok(response) => response.into_owned(),
            Err(error) if error.code == ErrorCode::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        response
            .entry
            .into_option()
            .map(Some)
            .ok_or(ChainError::Unreadable("a latest answer without an entry"))
    }

    /// Korzeń najnowszego nagłówka Mirrorboards z przypiętego klienta. Węzeł odmawia, gdy
    /// przypięcia nie ma, klient nie jest przypiętym klientem Mirrorboards albo nagłówek jest
    /// starszy niż limit wieku względem czasu bloku aury.
    pub async fn mirrorboards_root(&self) -> Result<Root, ChainError> {
        let response = self
            .mirrorlink
            .latest(QueryLatestRootRequest::default())
            .await?
            .into_owned();
        response
            .root
            .into_option()
            .ok_or(ChainError::Unreadable("a latest answer without a root"))
    }

    /// Parametry `mirrorlink`: przypięty klient, chain-id Mirrorboards i limit wieku.
    pub async fn mirrorlink_params(&self) -> Result<Params, ChainError> {
        let response = self
            .mirrorlink
            .params(QueryParamsRequest::default())
            .await?
            .into_owned();
        response
            .params
            .into_option()
            .ok_or(ChainError::Unreadable("a params answer without params"))
    }
}
