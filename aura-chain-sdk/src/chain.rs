//! Rozmowa z węzłem aura chaina przez gRPC Cosmos SDK: klienci connectrpc nad dowolnym
//! transportem, w kształcie `Chain` z `mirrorboards-chain-sdk`. Dziś odczyt katalogu.

use connectrpc::client::{ClientConfig, ClientTransport};
use connectrpc::{ConnectError, ErrorCode};

use crate::proto::aura::catalog::v1::{Entry, QueryClient as CatalogClient, QueryLatestRequest};

/// Klient węzła aura chaina.
pub struct Chain<T> {
    catalog: CatalogClient<T>,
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
            catalog: CatalogClient::new(transport, config),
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
}
