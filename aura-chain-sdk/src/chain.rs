//! Rozmowa z węzłem aura chaina przez gRPC Cosmos SDK: klienci connectrpc nad dowolnym
//! transportem, w kształcie `Chain` z `mirrorboards-chain-sdk`. Odczyt katalogu, kopii
//! nagłówków Mirrorboards (`mirrorlink`) i wpisów magazynów aury z dowodem.

use connectrpc::client::{ClientConfig, ClientTransport};
use connectrpc::{ConnectError, ErrorCode};
use mirrorboards_chain_sdk::chain::{Node, Proven};

use crate::proto::aura::catalog::v1::{Entry, QueryClient as CatalogClient, QueryLatestRequest};
use crate::proto::aura::mirrorlink::v1::{
    Params, QueryClient as MirrorlinkClient, QueryLatestRequest as QueryLatestRootRequest, Root,
};

/// Klient węzła aura chaina.
pub struct Chain<T> {
    catalog: CatalogClient<T>,
    mirrorlink: MirrorlinkClient<T>,
    node: Node<T>,
}

impl<T> std::fmt::Debug for Chain<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chain").finish_non_exhaustive()
    }
}

/// Korzeń najnowszego nagłówka Mirrorboards z przypięciem, z którego pochodzi: oba z jednej
/// odpowiedzi, czyli z tego samego stanu aury.
#[derive(Debug, Clone, PartialEq)]
pub struct PinnedRoot {
    /// Korzeń.
    pub root: Root,
    /// Przypięcie: klient, chain-id Mirrorboards i limit wieku.
    pub params: Params,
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
    /// Zapytanie ABCI o wpis magazynu nie przeszło.
    #[error(transparent)]
    Node(#[from] mirrorboards_chain_sdk::chain::ChainError),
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
            mirrorlink: MirrorlinkClient::new(transport.clone(), config.clone()),
            node: Node::new(transport, config),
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

    /// Wpis pod kluczem `key` magazynu aury `store` na wysokości `height`, z dowodem, jeszcze
    /// niesprawdzonym; sprawdza się go AppHashem nagłówka `height + 1` ([`crate::header`]).
    pub async fn proven(&self, store: &str, key: &[u8], height: i64) -> Result<Proven, ChainError> {
        Ok(self.node.proven(store, key, height).await?)
    }

    /// Korzeń najnowszego nagłówka Mirrorboards z przypiętego klienta, z przypięciem. Węzeł
    /// odmawia, gdy przypięcia nie ma, klient nie jest przypiętym klientem Mirrorboards albo
    /// nagłówek jest starszy niż limit wieku względem czasu bloku aury.
    pub async fn mirrorboards_root(&self) -> Result<PinnedRoot, ChainError> {
        let response = self
            .mirrorlink
            .latest(QueryLatestRootRequest::default())
            .await?
            .into_owned();
        let root = response
            .root
            .into_option()
            .ok_or(ChainError::Unreadable("a latest answer without a root"))?;
        let params = response
            .params
            .into_option()
            .ok_or(ChainError::Unreadable("a latest answer without the pin"))?;
        Ok(PinnedRoot { root, params })
    }
}
