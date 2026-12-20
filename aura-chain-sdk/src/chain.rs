//! Rozmowa z węzłem aura chaina przez gRPC Cosmos SDK: klienci connectrpc nad dowolnym
//! transportem, w kształcie `Chain` z `mirrorboards-chain-sdk`. Odczyt katalogu i przypięć,
//! kopii nagłówków Mirrorboards (`mirrorlink`) i wpisów magazynów aury z dowodem, a także konta,
//! symulacja i wysłanie transakcji ([`Transactions`], wspólne z łańcuchem Mirrorboards).

use connectrpc::client::{ClientConfig, ClientTransport};
use connectrpc::{ConnectError, ErrorCode};
use mirrorboards_chain_sdk::chain::{Account, Included, Node, Proven, Transactions};

use crate::proto::aura::catalog::v1::{
    Entry, Pin, QueryClient as CatalogClient, QueryLatestRequest, QueryPinRequest,
};
use crate::proto::aura::mirrorlink::v1::{
    Params, QueryClient as MirrorlinkClient, QueryLatestRequest as QueryLatestRootRequest, Root,
};
use crate::proto::aura::policy::v1::{
    PolicyHead, QueryClient as PolicyClient, QueryPolicyHeadRequest,
};

/// Klient węzła aura chaina.
pub struct Chain<T> {
    catalog: CatalogClient<T>,
    mirrorlink: MirrorlinkClient<T>,
    node: Node<T>,
    policy: PolicyClient<T>,
    transactions: Transactions<T>,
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
    /// Zapytanie ABCI o wpis magazynu albo zapytanie o konto lub transakcję nie przeszło, albo
    /// łańcuch odrzucił transakcję (klienci wspólni z łańcuchem Mirrorboards).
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
            node: Node::new(transport.clone(), config.clone()),
            policy: PolicyClient::new(transport.clone(), config.clone()),
            transactions: Transactions::new(transport, config),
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

    /// Chain-id, który węzeł aury podaje o sobie; `x` porównuje go z instalacją przed wysyłką.
    pub async fn chain_id(&self) -> Result<String, ChainError> {
        Ok(self.node.chain_id().await?)
    }

    /// Przypięcie usługi o numerze tożsamości `service` albo `None`, gdy go nie ma (licznik 0).
    pub async fn pin(&self, service: u64) -> Result<Option<Pin>, ChainError> {
        let request = QueryPinRequest {
            service,
            ..Default::default()
        };
        let response = self.catalog.pin(request).await?.into_owned();
        let pin = response
            .pin
            .into_option()
            .ok_or(ChainError::Unreadable("a pin answer without a pin"))?;
        Ok((pin.sequence != 0).then_some(pin))
    }

    /// Głowa wpisu polityki `id` albo `None`, gdy wpisu nie ma.
    pub async fn policy_head(&self, id: u64) -> Result<Option<PolicyHead>, ChainError> {
        let request = QueryPolicyHeadRequest {
            id,
            ..Default::default()
        };
        let response = match self.policy.policy_head(request).await {
            Ok(response) => response.into_owned(),
            Err(error) if error.code == ErrorCode::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        response
            .head
            .into_option()
            .map(Some)
            .ok_or(ChainError::Unreadable(
                "a policy head answer without a head",
            ))
    }

    /// Konto aury o adresie `address` albo `None`, gdy go nie ma.
    pub async fn account(&self, address: &str) -> Result<Option<Account>, ChainError> {
        Ok(self.transactions.account(address).await?)
    }

    /// Gaz, który transakcja `tx` zużyła w symulacji na najnowszym stanie aury.
    pub async fn simulate(&self, tx: Vec<u8>) -> Result<u64, ChainError> {
        Ok(self.transactions.simulate(tx).await?)
    }

    /// Wysyła bajty transakcji i zwraca jej skrót, gdy przeszła sprawdzenie (CheckTx).
    pub async fn broadcast(&self, tx: Vec<u8>) -> Result<String, ChainError> {
        Ok(self.transactions.broadcast(tx).await?)
    }

    /// Transakcja o skrócie `hash`, gdy jest już w bloku; odmowa w bloku to błąd.
    pub async fn included(&self, hash: &str) -> Result<Option<Included>, ChainError> {
        Ok(self.transactions.included(hash).await?)
    }
}
