use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::OnceCell;
use tokio::time::timeout;

use super::{Reach, Refused, check_host, dial};

/// Pytanie DNS o wszystkie adresy nazwy. Podaje je wołający: SDK nie pyta DNS systemu.
pub trait Dns: Clone + Send + Sync + 'static {
    /// Adresy nazwy `name`, która ma kropkę na końcu.
    fn ask(&self, name: String) -> impl Future<Output = io::Result<Vec<SocketAddr>>> + Send;
}

/// Czemu wołający nie ma adresu hosta.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoAddress {
    /// Z takim hostem albo adresem wołający się nie łączy.
    #[error(transparent)]
    Refused(#[from] Refused),
    /// Adres z odpowiedzi jest tylko na jednym łączu (`scope_id`), więc nie jest publiczny.
    #[error("an address of the host {0:?} is on one link only")]
    OneLink(String),
    /// DNS nie dał odpowiedzi.
    #[error("DNS does not answer")]
    Dns,
}

/// Jedyna odpowiedź o adresie jednego hosta, dobra czy zła. Kopia dzieli ją z oryginałem, więc każde
/// połączenie z tym hostem idzie pod ten sam adres, a DNS dostaje najwyżej jedno pytanie. Nową tworzy
/// ten, kto czyta adres providera od nowa, a nie ten, kto ponawia połączenie.
#[derive(Debug, Clone)]
pub struct Answer {
    host: Arc<str>,
    reach: Reach,
    within: Duration,
    once: Arc<OnceCell<Result<IpAddr, NoAddress>>>,
}

impl Answer {
    /// Odpowiedź o hoście `host` przy `reach`, na którą DNS ma `within`. Niczego tu nie odmawia: reguły
    /// hosta sprawdza [`Self::address`].
    pub fn new(host: &str, reach: Reach, within: Duration) -> Self {
        Self {
            host: host.into(),
            reach,
            within,
            once: Arc::default(),
        }
    }

    /// Host, o którym jest odpowiedź.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Adres, z którym wołający łączy się dla hosta ([`dial`]). Pierwsze wywołanie pyta `dns`, każde
    /// następne dostaje jego wynik. Pytanie trwa najwyżej `within` i nie kończy się razem z tym, kto
    /// przestał na nie czekać. Na `aura-localnet` nikt nie pyta DNS.
    ///
    /// Wołać w środowisku tokio, w którym pytanie ma działać.
    ///
    /// # Errors
    ///
    /// [`NoAddress`].
    pub async fn address(&self, dns: &impl Dns) -> Result<IpAddr, NoAddress> {
        let (answer, dns) = (self.clone(), dns.clone());
        let asked = tokio::spawn(async move {
            let found = async || {
                timeout(answer.within, dialled(&answer.host, answer.reach, &dns))
                    .await
                    .unwrap_or(Err(NoAddress::Dns))
            };
            answer.once.get_or_init(found).await.clone()
        });
        asked.await.unwrap_or(Err(NoAddress::Dns))
    }
}

async fn dialled(host: &str, reach: Reach, dns: &impl Dns) -> Result<IpAddr, NoAddress> {
    // O nazwę, z którą wołający się nie łączy, nie pyta też DNS.
    check_host(host, reach)?;
    let resolved = if reach.resolves() {
        // Kropka na końcu: bez domeny wyszukiwania tego komputera.
        let found = dns.ask(format!("{host}."));
        unscoped(found.await.map_err(|_| NoAddress::Dns)?)
            .ok_or_else(|| NoAddress::OneLink(host.to_owned()))?
    } else {
        Vec::new()
    };
    Ok(dial(host, reach, &resolved)?)
}

/// Adresy z odpowiedzi DNS; `None`, gdy któryś jest tylko na jednym łączu.
fn unscoped(found: Vec<SocketAddr>) -> Option<Vec<IpAddr>> {
    found
        .into_iter()
        .map(|address| match address {
            SocketAddr::V6(v6) if v6.scope_id() != 0 => None,
            _ => Some(address.ip()),
        })
        .collect()
}
