//! Gdzie teraz działa usługa (FW-316): z jej wiązania, a na najmie też ze stanu najmu i jego środków.
//! Jedna odpowiedź dla każdego, kto o to pyta: `x` i łącznika przed wywołaniem, strażnika o dzwoniącą
//! usługę i usługi kluczy przed wydaniem klucza. Samo wiązanie nie wystarcza, bo zostaje na łańcuchu
//! po końcu najmu, a sam stan najmu też nie: łańcuch nie zauważa, że środki się skończyły, dopóki ktoś
//! najmu nie rozliczy.

use crate::binding::{At, Binding, NotServing, Serving};
use crate::cell::lease::Lease;
use crate::market::{Escrow, LeaseState, Leased};

/// Wpisy aury z dowodem, wszystkie spod jednego nagłówka, któremu ufa wołający.
pub trait Proofs: Sync {
    /// Dlaczego wpisu nie da się przeczytać.
    type Error: Send;

    /// Wysokość tego nagłówka.
    fn height(&self) -> u64;

    /// Wiązanie usługi `service`; `None` z dowodem braku.
    fn binding(
        &self,
        service: u64,
    ) -> impl Future<Output = Result<Option<Binding>, Self::Error>> + Send;

    /// Najem `lease` na rynku; `None` z dowodem braku.
    fn lease(
        &self,
        lease: &Lease,
    ) -> impl Future<Output = Result<Option<Leased>, Self::Error>> + Send;

    /// Otwarte konto z depozytem wdrożenia, do którego należy `lease`; `None`, gdy go nie ma.
    fn escrow(
        &self,
        lease: &Lease,
    ) -> impl Future<Output = Result<Option<Escrow>, Self::Error>> + Send;
}

/// Dowód, że usługa teraz nigdzie nie działa.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Idle {
    /// Usługa nigdy nie miała wiązania.
    #[error("it was never bound to a place")]
    NeverBound,
    /// Wiązanie nic nie wskazuje.
    #[error("{why}")]
    Binding {
        /// Licznik wiązania.
        sequence: u64,
        /// Dlaczego.
        why: NotServing,
    },
    /// Wiązanie wskazuje najem, który już nie działa.
    #[error("{why}")]
    Lease {
        /// Dokąd wskazuje wiązanie; wywołania ani sekretu nikt tam nie wysyła.
        bound: Box<Serving>,
        /// Dlaczego.
        why: Stopped,
    },
}

/// Dlaczego najem już nie działa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Stopped {
    /// Nie ma go albo się skończył.
    #[error("its lease has ended")]
    Ended,
    /// Trwa, ale nie ma już z czego płacić.
    #[error("its lease has run out of funds")]
    Unfunded,
}

impl Idle {
    /// Licznik wiązania, z którego to wiadomo; 0, gdy usługa nigdy go nie miała.
    pub fn sequence(&self) -> u64 {
        match self {
            Self::NeverBound => 0,
            Self::Binding { sequence, .. } => *sequence,
            Self::Lease { bound, .. } => bound.sequence(),
        }
    }
}

/// Gdzie działa usługa `service`, której tożsamość ma na łańcuchu `mirrorboards_chain_id` bieżący
/// klucz `key`, albo dowód, że nigdzie. Usługa w miejscu poza najmem działa, dopóki tak mówi jej
/// wiązanie; usługa na najmie tylko wtedy, gdy najem też trwa i ma środki ([`stopped`]).
///
/// # Errors
///
/// Błąd odczytu: nie wiadomo wtedy, czy usługa działa.
pub async fn serving<P: Proofs>(
    proofs: &P,
    mirrorboards_chain_id: &str,
    service: u64,
    key: &[u8],
) -> Result<Result<Serving, Idle>, P::Error> {
    let Some(binding) = proofs.binding(service).await? else {
        return Ok(Err(Idle::NeverBound));
    };
    let serving = match binding.serving(mirrorboards_chain_id, key) {
        Ok(serving) => serving,
        Err(why) => {
            let sequence = binding.sequence();
            return Ok(Err(Idle::Binding { sequence, why }));
        }
    };
    if let At::Lease(leased) = &serving.target().at
        && let Some(why) = stopped(proofs, &leased.lease).await?
    {
        let bound = Box::new(serving);
        return Ok(Err(Idle::Lease { bound, why }));
    }
    Ok(Ok(serving))
}

/// Dlaczego najem `lease` nie działa na wysokości nagłówka; `None`, gdy trwa i ma środki.
///
/// # Errors
///
/// Błąd odczytu: nie wiadomo wtedy, czy najem działa.
pub async fn stopped<P: Proofs>(proofs: &P, lease: &Lease) -> Result<Option<Stopped>, P::Error> {
    let Some(leased) = proofs.lease(lease).await? else {
        return Ok(Some(Stopped::Ended));
    };
    match leased.state {
        // Wypowiedziany działa, dopóki ktoś go nie zamknie.
        LeaseState::Active | LeaseState::Reclaiming { .. } => {}
        LeaseState::InsufficientFunds | LeaseState::Closed { .. } => {
            return Ok(Some(Stopped::Ended));
        }
    }
    let pays = proofs
        .escrow(lease)
        .await?
        .is_some_and(|escrow| escrow.pays_at(&leased.price, proofs.height()));
    Ok((!pays).then_some(Stopped::Unfunded))
}
