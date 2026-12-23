//! `serving`: gdzie działa usługa, według jej wiązania, najmu i środków z jednego stanu aury.

use std::collections::BTreeMap;

use aura_chain_sdk::binding::{self, Binding, NotServing};
use aura_chain_sdk::cell::lease::Lease;
use aura_chain_sdk::market::{ClosedBy, DECIMAL, Escrow, LeaseState, Leased, Price};
use aura_chain_sdk::proto::aura::catalog::v1 as proto;
use aura_chain_sdk::serving::{Idle, Proofs, Stopped, serving, stopped};
use buffa::Message as _;

const CHAIN: &str = "mirrorboards-test-1";
const SERVICE: u64 = 12;
const HEIGHT: u64 = 1_000;

/// Konto aury z samych bajtów `byte`.
fn account(byte: u8) -> String {
    use bech32::{Bech32, Hrp};
    bech32::encode::<Bech32>(Hrp::parse("akash").unwrap(), &[byte; 20]).unwrap()
}

fn lease(dseq: u64) -> Lease {
    Lease::parse(&format!("{}/{dseq}/1/1/{}", account(1), account(2))).unwrap()
}

fn key(byte: u8) -> Vec<u8> {
    let mut key = vec![byte; 33];
    key[0] = 2;
    key
}

/// Wpis wiązania z kluczem `key(1)` i licznikiem 3, zmieniony przez `change`.
fn binding(change: impl FnOnce(&mut proto::Binding)) -> Option<Binding> {
    let mut entry = proto::Binding {
        lease: lease(7).to_string(),
        manifest_service: "echo".to_owned(),
        guard_config_hash: vec![9; 32],
        sequence: 3,
        mirrorboards_chain_id: CHAIN.to_owned(),
        key: key(1),
        ..Default::default()
    };
    change(&mut entry);
    Some(binding::unproven(SERVICE, &entry.encode_to_vec()).unwrap())
}

fn price(denom: &str, amount: u128) -> Price {
    Price {
        denom: denom.to_owned(),
        amount: amount * DECIMAL,
    }
}

/// Wpisy jednego stanu; `None` w `unread` nie psuje żadnego odczytu.
struct State {
    binding: Option<Binding>,
    lease: Option<Leased>,
    escrow: Option<Escrow>,
    unread: Option<&'static str>,
}

/// Usługa na najmie 7, który trwa i ma środki dokładnie do [`HEIGHT`].
fn state() -> State {
    State {
        binding: binding(|_| {}),
        lease: Some(Leased {
            state: LeaseState::Active,
            price: price("uact", 5),
        }),
        escrow: Some(Escrow {
            settled_at: HEIGHT - 10,
            funds: BTreeMap::from([("uact".to_owned(), 50 * DECIMAL)]),
            deposits: Vec::new(),
        }),
        unread: None,
    }
}

impl State {
    fn read<T: Clone>(
        &self,
        what: &'static str,
        entry: &Option<T>,
    ) -> Result<Option<T>, &'static str> {
        match self.unread {
            Some(unread) if unread == what => Err(what),
            _ => Ok(entry.clone()),
        }
    }
}

impl Proofs for State {
    type Error = &'static str;

    fn height(&self) -> u64 {
        HEIGHT
    }

    async fn binding(&self, service: u64) -> Result<Option<Binding>, &'static str> {
        assert_eq!(service, SERVICE);
        self.read("binding", &self.binding)
    }

    async fn lease(&self, of: &Lease) -> Result<Option<Leased>, &'static str> {
        assert_eq!(*of, lease(7));
        self.read("lease", &self.lease)
    }

    async fn escrow(&self, of: &Lease) -> Result<Option<Escrow>, &'static str> {
        assert_eq!(*of, lease(7));
        self.read("escrow", &self.escrow)
    }
}

async fn asked(state: &State) -> Result<Result<u64, Idle>, &'static str> {
    serving(state, CHAIN, SERVICE, &key(1))
        .await
        .map(|answer| answer.map(|serving| serving.sequence()))
}

#[tokio::test]
async fn a_service_runs_on_a_lease_that_goes_on_and_pays() {
    assert_eq!(asked(&state()).await, Ok(Ok(3)));
    // Wypowiedziany najem działa, dopóki ktoś go nie zamknie.
    let mut reclaiming = state();
    reclaiming.lease.as_mut().unwrap().state = LeaseState::Reclaiming { deadline: 1 };
    assert_eq!(asked(&reclaiming).await, Ok(Ok(3)));
}

#[tokio::test]
async fn the_binding_says_where_a_service_does_not_run() {
    let not_serving = |why| Idle::Binding { sequence: 3, why };
    let cases = [
        (None, Idle::NeverBound),
        (
            binding(|entry| {
                entry.lease.clear();
                entry.manifest_service.clear();
                entry.guard_config_hash.clear();
            }),
            not_serving(NotServing::Revoked),
        ),
        (
            binding(|entry| entry.key = key(4)),
            not_serving(NotServing::AnotherKey),
        ),
        (
            binding(|entry| entry.mirrorboards_chain_id = "another-1".to_owned()),
            not_serving(NotServing::AnotherChain),
        ),
    ];
    for (binding, idle) in cases {
        let sequence = if idle == Idle::NeverBound { 0 } else { 3 };
        assert_eq!(idle.sequence(), sequence);
        let state = State { binding, ..state() };
        assert_eq!(asked(&state).await, Ok(Err(idle)));
    }
}

/// Na najem, który nie działa, wskazuje wiązanie z licznikiem 3.
async fn stops(state: &State, why: Stopped) {
    let Ok(Err(idle)) = serving(state, CHAIN, SERVICE, &key(1)).await else {
        panic!("the service serves");
    };
    assert_eq!(idle.sequence(), 3);
    let Idle::Lease { bound, why: said } = idle else {
        panic!("{idle:?}");
    };
    assert_eq!(said, why);
    assert_eq!(bound.target().at.leased().unwrap().lease, lease(7));
    assert_eq!(stopped(state, &lease(7)).await, Ok(Some(why)));
}

#[tokio::test]
async fn an_ended_lease_and_a_lease_without_funds_serve_nothing() {
    let ended = [
        None,
        Some(LeaseState::InsufficientFunds),
        Some(LeaseState::Closed {
            by: ClosedBy::Provider,
        }),
    ];
    for ended in ended {
        let mut state = state();
        match ended {
            None => state.lease = None,
            Some(ended) => state.lease.as_mut().unwrap().state = ended,
        }
        stops(&state, Stopped::Ended).await;
    }

    // Najem dalej jest aktywny na łańcuchu, a środki skończyły się blok przed nagłówkiem.
    let mut late = state();
    late.escrow.as_mut().unwrap().settled_at -= 1;
    let mut closed = state();
    closed.escrow = None;
    let mut other_coin = state();
    other_coin.lease.as_mut().unwrap().price = price("uakt", 5);
    for state in [late, closed, other_coin] {
        stops(&state, Stopped::Unfunded).await;
    }
}

#[tokio::test]
async fn a_service_in_a_place_runs_while_its_binding_says_so() {
    let placed = |entry: &mut proto::Binding| {
        entry.lease.clear();
        entry.manifest_service.clear();
        entry.place = format!("{}/xs3", account(2));
        entry.address = "xs3.localhost:8790".to_owned();
    };
    // Rynku nie pyta: miejsce nie ma najmu ani depozytu.
    let state = State {
        binding: binding(placed),
        lease: None,
        escrow: None,
        unread: Some("lease"),
    };
    assert_eq!(asked(&state).await, Ok(Ok(3)));
}

#[tokio::test]
async fn an_entry_that_cannot_be_read_says_nothing_about_the_service() {
    for unread in ["binding", "lease", "escrow"] {
        let state = State {
            unread: Some(unread),
            ..state()
        };
        assert_eq!(asked(&state).await, Err(unread));
    }
}
