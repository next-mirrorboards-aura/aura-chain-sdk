//! Jedna odpowiedź DNS o hoście: kto pyta, ile razy, jak długo i co dostają następni.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aura_chain_sdk::address::{Answer, Dns, NoAddress, Reach, Refused};
use tokio::time::{Instant, sleep, timeout};

const HOST: &str = "provider.example";
const WITHIN: Duration = Duration::from_secs(20);

/// DNS testu: po `after` daje zawsze te same adresy albo błąd i pamięta pytania.
#[derive(Clone)]
struct Answers {
    found: Option<Vec<SocketAddr>>,
    after: Duration,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Answers {
    fn with(found: Option<Vec<SocketAddr>>) -> Self {
        Self {
            found,
            after: Duration::ZERO,
            asked: Arc::default(),
        }
    }

    fn of(found: &[&str]) -> Self {
        let address = |ip: &&str| SocketAddr::new(ip.parse().unwrap(), 0);
        Self::with(Some(found.iter().map(address).collect()))
    }

    fn after(mut self, after: Duration) -> Self {
        self.after = after;
        self
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Dns for Answers {
    async fn ask(&self, name: String) -> io::Result<Vec<SocketAddr>> {
        self.asked.lock().unwrap().push(name);
        sleep(self.after).await;
        self.found
            .clone()
            .ok_or_else(|| io::Error::other("no answer"))
    }
}

fn public() -> Answer {
    Answer::new(HOST, Reach::Public, WITHIN)
}

fn address(ip: &str) -> IpAddr {
    ip.parse().unwrap()
}

/// The first answer, good or bad, is the answer for every later call and every copy, which ask
/// nobody.
#[tokio::test(start_paused = true)]
async fn the_first_answer_is_the_only_one() {
    let link = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 3);
    let no_link = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0);
    let inside = |address: IpAddr| {
        let host = HOST.to_owned();
        Err(NoAddress::Refused(Refused::Address { host, address }))
    };
    for (dns, want) in [
        (Answers::of(&["1.2.3.4"]), Ok(address("1.2.3.4"))),
        (Answers::of(&["::ffff:1.2.3.4"]), Ok(address("1.2.3.4"))),
        (
            Answers::of(&["1.2.3.4", "10.0.0.7"]),
            inside(address("10.0.0.7")),
        ),
        (
            Answers::of(&[]),
            Err(NoAddress::Refused(Refused::NoAddress(HOST.to_owned()))),
        ),
        (
            Answers::with(Some(vec![link.into()])),
            Err(NoAddress::OneLink(HOST.to_owned())),
        ),
        (
            Answers::with(Some(vec![no_link.into()])),
            inside(Ipv6Addr::LOCALHOST.into()),
        ),
        (Answers::with(None), Err(NoAddress::Dns)),
    ] {
        let answer = public();
        let later = Answers::of(&["10.0.0.8"]);
        assert_eq!(answer.address(&dns).await, want);
        assert_eq!(answer.address(&later).await, want);
        assert_eq!(answer.clone().address(&later).await, want);
        // The name is whole: with a dot at its end.
        assert_eq!(dns.asked(), ["provider.example."]);
        assert!(later.asked().is_empty());
    }
}

/// Only an answer made anew asks again.
#[tokio::test(start_paused = true)]
async fn a_new_answer_asks_again() {
    let first = Answers::of(&["10.0.0.7"]);
    assert!(public().address(&first).await.is_err());
    let second = Answers::of(&["1.2.3.4"]);
    assert_eq!(public().address(&second).await, Ok(address("1.2.3.4")));
}

/// The localnet and a host nobody connects to ask no DNS.
#[tokio::test(start_paused = true)]
async fn dns_is_asked_only_for_a_host_of_a_public_aura() {
    let dns = Answers::of(&["1.2.3.4"]);
    let of = |host: &str, reach| Answer::new(host, reach, WITHIN);
    assert_eq!(
        of("a.localhost", Reach::Localnet).address(&dns).await,
        Ok(Ipv4Addr::LOCALHOST.into())
    );
    for (host, reach) in [
        (HOST, Reach::Localnet),
        ("a.localhost", Reach::Public),
        ("127.0.0.1", Reach::Public),
        ("Provider.example", Reach::Public),
    ] {
        let answer = of(host, reach);
        assert_eq!(answer.host(), host);
        assert_eq!(
            answer.address(&dns).await,
            Err(NoAddress::Refused(Refused::Host(host.to_owned())))
        );
    }
    assert!(dns.asked().is_empty());
}

/// A question outlives the caller that stopped waiting for it, and its answer waits for the next.
#[tokio::test(start_paused = true)]
async fn a_question_does_not_end_with_its_caller() {
    let dns = Answers::of(&["1.2.3.4"]).after(WITHIN / 2);
    let (answer, started) = (public(), Instant::now());
    let hurried = timeout(WITHIN / 4, answer.address(&dns)).await;
    assert!(hurried.is_err());
    assert_eq!(answer.address(&dns).await, Ok(address("1.2.3.4")));
    let took = started.elapsed();
    assert!(took >= WITHIN / 2 && took < WITHIN * 3 / 4, "{took:?}");
    assert_eq!(dns.asked().len(), 1);
}

/// A DNS that says nothing is an answer too, after `within` from the question and not from the
/// caller that waits for it.
#[tokio::test(start_paused = true)]
async fn a_silent_dns_is_asked_once() {
    let dns = Answers::of(&["1.2.3.4"]).after(WITHIN * 10);
    let (answer, started) = (public(), Instant::now());
    let hurried = timeout(WITHIN / 2, answer.address(&dns)).await;
    assert!(hurried.is_err());
    for _ in 0..2 {
        assert_eq!(answer.address(&dns).await, Err(NoAddress::Dns));
    }
    let took = started.elapsed();
    assert!(took >= WITHIN && took < WITHIN * 5 / 4, "{took:?}");
    assert_eq!(dns.asked().len(), 1);
}

/// Callers at the same time share one question.
#[tokio::test(start_paused = true)]
async fn callers_at_the_same_time_share_one_question() {
    let dns = Answers::of(&["1.2.3.4"]).after(WITHIN / 2);
    let answer = public();
    let copy = answer.clone();
    let both = tokio::join!(answer.address(&dns), copy.address(&dns));
    assert_eq!(both, (Ok(address("1.2.3.4")), Ok(address("1.2.3.4"))));
    assert_eq!(dns.asked().len(), 1);
}
