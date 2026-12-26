//! A connection to the gateway of a provider: whom it takes, what the gateway sees of it, and when a
//! refusal comes. The gateways listen on this computer, so each test has the reach of the localnet; a
//! test with a public reach connects to nobody, since its DNS gives no public address.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aura_chain_sdk::address::{Dns, NoAddress, Reach, Refused};
use aura_chain_sdk::gateway::{Certificate, Gateway, Limits, NotAGateway, Pinned, Refusal, Unfit};
use aura_chain_testing::certificates::{self, DAY, Template};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::version::{TLS12, TLS13};
use rustls::{
    CertificateError, ClientConfig, HandshakeKind, RootCertStore, ServerConfig,
    SupportedProtocolVersion,
};
use serde::Deserialize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const PROVIDER: &str = "a provider";
const ANOTHER: &str = "another provider";

/// A second in the life of every certificate that does not live one day alone.
const AT: u64 = 1_800_000_000;

/// Far more than a connection on this computer takes.
const LONG: Duration = Duration::from_secs(10);

const LIMITS: Limits = Limits {
    dns: LONG,
    reach: LONG,
    tls: LONG,
    pause: Duration::from_millis(20),
};

/// The time a search that finds nothing takes in these tests.
const WITHIN: Duration = Duration::from_millis(300);

/// The host of the gateway: the localnet asks no DNS for it.
const HOST: &str = "provider.localhost";

const HTTP: &[&[u8]] = &[b"http/1.1"];
static ONLY_TLS_12: &[&SupportedProtocolVersion] = &[&TLS12];
static ONLY_TLS_13: &[&SupportedProtocolVersion] = &[&TLS13];

/// A DNS that counts its questions and gives each the same answer, `None` for never.
#[derive(Clone)]
struct Answers {
    found: Option<Vec<SocketAddr>>,
    asked: Arc<AtomicUsize>,
}

impl Answers {
    fn of(found: Option<Vec<SocketAddr>>) -> Self {
        Self {
            found,
            asked: Arc::default(),
        }
    }

    /// One address no caller connects to.
    fn inside() -> Self {
        Self::of(Some(vec![(Ipv4Addr::new(10, 0, 0, 7), 0).into()]))
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

impl Dns for Answers {
    async fn ask(&self, _: String) -> io::Result<Vec<SocketAddr>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        match &self.found {
            Some(found) => Ok(found.clone()),
            None => std::future::pending().await,
        }
    }
}

/// A DNS that answers nothing at once, like one a caller does not have.
#[derive(Clone, Default)]
struct Refuses(Arc<AtomicUsize>);

impl Dns for Refuses {
    async fn ask(&self, _: String) -> io::Result<Vec<SocketAddr>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(io::Error::other("no DNS"))
    }
}

/// What the gateway saw of one connection.
#[derive(Debug)]
struct Heard {
    hello: Hello,
    /// `None` when the handshake failed, so no byte of data came.
    session: Option<Session>,
}

/// What the caller says first.
#[derive(Debug, Default)]
struct Hello {
    name: Option<String>,
    protocols: Vec<Vec<u8>>,
}

#[derive(Debug, PartialEq)]
struct Session {
    kind: Option<HandshakeKind>,
    /// Certificates of the caller, for which the gateway asks.
    certificates: usize,
    data: Vec<u8>,
}

/// How a gateway answers.
struct Shows {
    certificates: Vec<Vec<u8>>,
    /// Whose key it has.
    key: &'static str,
    versions: &'static [&'static SupportedProtocolVersion],
    protocols: &'static [&'static [u8]],
}

impl Shows {
    /// The certificates with the key of the provider, as a gateway that chooses no protocol.
    fn the(certificates: Vec<Vec<u8>>) -> Self {
        Self {
            certificates,
            key: PROVIDER,
            versions: ONLY_TLS_13,
            protocols: &[],
        }
    }
}

/// A gateway on this computer.
struct Server {
    port: u16,
    connections: Arc<AtomicUsize>,
    heard: mpsc::UnboundedReceiver<Heard>,
}

/// Gives the certificates to any name and keeps the hello.
#[derive(Debug)]
struct Resolver {
    certificates: Arc<CertifiedKey>,
    hello: Mutex<Hello>,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let protocols = hello.alpn().into_iter().flatten().map(<[u8]>::to_vec);
        *self.hello.lock().unwrap() = Hello {
            name: hello.server_name().map(str::to_owned),
            protocols: protocols.collect(),
        };
        Some(self.certificates.clone())
    }
}

fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A store of authorities with the certificate of `holder` alone.
fn trusting(holder: &'static str) -> Arc<RootCertStore> {
    let mut store = RootCertStore::empty();
    store
        .add(CertificateDer::from(Template::of(holder).certificate()))
        .unwrap();
    Arc::new(store)
}

impl Server {
    async fn start(shows: Shows) -> Self {
        let resolver = Arc::new(Resolver {
            certificates: certificates::shown(shows.certificates, shows.key),
            hello: Mutex::default(),
        });
        // Like the gateway of a provider, it asks for a certificate and takes a caller without one.
        let callers = WebPkiClientVerifier::builder_with_provider(trusting(ANOTHER), crypto())
            .allow_unauthenticated()
            .build()
            .unwrap();
        let mut config = ServerConfig::builder_with_provider(crypto())
            .with_protocol_versions(shows.versions)
            .unwrap()
            .with_client_cert_verifier(callers)
            .with_cert_resolver(resolver.clone());
        config.alpn_protocols = shows.protocols.iter().map(|name| name.to_vec()).collect();
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let (count, (says, heard)) = (connections.clone(), mpsc::unbounded_channel());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let session = match acceptor.accept(stream).await {
                    Ok(mut stream) => {
                        let session = stream.get_ref().1;
                        let kind = session.handshake_kind();
                        let certificates = session.peer_certificates().map_or(0, <[_]>::len);
                        let mut data = Vec::new();
                        // A caller that hangs up has said all it had.
                        let _ = stream.read_to_end(&mut data).await;
                        Some(Session {
                            kind,
                            certificates,
                            data,
                        })
                    }
                    Err(_) => None,
                };
                let hello = std::mem::take(&mut *resolver.hello.lock().unwrap());
                let _ = says.send(Heard { hello, session });
            }
        });
        Self {
            port,
            connections,
            heard,
        }
    }

    fn uri(&self) -> String {
        format!("https://{HOST}:{}", self.port)
    }

    fn gateway(&self) -> Gateway<Answers> {
        local(&self.uri(), LIMITS)
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    async fn heard(&mut self) -> Heard {
        self.heard.recv().await.unwrap()
    }
}

/// The gateway at `uri` on this computer.
fn local(uri: &str, limits: Limits) -> Gateway<Answers> {
    Gateway::parse(uri, Reach::Localnet, limits, Answers::of(None)).unwrap()
}

/// A gateway on an aura that is not this computer, whose host `dns` answers for.
fn away<D: Dns>(limits: Limits, dns: &D) -> Gateway<D> {
    let uri = "https://provider.example";
    Gateway::parse(uri, Reach::Public, limits, dns.clone()).unwrap()
}

/// The certificate `der` read from the chain at [`AT`].
fn read(der: &[u8]) -> Certificate {
    Certificate {
        der: der.to_vec(),
        at: AT,
    }
}

/// Sends `data` as the caller and hangs up after the gateway: whatever a caller leaves unread could
/// take its last bytes away from the gateway.
async fn say(mut connection: Pinned, data: &[u8]) {
    connection.write_all(data).await.unwrap();
    connection.shutdown().await.unwrap();
    let _ = connection.read_to_end(&mut Vec::new()).await;
}

/// The result of a future that a caller may run in a task of its own.
async fn sent<T: Send>(work: impl Future<Output = T> + Send) -> T {
    work.await
}

/// The gateway with the certificate of the chain takes the data; it saw the name with `mtls.` before
/// the host, the one protocol, no certificate of the caller and a whole handshake, whether it chooses
/// the protocol or none.
#[tokio::test]
async fn the_certificate_of_the_chain_opens_a_connection() {
    let own = Template::of(PROVIDER).certificate();
    for protocols in [HTTP, &[]] {
        let shows = Shows {
            protocols,
            ..Shows::the(vec![own.clone()])
        };
        let mut server = Server::start(shows).await;
        let gateway = server.gateway();
        assert_eq!(gateway.authority(), format!("{HOST}:{}", server.port));
        let connection = sent(gateway.connect(&read(&own))).await.unwrap();
        say(connection, b"a request").await;
        let heard = server.heard().await;
        assert_eq!(heard.hello.name.as_deref(), Some("mtls.provider.localhost"));
        assert_eq!(heard.hello.protocols, HTTP);
        let session = Session {
            kind: Some(HandshakeKind::Full),
            certificates: 0,
            data: b"a request".to_vec(),
        };
        assert_eq!(heard.session, Some(session));
    }
}

/// A gateway offers to resume a session, and every connection still shows its certificate.
#[tokio::test]
async fn every_connection_is_a_whole_handshake() {
    let own = Template::of(PROVIDER).certificate();
    let mut server = Server::start(Shows::the(vec![own.clone()])).await;
    let gateway = server.gateway();
    for _ in 0..2 {
        // The caller reads the offers to resume before it hangs up.
        say(gateway.connect(&read(&own)).await.unwrap(), b"a request").await;
        let session = server.heard().await.session.unwrap();
        assert_eq!(session.kind, Some(HandshakeKind::Full));
    }
}

/// A certificate with the serial number and the names of the one on the chain is still another, and so
/// is the one on the chain shown by who has no key for it: neither gets a byte.
#[tokio::test]
async fn whoever_does_not_hold_the_certificate_of_the_chain_hears_nothing() {
    let own = Template::of(PROVIDER).certificate();
    let foreign = Template::of(ANOTHER).certificate();
    let with = |certificate: &[u8], key| Shows {
        key,
        ..Shows::the(vec![certificate.to_vec()])
    };
    for shows in [with(&foreign, ANOTHER), with(&own, ANOTHER)] {
        let mut server = Server::start(shows).await;
        let refused = server.gateway().connect(&read(&own)).await.unwrap_err();
        assert_eq!(refused, Refusal::Another);
        assert_eq!(server.heard().await.session, None);
    }
}

/// A gateway shows one certificate, with TLS 1.3. With more, or without it, a connection is refused as
/// another, and a search sees nothing: who is there is not its to say.
#[tokio::test]
async fn a_gateway_shows_one_certificate_and_has_tls_13() {
    let own = Template::of(PROVIDER).certificate();
    let foreign = Template::of(ANOTHER).certificate();
    for shows in [
        Shows::the(vec![own.clone(), foreign]),
        Shows {
            versions: ONLY_TLS_12,
            ..Shows::the(vec![own.clone()])
        },
    ] {
        let mut server = Server::start(shows).await;
        let gateway = server.gateway();
        let refused = gateway.connect(&read(&own)).await.unwrap_err();
        assert_eq!(refused, Refusal::Another);
        assert_eq!(server.heard().await.session, None);
        at_the_end(&gateway, Refusal::Silent).await;
    }
}

/// A gateway that has only another protocol ends the handshake itself.
#[tokio::test]
async fn a_gateway_with_another_protocol_is_silent() {
    let own = Template::of(PROVIDER).certificate();
    let mut server = Server::start(Shows {
        protocols: &[b"h2"],
        ..Shows::the(vec![own.clone()])
    })
    .await;
    let refused = server.gateway().connect(&read(&own)).await.unwrap_err();
    assert_eq!(refused, Refusal::Silent);
    assert_eq!(server.heard().await.session, None);
}

/// The certificate counts at the time of the header over its proof, not at that of this computer, and a
/// refusal of one read says nothing of the next. Only a certificate that counts gets a connection.
#[tokio::test]
async fn a_certificate_counts_at_the_time_of_its_header() {
    let own = Template::of(PROVIDER).for_a_day().certificate();
    let mut server = Server::start(Shows::the(vec![own.clone()])).await;
    let gateway = server.gateway();
    let (from, until) = DAY;
    let mut open = 0;
    for (at, unfit) in [
        (0, Some(Unfit::NotYetValid)),
        (from - 1, Some(Unfit::NotYetValid)),
        (from, None),
        (until, None),
        (until + 1, Some(Unfit::Expired)),
        (from, None),
    ] {
        let der = own.clone();
        match (gateway.connect(&Certificate { der, at }).await, unfit) {
            (Ok(connection), None) => {
                say(connection, b"").await;
                server.heard().await;
                open += 1;
            }
            (Err(Refusal::Unfit(refused)), Some(unfit)) => assert_eq!(refused, unfit, "{at}"),
            (got, want) => panic!("{at}: {got:?}, not {want:?}"),
        }
        assert_eq!(server.connections(), open, "{at}");
    }
}

/// A certificate of the chain that no gateway can use is refused before DNS and before any connection.
#[tokio::test(start_paused = true)]
async fn a_certificate_no_gateway_can_use_starts_nothing() {
    let own = Template::of(PROVIDER).certificate();
    let client = Template {
        client: true,
        ..Template::of(PROVIDER)
    };
    let foreign = Template {
        signer: ANOTHER,
        ..Template::of(PROVIDER)
    };
    let mut altered = own.clone();
    *altered.last_mut().unwrap() ^= 1;
    for (der, unfit) in [
        (client.certificate(), Unfit::NotItsOwn),
        (foreign.certificate(), Unfit::NotItsOwn),
        (altered, Unfit::NotItsOwn),
        (
            Template::of(PROVIDER).for_a_day().certificate(),
            Unfit::NotYetValid,
        ),
        (own[..own.len() - 1].to_vec(), Unfit::Undecodable),
        (Vec::new(), Unfit::Undecodable),
    ] {
        let dns = Answers::inside();
        let refused = away(LIMITS, &dns).connect(&read(&der)).await.unwrap_err();
        assert_eq!(refused, Refusal::Unfit(unfit));
        assert_eq!(dns.asked(), 0);
    }
    // The one it can use gets to DNS, whose answer it refuses.
    let dns = Answers::inside();
    let refused = away(LIMITS, &dns).connect(&read(&own)).await.unwrap_err();
    assert!(matches!(refused, Refusal::Unfit(Unfit::Address(_))));
    assert_eq!(dns.asked(), 1);
}

/// A host of `length` bytes under `tail`.
fn host(length: usize, tail: &str) -> String {
    let left = length - tail.len();
    let mut host: String = std::iter::repeat_n("a".repeat(63) + ".", left / 64).collect();
    host.push_str(&"a".repeat(left % 64));
    host + tail
}

/// The name of TLS is five bytes longer than the host, so the longest host is 248 bytes; a longer one
/// is refused before DNS and before any connection.
#[tokio::test]
async fn a_host_too_long_for_the_name_of_tls_starts_nothing() {
    let own = Template::of(PROVIDER).certificate();
    let mut server = Server::start(Shows::the(vec![own.clone()])).await;
    let longest = host(248, ".localhost");
    let uri = format!("https://{longest}:{}", server.port);
    let connection = local(&uri, LIMITS).connect(&read(&own)).await.unwrap();
    say(connection, b"").await;
    assert_eq!(
        server.heard().await.hello.name,
        Some(format!("mtls.{longest}"))
    );

    let uri = format!("https://{}", host(249, ".example"));
    let dns = Answers::inside();
    let gateway = Gateway::parse(&uri, Reach::Public, LIMITS, dns.clone()).unwrap();
    let refused = gateway.connect(&read(&own)).await.unwrap_err();
    assert_eq!(refused, Refusal::Unfit(Unfit::Name));
    at_the_end(&gateway, Refusal::Unfit(Unfit::Name)).await;
    assert_eq!(dns.asked(), 0);
}

/// Every connection of one gateway uses the first answer of DNS, good or bad, and a refusal of the
/// address says which.
#[tokio::test(start_paused = true)]
async fn dns_is_asked_once_for_a_gateway() {
    let own = read(&Template::of(PROVIDER).certificate());
    let host = "provider.example".to_owned();
    let link = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 3);
    for (found, refused) in [
        (
            (Ipv4Addr::new(10, 0, 0, 7), 0).into(),
            NoAddress::Refused(Refused::Address {
                host: host.clone(),
                address: Ipv4Addr::new(10, 0, 0, 7).into(),
            }),
        ),
        (link.into(), NoAddress::OneLink(host.clone())),
    ] {
        let dns = Answers::of(Some(vec![found]));
        let gateway = away(LIMITS, &dns);
        let refused = Refusal::Unfit(Unfit::Address(refused));
        for _ in 0..2 {
            assert_eq!(gateway.connect(&own).await.unwrap_err(), refused);
        }
        at_the_end(&gateway, refused).await;
        assert_eq!(dns.asked(), 1);
    }

    // A caller without DNS gets silence.
    let dns = Refuses::default();
    let gateway = away(LIMITS, &dns);
    assert_eq!(gateway.connect(&own).await.unwrap_err(), Refusal::Silent);
    at_the_end(&gateway, Refusal::Silent).await;
    assert_eq!(dns.0.load(Ordering::SeqCst), 1);
}

/// The wait for DNS is a part of the time of an address, and a question goes on for the next
/// connection until its own limit.
#[tokio::test(start_paused = true)]
async fn the_wait_for_dns_has_no_time_of_its_own() {
    let own = read(&Template::of(PROVIDER).certificate());
    let limits = Limits {
        dns: LONG * 3 / 2,
        reach: LONG,
        ..LIMITS
    };
    let dns = Answers::of(None);
    let gateway = away(limits, &dns);
    let started = Instant::now();
    for (from, to) in [(LONG, LONG * 5 / 4), (LONG * 3 / 2, LONG * 7 / 4)] {
        assert_eq!(gateway.connect(&own).await.unwrap_err(), Refusal::Silent);
        let took = started.elapsed();
        assert!(took >= from && took < to, "{took:?}");
    }
    assert_eq!(dns.asked(), 1);
}

/// A gateway that takes the connection and says nothing has the limit of TLS.
#[tokio::test]
async fn a_gateway_that_says_nothing_has_the_limit_of_tls() {
    let own = read(&Template::of(PROVIDER).certificate());
    let (port, _held) = silent().await;
    let limits = Limits {
        tls: WITHIN,
        ..LIMITS
    };
    let started = Instant::now();
    let gateway = local(&format!("https://{HOST}:{port}"), limits);
    let connected = timeout(LONG, gateway.connect(&own)).await;
    assert_eq!(connected.unwrap().unwrap_err(), Refusal::Silent);
    let took = started.elapsed();
    assert!(took >= WITHIN && took < LONG, "{took:?}");
}

/// A port that takes connections and keeps them, silent, while the listener lives.
async fn silent() -> (u16, TcpListener) {
    // The system takes the connections; nobody reads them.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    (listener.local_addr().unwrap().port(), listener)
}

/// A search that sees no certificate ends with `refused` at the end of its time, not before.
async fn at_the_end<D: Dns>(gateway: &Gateway<D>, refused: Refusal) {
    let started = Instant::now();
    assert_eq!(sent(gateway.shown(WITHIN)).await.unwrap_err(), refused);
    let took = started.elapsed();
    assert!(took >= WITHIN && took < LONG, "{took:?}");
}

/// Whatever is at the address in place of a gateway, a search ends at the same moment with the same
/// refusal, also when one connection takes longer than the search.
#[tokio::test]
async fn a_search_without_a_certificate_ends_at_its_end() {
    // Kept from every other test, and nobody listens.
    let closed = TcpSocket::new_v4().unwrap();
    closed.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    let plain = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let plain_port = plain.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = plain.accept().await {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        }
    });
    let (silent_port, _held) = silent().await;
    for port in [closed_port, plain_port, silent_port] {
        let gateway = local(&format!("https://{HOST}:{port}"), LIMITS);
        at_the_end(&gateway, Refusal::Silent).await;
    }
}

/// A search goes on until a gateway shows a certificate.
#[tokio::test]
async fn a_search_finds_a_gateway_that_comes_later() {
    let own = Template::of(PROVIDER).certificate();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let certificates = certificates::shown(vec![own.clone()], PROVIDER);
    let config = ServerConfig::builder_with_provider(crypto())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver {
            certificates,
            hello: Mutex::default(),
        }));
    tokio::spawn(async move {
        // Hangs up on the first callers.
        for _ in 0..3 {
            drop(listener.accept().await);
        }
        let acceptor = TlsAcceptor::from(Arc::new(config));
        while let Ok((stream, _)) = listener.accept().await {
            let _ = acceptor.accept(stream).await;
        }
    });
    let gateway = local(&format!("https://{HOST}:{port}"), LIMITS);
    assert!(gateway.shown(LONG).await.unwrap().is(&own));
}

/// The number of the shown certificate is the one of its key on the chain: without the zero DER writes
/// before a high byte, from 1 to 40 bytes. Any other certificate is none.
#[tokio::test]
async fn a_shown_certificate_has_the_number_of_its_key_on_the_chain() {
    for (serial, number) in [
        (vec![7], Some(vec![7])),
        (vec![0, 0x80, 0], Some(vec![0x80, 0])),
        (vec![0x7f; 40], Some(vec![0x7f; 40])),
        (vec![0x7f; 41], None),
        (vec![0], None),
    ] {
        let own = Template {
            serial,
            ..Template::of(PROVIDER)
        }
        .certificate();
        let mut server = Server::start(Shows::the(vec![own.clone()])).await;
        let gateway = server.gateway();
        let Some(number) = number else {
            at_the_end(&gateway, Refusal::Silent).await;
            continue;
        };
        let started = Instant::now();
        let shown = gateway.shown(LONG).await.unwrap();
        assert!(started.elapsed() < LONG);
        assert_eq!(shown.serial(), number);
        assert!(shown.is(&own) && !shown.is(&Template::of(ANOTHER).certificate()));
        // The gateway heard no data, and the caller goes on with a connection of its own.
        assert_eq!(server.heard().await.session, None);
        assert!(gateway.connect(&read(&own)).await.is_ok());
    }
}

/// The certificates of these tests count for nobody but [`Gateway::connect`]: a caller that trusts
/// authorities refuses them.
#[tokio::test]
async fn an_ordinary_caller_refuses_the_certificates_of_these_tests() {
    let own = Template::of(PROVIDER).certificate();
    let server = Server::start(Shows::the(vec![own])).await;
    let config = ClientConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(trusting(ANOTHER))
        .with_no_client_auth();
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, server.port))
        .await
        .unwrap();
    let error = TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("mtls.provider.localhost").unwrap(),
            stream,
        )
        .await
        .unwrap_err();
    let refused = error.get_ref().unwrap().downcast_ref::<rustls::Error>();
    assert_eq!(
        refused,
        Some(&rustls::Error::InvalidCertificate(
            CertificateError::UnknownIssuer
        ))
    );
}

#[derive(Deserialize)]
struct Vectors {
    gateways: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    uri: String,
    reach: String,
    refused: Option<String>,
    authority: Option<String>,
}

/// A host URI is a gateway in the one form of the vectors, and every other is refused for the reason
/// they name.
#[test]
fn the_gateways_of_the_vectors() {
    let text = include_str!("../../testdata/address/vectors.json");
    let vectors: Vectors = serde_json::from_str(text).unwrap();
    assert_eq!(vectors.gateways.len(), 45);
    for case in vectors.gateways {
        let reach = match case.reach.as_str() {
            "localnet" => Reach::Localnet,
            "public" => Reach::Public,
            other => panic!("reach {other}"),
        };
        let gateway = Gateway::parse(&case.uri, reach, LIMITS, Answers::of(None));
        let refused = gateway.as_ref().err().map(|refused| match refused {
            NotAGateway::Shape => "shape",
            NotAGateway::Port => "port",
            NotAGateway::Host(Refused::Host(_)) => "host",
            NotAGateway::Host(other) => panic!("{other}"),
        });
        assert_eq!(refused, case.refused.as_deref(), "{:?}", case.uri);
        let authority = gateway.ok().map(|gateway| gateway.authority());
        assert_eq!(authority, case.authority, "{:?}", case.uri);
    }
}
