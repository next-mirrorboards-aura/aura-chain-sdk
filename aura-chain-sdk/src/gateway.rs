//! Brama providera (REST Akasha) i połączenie z nią przypięte do certyfikatu, który konto providera
//! zapisało na łańcuchu (FW-325).
//!
//! Wołający nie pyta korzeni systemu. Czyta z bramy sam numer jej certyfikatu ([`Gateway::shown`]), bierze
//! z łańcucha certyfikat o tym numerze z dowodem (`market::proven_certificate`) i dopiero z nim łączy się
//! naprawdę ([`Gateway::connect`]): z tym, kto pokaże dokładnie te bajty i ma klucz do nich. Do [`Pinned`]
//! nie ma innej drogi, więc żądanie, które go potrzebuje, nie wyjdzie bez sprawdzonego certyfikatu.
//!
//! Moduł nic nie wysyła i nie zna żądań. Do wołającego należą: odczyt certyfikatu, wiek jego dowodu
//! oceniony tuż przed pierwszym bajtem, ponowienia i ich termin.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::address::{self, Answer, Dns, NoAddress, Reach, Refused};
use crate::market;

const SCHEME: &str = "https://";

/// Port w adresie bez portu.
const HTTPS: u16 = 443;

/// Protokół, który wołający proponuje bramie.
const HTTP: &[u8] = b"http/1.1";

/// Najdłużej na każdy krok połączenia.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Pytanie DNS, także gdy nikt już na nie nie czeka.
    pub dns: Duration,
    /// Adres i TCP razem; czekanie na DNS też się w tym mieści.
    pub reach: Duration,
    /// Uzgodnienie TLS.
    pub tls: Duration,
    /// Przerwa między połączeniami w [`Gateway::shown`]. Przy zerze łączy się ono do końca bez przerwy.
    pub pause: Duration,
}

/// Dlaczego adres z łańcucha nie jest adresem bramy, z którą wołający się łączy. Przy kilku wadach
/// pierwsza w tej kolejności. Łańcuch przyjmuje więcej postaci niż ta jedna.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotAGateway {
    /// Nie `https://` małymi literami z samym hostem i portem.
    Shape,
    /// Nie port od 1 do 65535 dziesiętnie bez zera na początku.
    Port,
    /// Host, z którym wołający się nie łączy ([`address::check_host`]).
    Host(Refused),
}

/// Certyfikat, który wołający odczytał z łańcucha z dowodem. Że konto providera z tego dowodu jest tym,
/// którego jest host bramy, odpowiada wołający.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// Certyfikat X.509.
    pub der: Vec<u8>,
    /// Czas nagłówka nad jego dowodem, w sekundach Unixa: na tę chwilę liczy się ważność certyfikatu,
    /// a nie na zegar tego komputera. O wieku dowodu nic nie mówi.
    pub at: u64,
}

/// Dlaczego nie ma połączenia.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Pod adresem nie ma teraz bramy, która kończy uzgodnienie; później może być.
    Silent,
    /// Pod adresem jest ktoś z innym certyfikatem, z kilkoma, bez klucza do pokazanego albo bez TLS 1.3.
    /// Te same bajty nic tu nie dadzą: wołający pyta jeszcze raz, co stoi pod adresem i co mówi łańcuch.
    Another,
    /// Nie z tą bramą i nie z tym certyfikatem; z nowym odczytem łańcucha może przejść.
    Unfit(Unfit),
}

/// Co z odczytu łańcucha wyklucza połączenie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unfit {
    /// Adres hosta: [`NoAddress::Refused`] albo [`NoAddress::OneLink`].
    Address(NoAddress),
    /// Host jest za długi: `mtls.` przed nim nie daje nazwy DNS.
    Name,
    /// Bajty certyfikatu nie są certyfikatem.
    Undecodable,
    /// Certyfikat wygasł.
    Expired,
    /// Certyfikat jeszcze nie jest ważny.
    NotYetValid,
    /// Certyfikat nie jest certyfikatem serwera, który podpisał go sam.
    NotItsOwn,
}

/// Brama z jednego odczytu adresu z łańcucha. Wszystkie jej połączenia idą pod adres z jednej odpowiedzi
/// DNS ([`Answer`]). Nową tworzy ten, kto czyta adres od nowa, a nie ten, kto ponawia połączenie.
#[derive(Debug)]
pub struct Gateway<D> {
    port: u16,
    limits: Limits,
    answer: Answer,
    dns: D,
}

impl<D: Dns> Gateway<D> {
    /// Brama z adresu `host_uri` providera (`https://<host>[:<port>]` w jedynym zapisie) przy `reach`. O adres
    /// hosta pyta tylko `dns`, a na `aura-localnet` nikogo.
    ///
    /// # Errors
    ///
    /// [`NotAGateway`].
    pub fn parse(
        host_uri: &str,
        reach: Reach,
        limits: Limits,
        dns: D,
    ) -> Result<Self, NotAGateway> {
        let authority = host_uri
            .strip_prefix(SCHEME)
            .filter(|authority| !authority.contains(['/', '?', '#', '@']))
            .ok_or(NotAGateway::Shape)?;
        // Dwukropki w nawiasie należą do adresu IPv6, a ten nie jest hostem bramy.
        let literal = authority.rfind(']').map_or(0, |end| end + 1);
        let (host, port) = match authority[literal..].find(':') {
            Some(colon) => {
                let (host, port) = authority.split_at(literal + colon);
                (host, address::port(&port[1..]).ok_or(NotAGateway::Port)?)
            }
            None => (authority, HTTPS),
        };
        address::check_host(host, reach).map_err(NotAGateway::Host)?;
        Ok(Self {
            port,
            limits,
            answer: Answer::new(host, reach, limits.dns),
            dns,
        })
    }

    /// `host:port`, jak w nagłówku `Host` żądania; nazwa TLS ma jeszcze `mtls.` na początku.
    pub fn authority(&self) -> String {
        format!("{}:{}", self.answer.host(), self.port)
    }

    /// Certyfikat, który pokazuje brama, do odszukania na łańcuchu. Nic nie jest wysłane, a pokazanym
    /// bajtom wołający nie ufa.
    ///
    /// Bez czytelnego certyfikatu wynik przychodzi na końcu `within`, zawsze.
    ///
    /// # Errors
    ///
    /// [`Refusal::Silent`], gdy brama do końca nie pokazała jednego certyfikatu z numerem, jaki przyjmuje
    /// łańcuch, a [`Refusal::Unfit`] z [`Unfit::Address`] albo [`Unfit::Name`], gdy wołający się z nią nie łączy.
    pub async fn shown(&self, within: Duration) -> Result<Shown, Refusal> {
        let end = Instant::now() + within;
        loop {
            let seen = Arc::new(Seen::default());
            let connected = timeout_at(end, self.handshake(seen.clone())).await;
            if let Some(shown) = seen.take().and_then(Shown::of) {
                return Ok(shown);
            }
            // Adres i nazwa się nie zmienią: bez następnych połączeń, ale z tym samym końcem.
            let unfit = match connected {
                Ok(Err(unfit @ Refusal::Unfit(_))) => Some(unfit),
                _ => None,
            };
            if unfit.is_some() || Instant::now() + self.limits.pause >= end {
                sleep_until(end).await;
                return Err(unfit.unwrap_or(Refusal::Silent));
            }
            sleep(self.limits.pause).await;
        }
    }

    /// Połączenie z tym, kto pokaże dokładnie `certificate` i ma klucz do niego. TLS 1.3, bez wznawiania sesji
    /// i bez certyfikatu wołającego. Nic nie jest wysłane: pierwszy bajt należy do wołającego, który tuż
    /// przed nim ocenia wiek dowodu certyfikatu.
    ///
    /// Najpierw liczy się nazwa i certyfikat, a dopiero potem DNS i sieć.
    ///
    /// Porażka przychodzi od razu. Stały czas porażki daje szukanie; kto woła `connect` albo wysyłanie
    /// wprost, sam pilnuje terminu.
    ///
    /// # Errors
    ///
    /// [`Refusal`].
    pub async fn connect(&self, certificate: &Certificate) -> Result<Pinned, Refusal> {
        self.name()?;
        fit(certificate).map_err(Refusal::Unfit)?;
        let exact = Arc::new(Exact(certificate.der.clone()));
        self.handshake(exact).await.map(Pinned)
    }

    async fn handshake(
        &self,
        verifier: Arc<dyn ServerCertVerifier>,
    ) -> Result<TlsStream<TcpStream>, Refusal> {
        let (name, connector) = (self.name()?, TlsConnector::from(config(verifier)));
        let stream = timeout(
            self.limits.reach,
            self.reach(TcpStream::connect::<SocketAddr>),
        )
        .await
        .unwrap_or(Err(Refusal::Silent))?;
        let stream = timeout(self.limits.tls, connector.connect(name, stream))
            .await
            .map_err(|_| Refusal::Silent)?
            .map_err(|error| refusal(&error))?;
        if takes(stream.get_ref().1.alpn_protocol()) {
            Ok(stream)
        } else {
            Err(Refusal::Silent)
        }
    }

    /// TCP, które otwiera `open`; bierze ono tylko adres, więc żadnej nazwy system nie szuka.
    async fn reach<F>(&self, open: impl FnOnce(SocketAddr) -> F) -> Result<TcpStream, Refusal>
    where
        F: Future<Output = io::Result<TcpStream>>,
    {
        open(self.target().await?)
            .await
            .map_err(|_| Refusal::Silent)
    }

    /// Dokąd idzie TCP: adres sprawdzony przez [`address::dial`], nigdy nazwa, o którą system zapytałby
    /// swojego DNS, i port z adresu bramy.
    async fn target(&self) -> Result<SocketAddr, Refusal> {
        match self.answer.address(&self.dns).await {
            Ok(address) => Ok(SocketAddr::new(address, self.port)),
            Err(NoAddress::Dns) => Err(Refusal::Silent),
            Err(refused) => Err(Refusal::Unfit(Unfit::Address(refused))),
        }
    }

    /// Pod nazwą z `mtls.` brama pokazuje certyfikat z łańcucha, także gdy pod własną ma certyfikat
    /// publicznego urzędu.
    fn name(&self) -> Result<ServerName<'static>, Refusal> {
        ServerName::try_from(format!("mtls.{}", self.answer.host()))
            .map_err(|_| Refusal::Unfit(Unfit::Name))
    }
}

/// Certyfikat, który pokazała brama.
#[derive(Debug)]
pub struct Shown {
    der: Vec<u8>,
    serial: Vec<u8>,
}

impl Shown {
    fn of(der: Vec<u8>) -> Option<Self> {
        let certificate = CertificateDer::from(der.as_slice());
        let certificate = webpki::EndEntityCert::try_from(&certificate).ok()?;
        let serial = number(certificate.serial()).to_vec();
        market::is_serial(&serial).then_some(Self { der, serial })
    }

    /// Numer, jak w kluczu certyfikatu na łańcuchu (`market::certificate_key`).
    pub fn serial(&self) -> &[u8] {
        &self.serial
    }

    /// Czy brama pokazała `certificate`. Sam numer nie wystarcza: wybiera go ten, kto certyfikat wystawił.
    pub fn is(&self, certificate: &[u8]) -> bool {
        self.der == certificate
    }
}

/// Połączenie z tym, kto ma klucz do certyfikatu podanego w [`Gateway::connect`].
#[derive(Debug)]
pub struct Pinned(TlsStream<TcpStream>);

impl AsyncRead for Pinned {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(context, buffer)
    }
}

impl AsyncWrite for Pinned {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(context)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(context, slices)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}

/// Czy `certificate` jest certyfikatem serwera, podpisanym własnym kluczem i ważnym na `at`.
fn fit(certificate: &Certificate) -> Result<(), Unfit> {
    let der = CertificateDer::from(certificate.der.as_slice());
    let own = webpki::EndEntityCert::try_from(&der).map_err(|_| Unfit::Undecodable)?;
    // Konto wystawia certyfikat samo sobie, więc jest on też swoim korzeniem. Nazwy w nim nic nie znaczą:
    // który to provider, mówi klucz wpisu na łańcuchu. Ograniczenia nazw Akash zapisuje także jako
    // `*.domena`, a takich webpki nie przyjmuje.
    let mut root = webpki::anchor_from_trusted_cert(&der).map_err(|_| Unfit::Undecodable)?;
    root.name_constraints = None;
    let at = UnixTime::since_unix_epoch(Duration::from_secs(certificate.at));
    let algorithms = crypto().signature_verification_algorithms.all;
    let usage = webpki::KeyUsage::server_auth();
    own.verify_for_usage(algorithms, &[root], &[], at, usage, None, None)
        .map(drop)
        .map_err(|error| match error {
            webpki::Error::CertExpired { .. } => Unfit::Expired,
            webpki::Error::CertNotValidYet { .. } => Unfit::NotYetValid,
            _ => Unfit::NotItsOwn,
        })
}

fn config(verifier: Arc<dyn ServerCertVerifier>) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder_with_provider(crypto())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("aws-lc-rs has the suites of TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    // Każde połączenie sprawdza certyfikat od nowa: wznowiona sesja by go nie pokazała.
    config.resumption = Resumption::disabled();
    config.alpn_protocols = vec![HTTP.to_vec()];
    Arc::new(config)
}

fn crypto() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Czy wołający rozmawia po wyborze protokołu przez bramę. Brama Akasha nie wybiera żadnego.
fn takes(chosen: Option<&[u8]>) -> bool {
    chosen.is_none_or(|protocol| protocol == HTTP)
}

fn refusal(error: &io::Error) -> Refusal {
    match error.get_ref().and_then(|inner| inner.downcast_ref()) {
        Some(
            rustls::Error::InvalidCertificate(_)
            | rustls::Error::PeerIncompatible(_)
            | rustls::Error::AlertReceived(AlertDescription::ProtocolVersion),
        ) => Refusal::Another,
        _ => Refusal::Silent,
    }
}

/// Liczba `integer` z DER bez zera, które stoi przed bajtem od 0x80.
fn number(integer: &[u8]) -> &[u8] {
    let zeros = integer.iter().take_while(|byte| **byte == 0).count();
    &integer[zeros..]
}

/// Zapisuje jedyny certyfikat bramy i zawsze kończy uzgodnienie odmową.
#[derive(Debug, Default)]
struct Seen(Mutex<Option<Vec<u8>>>);

impl Seen {
    fn take(&self) -> Option<Vec<u8>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

/// Przyjmuje tylko te bajty certyfikatu i podpis uzgodnienia jego kluczem. Resztę ocenił wcześniej [`fit`].
#[derive(Debug)]
struct Exact(Vec<u8>);

fn refused() -> rustls::Error {
    CertificateError::ApplicationVerificationFailure.into()
}

impl ServerCertVerifier for Seen {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if others.is_empty() {
            *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(certificate.to_vec());
        }
        Err(refused())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(refused())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(refused())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ServerCertVerifier for Exact {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if certificate.as_ref() == self.0 && others.is_empty() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(refused())
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(refused())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &crypto().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::future::ready;
    use std::net::Ipv4Addr;

    use super::*;

    const LIMIT: Duration = Duration::from_secs(10);

    /// A DNS that knows one name and gives it the address with a port of its own.
    #[derive(Clone)]
    struct Knows(&'static str, Ipv4Addr);

    impl Dns for Knows {
        async fn ask(&self, name: String) -> io::Result<Vec<SocketAddr>> {
            if name != self.0 {
                return Err(io::Error::other("another name"));
            }
            Ok(vec![(self.1, 9).into()])
        }
    }

    /// TCP opens to the address from the DNS of the caller, at the port of the gateway. Nobody
    /// connects here, so the host is a public one.
    #[tokio::test]
    async fn a_connection_goes_to_the_checked_address() {
        let address = Ipv4Addr::new(1, 2, 3, 4);
        let limits = Limits {
            dns: LIMIT,
            reach: LIMIT,
            tls: LIMIT,
            pause: LIMIT,
        };
        for (uri, port) in [
            ("https://provider.example:8443", 8443),
            ("https://provider.example", 443),
        ] {
            let dns = Knows("provider.example.", address);
            let gateway = Gateway::parse(uri, Reach::Public, limits, dns).unwrap();
            let mut opened = None;
            let reached = gateway.reach(|target| {
                opened = Some(target);
                ready(Err(io::Error::other("nobody listens")))
            });
            assert_eq!(reached.await.unwrap_err(), Refusal::Silent, "{uri}");
            assert_eq!(opened, Some((address, port).into()), "{uri}");
        }
    }

    /// A gateway chooses nothing or what the caller offered. A TLS library ends a handshake with
    /// another choice on its own; the rule holds without it.
    #[test]
    fn a_gateway_chooses_no_protocol_or_the_one_offered() {
        assert!(takes(None) && takes(Some(b"http/1.1")));
        for other in [&b"h2"[..], b"http/1.0", b""] {
            assert!(!takes(Some(other)), "{other:?}");
        }
    }
}
