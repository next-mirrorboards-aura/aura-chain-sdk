//! [`Fetch`] przez HTTP/1.1 do węzła CometBFT RPC (cecha `rpc`): to, czym strażnik i `x` pytają
//! węzeł, jedną drogą.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty, LengthLimitError, Limited};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use tokio::sync::Mutex;

use super::{Answer, Fetch, FetchError};

/// Pobieranie z węzła pod adresem TCP: jedno połączenie keep-alive na wszystkie żądania (bisekcja
/// i strony walidatorów to dziesiątki żądań), nowe po zerwaniu. Spełnia kontrakt [`Fetch`]:
/// - nie prosi o kompresję, a odpowiedź z `Content-Encoding` odrzuca;
/// - ciało dłuższe niż limit to [`FetchError::TooLarge`] bez czytania reszty;
/// - `timeout` obejmuje całe żądanie: połączenie, nagłówki i ciało;
/// - przekierowanie wraca jako zwykła odpowiedź ze swoim statusem, bez podążania.
///
/// Wymaga runtime'u tokio z zegarem (`enable_time`): termin to `tokio::time::timeout`.
#[derive(Debug)]
pub struct HttpFetch {
    address: SocketAddr,
    timeout: Duration,
    connection: Mutex<Option<SendRequest<Empty<Bytes>>>>,
}

impl HttpFetch {
    /// Pobieranie z węzła pod `address` z terminem `timeout` na każde żądanie.
    pub fn new(address: SocketAddr, timeout: Duration) -> Self {
        Self {
            address,
            timeout,
            connection: Mutex::new(None),
        }
    }

    async fn request(&self, path: &str, limit: usize) -> Result<Answer, FetchError> {
        let failed = |text: &str, failure: &dyn std::fmt::Display| {
            FetchError::Failed(format!("{} {path}: {text}: {failure}", self.address))
        };
        let request = || {
            http::Request::get(path)
                .header(http::header::HOST, self.address.to_string())
                .body(Empty::<Bytes>::new())
                .map_err(|failure| failed("request", &failure))
        };
        // Połączenie jest wyjęte na czas żądania: przerwane żądanie (termin) je porzuca.
        let mut slot = self.connection.lock().await;
        let reused = match slot.take() {
            Some(mut sender) => sender.ready().await.is_ok().then_some(sender),
            None => None,
        };
        let (sender, response) = match reused {
            Some(mut sender) => match sender.send_request(request()?).await {
                Ok(response) => (sender, response),
                // Węzeł mógł zamknąć bezczynne połączenie tuż przed żądaniem (CometBFT zamyka je po
                // ReadTimeout). GET niczego nie zmienia, więc raz na świeżym połączeniu.
                Err(_) => {
                    let mut sender = self.connect(&failed).await?;
                    let response = sender
                        .send_request(request()?)
                        .await
                        .map_err(|failure| failed("request", &failure))?;
                    (sender, response)
                }
            },
            None => {
                let mut sender = self.connect(&failed).await?;
                let response = sender
                    .send_request(request()?)
                    .await
                    .map_err(|failure| failed("request", &failure))?;
                (sender, response)
            }
        };
        if response
            .headers()
            .contains_key(http::header::CONTENT_ENCODING)
        {
            return Err(failed("answer", &"an encoded body"));
        }
        let status = response.status().as_u16();
        let body = Limited::new(response.into_body(), limit)
            .collect()
            .await
            .map_err(|failure| {
                if failure.is::<LengthLimitError>() {
                    FetchError::TooLarge { limit }
                } else {
                    failed("body", &failure)
                }
            })?
            .to_bytes();
        *slot = Some(sender);

        Ok(Answer {
            status,
            body: Vec::from(body),
        })
    }

    /// Nowe połączenie HTTP/1.1 z węzłem.
    async fn connect(
        &self,
        failed: &impl Fn(&str, &dyn std::fmt::Display) -> FetchError,
    ) -> Result<SendRequest<Empty<Bytes>>, FetchError> {
        let stream = tokio::net::TcpStream::connect(self.address)
            .await
            .map_err(|failure| failed("connect", &failure))?;
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|failure| failed("handshake", &failure))?;
        // hyper kończy połączenie, gdy giną nadawca i odpowiedź.
        tokio::spawn(connection);
        Ok(sender)
    }
}

impl Fetch for HttpFetch {
    async fn get(&self, path: &str, limit: usize) -> Result<Answer, FetchError> {
        tokio::time::timeout(self.timeout, self.request(path, limit))
            .await
            .unwrap_or_else(|_| {
                Err(FetchError::Failed(format!(
                    "{} {path}: no answer in {:?}",
                    self.address, self.timeout
                )))
            })
    }
}
