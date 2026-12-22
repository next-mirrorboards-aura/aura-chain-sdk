//! Token do providera (FW-317): JWT, którym najemca wysyła manifest i czyta stan usługi. Podpisuje
//! go klucz konta, do którego należy wdrożenie, algorytmem ES256K. Token jest ważny u jednego
//! providera (`aud`) i dla jednego wdrożenia, pozwala tylko na `send-manifest` i `status`, a od
//! początku do końca ważności mija [`LIFETIME_SECONDS`].
//!
//! Klucz konta podpisuje też transakcje, a token nie ma domeny z zerem jak treści aury, bo jego
//! bajty ustala Akash. Rozdziela je stały początek [`DOMAIN`]: `SignDoc` zaczyna się od bajtu 0x0a.
//!
//! Wektory `testdata/provider/token.json` zapisuje test Go z typów Akasha i sprawdza na nich
//! uprawnienia tak jak provider; Rust składa z tych samych danych te same bajty.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use k256::ecdsa::signature::Signer as _;
use k256::ecdsa::{Signature, SigningKey};
use serde::Serialize;

use crate::account;
use crate::catalog::NotAPrivateKey;
use crate::manifest;

/// Od początku do końca ważności tokenu: 1 godzina.
pub const LIFETIME_SECONDS: u64 = 60 * 60;

/// O tyle przed „teraz” zaczyna się ważność tokenu, bo zegar providera może się spóźniać.
pub const CLOCK_SKEW_SECONDS: u64 = 60;

/// Początek podpisywanych bajtów: nagłówek `{"alg":"ES256K","typ":"JWT"}` w base64url i kropka.
pub const DOMAIN: &str = "eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJKV1QifQ.";

/// Na co pozwala token.
const SCOPE: [&str; 2] = ["send-manifest", "status"];

/// Czego dotyczy token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    /// Adres providera, z którym jest najem.
    pub provider: &'a str,
    /// Numer wdrożenia (`dseq`) konta, którego klucz podpisuje.
    pub deployment: u64,
}

/// Odmowa podpisu tokenu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// Provider nie jest adresem konta aury.
    #[error("the provider is not an aura account address")]
    Provider,
    /// Wdrożenia o numerze 0 nie ma.
    #[error("the token names no deployment")]
    Deployment,
    /// Czas jest za blisko 1970 albo końca zakresu.
    #[error("the time {0} is not one a token can have")]
    Time(u64),
    /// Klucz prywatny nie podpisuje.
    #[error(transparent)]
    Key(#[from] NotAPrivateKey),
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    aud: [&'a str; 1],
    exp: u64,
    nbf: u64,
    iat: u64,
    version: &'static str,
    leases: Leases<'a>,
}

#[derive(Serialize)]
struct Leases<'a> {
    access: &'static str,
    permissions: [Permission<'a>; 1],
}

#[derive(Serialize)]
struct Permission<'a> {
    provider: &'a str,
    access: &'static str,
    deployments: [Deployment; 1],
}

#[derive(Serialize)]
struct Deployment {
    scope: [&'static str; 2],
    dseq: u64,
    services: [&'static str; 1],
}

/// Token `request` podpisany w chwili `now` (sekundy Unixa) kluczem konta `private_key`. Konto
/// w `iss` wynika z klucza, więc token nie nazwie cudzego.
///
/// # Errors
///
/// [`TokenError`], gdy provider nie jest adresem, numer wdrożenia to 0, czas jest spoza zakresu
/// albo klucz nie podpisuje.
pub fn sign(request: &Request<'_>, now: u64, private_key: &[u8]) -> Result<String, TokenError> {
    if !account::is_address(request.provider) {
        return Err(TokenError::Provider);
    }
    if request.deployment == 0 {
        return Err(TokenError::Deployment);
    }
    let nbf = now
        .checked_sub(CLOCK_SKEW_SECONDS)
        .ok_or(TokenError::Time(now))?;
    let exp = nbf
        .checked_add(LIFETIME_SECONDS)
        .ok_or(TokenError::Time(now))?;

    // `from_slice` dopełnia krótsze klucze zerami; klucz ma mieć dokładnie 32 bajty.
    let key = <&[u8; 32]>::try_from(private_key).map_err(|_| NotAPrivateKey)?;
    let key = SigningKey::from_slice(key).map_err(|_| NotAPrivateKey)?;
    let public = key.verifying_key().to_encoded_point(true);
    let issuer = account::of_key(public.as_bytes()).map_err(|_| NotAPrivateKey)?;

    let claims = serde_json::to_vec(&Claims {
        iss: &issuer,
        aud: [request.provider],
        exp,
        nbf,
        iat: now,
        version: "v1",
        leases: Leases {
            access: "granular",
            permissions: [Permission {
                provider: request.provider,
                access: "granular",
                deployments: [Deployment {
                    scope: SCOPE,
                    dseq: request.deployment,
                    services: [manifest::SERVICE],
                }],
            }],
        },
    })
    .expect("napisy i liczby zawsze mają postać JSON");

    let mut token = DOMAIN.to_owned();
    URL_SAFE_NO_PAD.encode_string(claims, &mut token);
    let signature: Signature = key.sign(token.as_bytes());
    token.push('.');
    URL_SAFE_NO_PAD.encode_string(signature.to_bytes(), &mut token);
    Ok(token)
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Vectors {
        cases: Vec<Case>,
    }

    #[derive(Deserialize)]
    struct Case {
        name: String,
        private_key: String,
        provider: String,
        deployment: u64,
        now: u64,
        token: String,
    }

    fn vectors() -> Vec<Case> {
        let vectors: Vectors =
            serde_json::from_str(include_str!("../../testdata/provider/token.json")).unwrap();
        vectors.cases
    }

    /// The token Akash makes of the same claims and key.
    #[test]
    fn a_token_is_the_one_the_provider_checks() {
        let cases = vectors();
        assert!(!cases.is_empty());
        for case in cases {
            let key = hex::decode(&case.private_key).unwrap();
            let request = Request {
                provider: &case.provider,
                deployment: case.deployment,
            };
            assert_eq!(
                sign(&request, case.now, &key).unwrap(),
                case.token,
                "{}",
                case.name
            );
        }
    }

    #[test]
    fn a_token_for_nobody_or_for_no_time_is_refused() {
        let case = vectors().remove(0);
        let key = hex::decode(&case.private_key).unwrap();
        let signed = |provider: &str, deployment, now, key: &[u8]| {
            sign(
                &Request {
                    provider,
                    deployment,
                },
                now,
                key,
            )
        };
        let provider = case.provider.as_str();
        for wrong in [
            "",
            "akash1provider",
            "cosmos1365yvmc4s7awdyj3n2sav7xfx76adc6dnmlx63",
        ] {
            assert_eq!(signed(wrong, 1, case.now, &key), Err(TokenError::Provider));
        }
        assert_eq!(
            signed(provider, 0, case.now, &key),
            Err(TokenError::Deployment)
        );
        for now in [0, CLOCK_SKEW_SECONDS - 1, u64::MAX] {
            assert_eq!(signed(provider, 1, now, &key), Err(TokenError::Time(now)));
        }
        assert!(signed(provider, 1, CLOCK_SKEW_SECONDS, &key).is_ok());
        for wrong in [&key[..31], &[0; 32], &[]] {
            assert_eq!(
                signed(provider, 1, case.now, wrong),
                Err(TokenError::Key(NotAPrivateKey))
            );
        }
    }
}
