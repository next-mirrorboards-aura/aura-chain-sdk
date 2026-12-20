//! Nagłówek aury z odpowiedzi CometBFT RPC `/commit`: chain-id, wysokość, czas i AppHash, czyli
//! to, czemu strażnik ufa (węzeł własnej instalacji) i względem czego dowodzi stanu aury. Lekki
//! klient sprawdzi później podpisy tego samego podpisanego nagłówka (`open.typ`).
//!
//! AppHash nagłówka L to korzeń stanu po bloku L−1: wpis z zapytania na wysokości L−1 sprawdza się
//! nim (`mirrorboards_chain_sdk::proof`).

use serde::Deserialize;

/// Najwięcej bajtów odpowiedzi `/commit`. Podpisany nagłówek z podpisami 150 walidatorów to
/// kilkadziesiąt kilobajtów; więcej to węzeł, który kłamie.
pub const COMMIT_LIMIT: usize = 1024 * 1024;

/// Długość AppHash CometBFT (SHA-256).
pub const APP_HASH_LENGTH: usize = 32;

/// Nagłówek aury.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Chain-id aury.
    pub chain_id: String,
    /// Wysokość nagłówka L.
    pub height: u64,
    /// Czas nagłówka w nanosekundach od epoki Unix.
    pub time: i128,
    /// AppHash: korzeń stanu po bloku L−1.
    pub app_hash: Vec<u8>,
}

/// Odpowiedź `/commit` nie jest nagłówkiem: opis.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the commit of the aura node cannot be read: {0}")]
pub struct HeaderError(pub String);

fn invalid(text: impl Into<String>) -> HeaderError {
    HeaderError(text.into())
}

#[derive(Deserialize)]
struct Response {
    result: Option<CommitResult>,
    error: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct CommitResult {
    signed_header: SignedHeader,
}

#[derive(Deserialize)]
struct SignedHeader {
    header: RawHeader,
    commit: RawCommit,
}

#[derive(Deserialize)]
struct RawHeader {
    chain_id: String,
    height: String,
    time: String,
    app_hash: String,
}

#[derive(Deserialize)]
struct RawCommit {
    height: String,
}

/// Nagłówek z bajtów odpowiedzi JSON-RPC `/commit`. Odrzuca odpowiedź większą niż
/// [`COMMIT_LIMIT`], błąd JSON-RPC, wysokość zero albo inną niż wysokość podpisów, czas spoza
/// RFC 3339 w UTC i AppHash, który nie ma dokładnie [`APP_HASH_LENGTH`] bajtów.
pub fn parse_commit(body: &[u8]) -> Result<Header, HeaderError> {
    if body.len() > COMMIT_LIMIT {
        return Err(invalid(format!(
            "an answer of {} bytes, more than {COMMIT_LIMIT}",
            body.len()
        )));
    }

    let response: Response =
        serde_json::from_slice(body).map_err(|error| invalid(format!("not JSON-RPC: {error}")))?;
    if let Some(error) = response.error {
        let mut text = error.to_string();
        text.truncate(200);
        return Err(invalid(format!("the node answered with an error: {text}")));
    }
    let signed = response
        .result
        .ok_or_else(|| invalid("an answer without a result"))?
        .signed_header;

    let height = number(&signed.header.height)?;
    if height == 0 {
        return Err(invalid("a header of height 0"));
    }
    if number(&signed.commit.height)? != height {
        return Err(invalid(format!(
            "a header of height {height} with the commit of height {}",
            signed.commit.height
        )));
    }

    let app_hash =
        hex::decode(&signed.header.app_hash).map_err(|_| invalid("an app hash that is not hex"))?;
    if app_hash.len() != APP_HASH_LENGTH {
        return Err(invalid(format!(
            "an app hash of {} bytes, not {APP_HASH_LENGTH}",
            app_hash.len()
        )));
    }

    if signed.header.chain_id.is_empty() {
        return Err(invalid("a header without a chain id"));
    }

    Ok(Header {
        chain_id: signed.header.chain_id,
        height,
        time: rfc3339_nanos(&signed.header.time)?,
        app_hash,
    })
}

/// Liczba dziesiętna bez znaku, jak CometBFT zapisuje wysokości w JSON.
fn number(text: &str) -> Result<u64, HeaderError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) || text.len() > 20 {
        return Err(invalid(format!("a height {text:?} that is not a number")));
    }
    text.parse()
        .map_err(|_| invalid(format!("a height {text:?} beyond u64")))
}

/// Czas `YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z` (RFC 3339 w UTC, jak zapisuje go CometBFT) w nanosekundach
/// od epoki Unix. Bez sekundy przestępnej, lata od 1970 do 9999.
pub fn rfc3339_nanos(text: &str) -> Result<i128, HeaderError> {
    let bad = || invalid(format!("a time {text:?} that is not RFC 3339 in UTC"));
    let bytes = text.as_bytes();
    if bytes.len() < 20 || bytes[bytes.len() - 1] != b'Z' {
        return Err(bad());
    }

    let digits = |range: std::ops::Range<usize>| -> Result<u32, HeaderError> {
        let part = &bytes[range];
        if !part.iter().all(u8::is_ascii_digit) {
            return Err(bad());
        }
        Ok(part
            .iter()
            .fold(0, |value, digit| value * 10 + u32::from(digit - b'0')))
    };
    for (index, separator) in [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')] {
        if bytes[index] != separator {
            return Err(bad());
        }
    }

    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (hour, minute, second) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);

    let fraction = &bytes[19..bytes.len() - 1];
    let nanos = match fraction {
        [] => 0,
        [b'.', rest @ ..] if (1..=9).contains(&rest.len()) => {
            let value = digits(20..19 + fraction.len())?;
            value * 10_u32.pow(u32::try_from(9 - rest.len()).expect("at most 9"))
        }
        _ => return Err(bad()),
    };

    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(bad()),
    };
    if !(1970..=9999).contains(&year) || day == 0 || day > days_in_month {
        return Err(bad());
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(bad());
    }

    let days = days_from_civil(i64::from(year), i64::from(month), i64::from(day));
    let seconds = days * 86_400 + i64::from(hour * 3600 + minute * 60 + second);

    Ok(i128::from(seconds) * 1_000_000_000 + i128::from(nanos))
}

/// Dni od 1970-01-01 do daty kalendarza gregoriańskiego (algorytm H. Hinnanta).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}
