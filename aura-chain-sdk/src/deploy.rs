//! Pola zasobu programu (`aura.deploy.v1.Resource.fields`) w postaci kanonicznej RFC 8785 (JCS).
//! Wartości to napisy, wartości logiczne, `null`, listy i obiekty. Liczb nie ma: u64 idą jako napisy
//! dziesiętne, więc liczba to odmowa. Te same reguły ma Go (`deployv1.Canonical`), a obie strony
//! czytają wektory z `testdata/deploy/canonical.json`, żeby `x` i provider dawały te same bajty.

use serde_json::Value;

/// Wartość, której pola zasobu nie mają.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalError {
    /// Liczba pod wskaźnikiem JSON (RFC 6901); pusty wskaźnik to cała wartość.
    #[error("the value at {0:?} is a number, and the fields of a resource have none")]
    Number(String),
}

/// Zapis kanoniczny RFC 8785 wartości bez liczb: bez spacji, klucze obiektów rosnąco według
/// jednostek UTF-16, napisy z ucieczką tylko tam, gdzie wymaga jej JSON (jak ECMAScript
/// `JSON.stringify`; U+2028, U+2029 i DEL zostają).
pub fn canonical(value: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write(&mut out, value, &mut String::new())?;
    Ok(out)
}

fn write(out: &mut String, value: &Value, pointer: &mut String) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(_) => return Err(CanonicalError::Number(pointer.clone())),
        Value::String(text) => string(out, text),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                let length = pointer.len();
                pointer.push_str(&format!("/{index}"));
                write(out, item, pointer)?;
                pointer.truncate(length);
            }
            out.push(']');
        }
        Value::Object(fields) => {
            let mut keys: Vec<&String> = fields.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                string(out, key);
                out.push(':');
                let length = pointer.len();
                pointer.push('/');
                pointer.push_str(&key.replace('~', "~0").replace('/', "~1"));
                write(out, &fields[key], pointer)?;
                pointer.truncate(length);
            }
            out.push('}');
        }
    }
    Ok(())
}

fn string(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control < ' ' => out.push_str(&format!("\\u{:04x}", u32::from(control))),
            other => out.push(other),
        }
    }
    out.push('"');
}
