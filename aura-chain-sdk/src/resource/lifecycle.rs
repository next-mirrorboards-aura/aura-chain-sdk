//! Cykl życia zasobu u jego usługi (`aura.kit.v1.Lifecycle`, FW-45): cztery dokładne ścieżki
//! metod, które każda usługa zasobu ma obok metod swojego typu, i numer zasobu z ciała ich żądania.
//! Skarbiec podpisuje te wywołania właścicielowi zasobu bez zgody na usługę, gdy wpis z dowodem
//! wiąże numer z ciała z tym właścicielem i tą usługą; strażnik przepuszcza je do usługi każdego
//! typu. Obie strony biorą listę stąd.
//!
//! Ciało to sama wiadomość protobuf żądania (Connect unary bez kompresji, bez ramki). Dekoder jest
//! ścisły: każde pole najwyżej raz, w rosnącej kolejności numerów, z typem przewodu i najkrótszym
//! zapisem liczby, bez pól, których żądanie nie ma, i z numerem zasobu większym od zera. Tak jedno
//! ciało ma jeden odczyt u skarbca i u usługi, która dekoduje je pobłażliwiej (ostatnie pole
//! wygrywa): ciała, które ta mogłaby przeczytać inaczej, dekoder nie przyjmuje.

use thiserror::Error;

/// `Create`: opis nowego zasobu.
pub const CREATE: &str = "/aura.kit.v1.Lifecycle/Create";
/// `Propose`: opis oczekujący zasobu.
pub const PROPOSE: &str = "/aura.kit.v1.Lifecycle/Propose";
/// `Describe`: bieżący opis zasobu.
pub const DESCRIBE: &str = "/aura.kit.v1.Lifecycle/Describe";
/// `Erased`: czy usługa skasowała dane zasobu.
pub const ERASED: &str = "/aura.kit.v1.Lifecycle/Erased";

/// Wszystkie ścieżki cyklu życia; żadnych innych, żadnych wzorców.
pub const METHODS: [&str; 4] = [CREATE, PROPOSE, DESCRIBE, ERASED];

/// Najdłuższe ciało żądania: opis 4096 bajtów z numerem, wysokością i nagłówkami pól.
pub const MOST_BODY_BYTES: usize = 4096 + 64;

/// Czy `method` to jedna z [`METHODS`].
pub fn is_lifecycle(method: &str) -> bool {
    METHODS.contains(&method)
}

/// Odmowa odczytu numeru zasobu z ciała.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum LifecycleError {
    /// Metoda nie jest ścieżką cyklu życia.
    #[error("not a method of aura.kit.v1.Lifecycle")]
    Method,
    /// Ciało dłuższe niż [`MOST_BODY_BYTES`].
    #[error("the body is longer than {MOST_BODY_BYTES} bytes")]
    Size,
    /// Ciało nie jest jedyną postacią żądania tej metody.
    #[error("the body is not the one form of the request: {0}")]
    Body(&'static str),
}

/// Pola żądania: numer pola i czy jest długości (bajty), inaczej liczbą.
fn fields(method: &str) -> Option<&'static [(u64, bool)]> {
    match method {
        CREATE | PROPOSE => Some(&[(1, false), (2, true), (3, false)]),
        DESCRIBE | ERASED => Some(&[(1, false), (2, false)]),
        _ => None,
    }
}

/// Numer zasobu (pole 1) z ciała żądania metody `method`.
pub fn resource(method: &str, body: &[u8]) -> Result<u64, LifecycleError> {
    let fields = fields(method).ok_or(LifecycleError::Method)?;
    if body.len() > MOST_BODY_BYTES {
        return Err(LifecycleError::Size);
    }
    let mut rest = body;
    let mut last = 0;
    let mut resource = None;
    while !rest.is_empty() {
        let tag = varint(&mut rest)?;
        let (number, wire) = (tag >> 3, tag & 7);
        if number <= last {
            return Err(LifecycleError::Body("fields out of order or repeated"));
        }
        last = number;
        let &(_, bytes) = fields
            .iter()
            .find(|(field, _)| *field == number)
            .ok_or(LifecycleError::Body("a field the request does not have"))?;
        match (bytes, wire) {
            (false, 0) => {
                let value = varint(&mut rest)?;
                if number == 1 {
                    resource = Some(value);
                }
            }
            (true, 2) => {
                let length = usize::try_from(varint(&mut rest)?)
                    .map_err(|_| LifecycleError::Body("a length past the body"))?;
                if length > rest.len() {
                    return Err(LifecycleError::Body("a length past the body"));
                }
                rest = &rest[length..];
            }
            _ => return Err(LifecycleError::Body("a field of another wire type")),
        }
    }
    match resource {
        Some(resource) if resource > 0 => Ok(resource),
        _ => Err(LifecycleError::Body("no resource")),
    }
}

/// Liczba w najkrótszym zapisie, najwyżej 10 bajtów i w zakresie u64.
fn varint(rest: &mut &[u8]) -> Result<u64, LifecycleError> {
    let mut value = 0u64;
    for (index, byte) in rest.iter().copied().enumerate().take(10) {
        let part = u64::from(byte & 0x7f);
        if index == 9 && byte > 1 {
            return Err(LifecycleError::Body("a number past u64"));
        }
        value |= part << (7 * index);
        if byte & 0x80 == 0 {
            if index > 0 && byte == 0 {
                return Err(LifecycleError::Body("a number not in its shortest form"));
            }
            *rest = &rest[index + 1..];
            return Ok(value);
        }
    }
    Err(LifecycleError::Body("a cut or too long number"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn number(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    fn field(number_: u64, wire: u64) -> Vec<u8> {
        number(number_ << 3 | wire)
    }

    fn create(resource_: u64, description: &[u8], at_least: u64) -> Vec<u8> {
        let mut body = Vec::new();
        if resource_ > 0 {
            body.extend(field(1, 0));
            body.extend(number(resource_));
        }
        if !description.is_empty() {
            body.extend(field(2, 2));
            body.extend(number(description.len() as u64));
            body.extend(description);
        }
        if at_least > 0 {
            body.extend(field(3, 0));
            body.extend(number(at_least));
        }
        body
    }

    #[test]
    fn the_four_methods_are_the_only_ones() {
        for method in METHODS {
            assert!(is_lifecycle(method));
        }
        for other in [
            "/aura.kit.v1.Lifecycle/Other",
            "/aura.kit.v1.Other/Create",
            "/aura.xs3.v1.Storage/Lifecycle/Create",
            "aura.kit.v1.Lifecycle/Create",
            "/aura.kit.v1.Lifecycle/Create/",
            "/aura.kit.v1.lifecycle/Create",
        ] {
            assert!(!is_lifecycle(other), "{other}");
            assert_eq!(
                resource(other, &create(7, b"", 0)),
                Err(LifecycleError::Method)
            );
        }
    }

    #[test]
    fn the_resource_comes_from_the_one_form_of_each_request() {
        let description = vec![9; 4096];
        assert_eq!(resource(CREATE, &create(21, &description, 300)), Ok(21));
        assert_eq!(resource(PROPOSE, &create(u64::MAX, b"x", 0)), Ok(u64::MAX));
        let mut describe = field(1, 0);
        describe.extend(number(5));
        describe.extend(field(2, 0));
        describe.extend(number(12));
        assert_eq!(resource(DESCRIBE, &describe), Ok(5));
        assert_eq!(resource(ERASED, &describe), Ok(5));
    }

    #[test]
    fn a_body_with_another_reading_is_refused() {
        let body = |parts: &[&[u8]]| parts.concat();
        let one = [field(1, 0), number(7)].concat();
        let two = [field(1, 0), number(8)].concat();
        for (method, bad) in [
            (CREATE, Vec::new()),
            (CREATE, create(0, b"x", 1)),
            (CREATE, body(&[&one, &two])),
            (CREATE, body(&[&create(0, b"x", 0), &one])),
            (CREATE, body(&[&one, &field(4, 0), &number(1)])),
            (CREATE, body(&[&field(1, 2), &number(1), &[7]])),
            (CREATE, body(&[&one, &field(2, 0), &number(1)])),
            (CREATE, body(&[&one, &field(2, 2), &number(5), b"abc"])),
            (CREATE, body(&[&field(1, 0), &[0x87, 0x00]])),
            (CREATE, body(&[&field(1, 0), &[0x87]])),
            (CREATE, body(&[&field(1, 0), &[0xff; 9], &[0x02]])),
            (DESCRIBE, body(&[&one, &field(2, 2), &number(0)])),
            (ERASED, body(&[&one, &field(3, 0), &number(1)])),
        ] {
            assert!(
                matches!(resource(method, &bad), Err(LifecycleError::Body(_))),
                "{method} {bad:02x?}"
            );
        }
        let long = create(1, &vec![0; MOST_BODY_BYTES], 0);
        assert_eq!(resource(CREATE, &long), Err(LifecycleError::Size));
    }
}
