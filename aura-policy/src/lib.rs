//! Silnik polityki akcji (FW-249…FW-262): kto wchodzi do usługi, która wskazuje politykę.
//!
//! - [`Policy::decode`] czyta bajty `aura.policy.v1.ActionPolicy` w granicach z komentarzy proto;
//!   polityka spoza nich jest nieczytelna, a nieczytelna polityka oznacza odmowę (FW-256).
//! - [`decide`] ocenia żądanie: zakaz zawsze wygrywa, bez pasującej zgody odmowa, bez polityk
//!   odmowa (FW-249, FW-252). Obudzenie wymaga zgody na `wake` i na wołaną akcję naraz.
//! - [`Pinned`] pilnuje, żeby wersja polityki u bramy i strażnika nigdy się nie cofnęła.
//!
//! Brama i strażnik oceniają politykę tą jedną kratką (FW-256). Wektory decyzji i kształtu leżą
//! w `testdata/policy/vectors.json`; implementacja Go modułu polityk sprawdza kształt według
//! tych samych wektorów. Cedar jest wyrocznią testów różnicowych w `aura-policy-cedar-diff`
//! i nie jest częścią produktu (FW-257).

mod decide;
mod pinned;
mod policy;
pub mod proto;

pub use decide::{
    Act, Caller, CallerError, Decision, Explanation, Match, Need, Step, decide, explain,
};
pub use pinned::{Advance, PinError, Pinned};
pub use policy::{
    ANYONE_ROLE, Effect, MAX_ENTRIES, MAX_NAME_BYTES, MAX_POLICY_BYTES, MAX_ROLE_LENGTH,
    MAX_RULES, Policy, PolicyError, Rule, Scope, What, Who, is_event, is_method, is_role,
};
