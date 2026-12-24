//! Silnik polityki akcji (FW-249…FW-262): kto wchodzi do usługi, która wskazuje politykę.
//!
//! - [`Policy::decode`] czyta kanoniczne bajty `aura.policy.v1.ActionPolicy` w granicach
//!   z komentarzy proto; polityka spoza nich jest nieczytelna, a nieczytelna polityka oznacza
//!   odmowę (FW-256). [`Policies::decode`] czyta wszystkie polityki usługi naraz: nieczytelna
//!   jedna czyni nieczytelnym cały zbiór, bo pominięcie jej zgubiłoby jej zakazy.
//! - [`decide`] ocenia żądanie: zakaz zawsze wygrywa, bez pasującej zgody odmowa, bez polityk
//!   odmowa (FW-249, FW-252). Obudzenie wymaga zgody na `wake` i na wołaną akcję naraz (FW-247).
//!   Nazwy w żądaniu muszą mieć składnię z FW-277, inaczej żądania nie da się zbudować.
//!
//! - [`pinned`] prowadzi od udowodnionych bajtów aury (wpis katalogu, przypięcie, głowa i treść
//!   polityki) do polityki gotowej do oceny albo do powodu, dla którego jej nie ma, i ocenia na
//!   niej wywołanie metody ([`pinned::admits`]). Strażnik bierze tę drogę stąd, bez kopii, i tak ma ją
//!   brać `x`.
//!
//! Brama i strażnik oceniają politykę tą jedną kratką (FW-256). Wektory decyzji i kształtu leżą
//! w `testdata/policy/vectors.json`; implementacja Go modułu polityk sprawdza kształt według
//! tych samych wektorów. Cedar jest wyrocznią testów różnicowych w `aura-policy-cedar-diff`
//! i nie jest częścią produktu (FW-257).
//!
//! Wymagania dla tych, którzy ocenią politykę:
//! - Przypięcie wersji (KP3) idzie po wpisie polityki z łańcucha ze sprawdzonym dowodem: numer
//!   polityki, właściciel, wersja i skrót bajtów. Przypięte bajty muszą mieć ten skrót i ten
//!   numer, właściciela i wersję w treści; wersja nigdy się nie cofa, a nowsza wersja, której nie
//!   da się przeczytać, oznacza odmowę, nie dalsze użycie starej (FW-256).
//! - Brama (KP6) nie zna ról dzwoniącego w obiektach poza listą budzenia, więc jej zgoda na
//!   obudzenie jest górnym oszacowaniem: zakaz dla roli, której brama nie widzi, działa dopiero
//!   u strażnika. Skutkiem jest co najwyżej zbędne obudzenie, które liczy limit budzeń (FW-247).
//! - Strażnik (do KP6) nie zna ról dzwoniącego w obiektach, więc ocenia z [`Roles::Unknown`]:
//!   dolne oszacowanie, zgoda tylko taka, jaka byłaby przy każdym zbiorze ról. Reguła zgody dla
//!   roli do KP6 nikogo u strażnika nie wpuszcza, a zakaz dla roli zatrzymuje każdego.
//! - [`Caller`] buduje się z rekordu tożsamości łańcucha: przestrzeń dzwoniącego to właściciel
//!   z tego rekordu, a nie domysł.
//! - Zgoda dla przestrzeni obejmuje klientów jej tożsamości, a nie jej usługi ([`Kind`]): kto
//!   przejmie jedną usługę, nie dostaje przez to wejścia do wszystkich usług tej przestrzeni.
//!   Zakaz dla przestrzeni obejmuje jednych i drugich.

mod decide;
pub mod pinned;
mod policy;
pub mod proto;

pub use decide::{
    Act, ActError, Caller, CallerError, Decision, Explanation, Identity, Kind, Match, Need,
    Policies, PoliciesError, Roles, Step, decide, explain,
};
pub use policy::{
    ANYONE_ROLE, Effect, MAX_ENTRIES, MAX_NAME_BYTES, MAX_POLICY_BYTES, MAX_ROLE_LENGTH, MAX_RULES,
    Policy, PolicyError, Rule, Scope, What, Who, is_event, is_method, is_role,
};
