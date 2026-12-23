//! Odmowy strażnika komórki (AF-Q185, P6): stałe nazwy powodów, ich kody Connect i gRPC i nagłówki
//! z faktami strażnika. Strażnik odmawia nimi, a `x` rozpoznaje je po nazwie na początku
//! komunikatu (`<powód>: <szczegół>`), nigdy po reszcie tekstu. Wektor
//! `testdata/guard/refusals.json` niesie tę samą tabelę dla innych implementacji.
//!
//! Odmowę rozpoznaje się tylko po nazwie, bez kodu, a usługa za strażnikiem albo provider, który
//! kończy TLS, może ją podrobić. Dlatego odmowa jest tylko komunikatem dla człowieka: żadna decyzja
//! o pieniądzach, najmie ani ponownym podpisie wywołania od niej nie zależy (K18.7, decyzja leada).

/// Powód odmowy strażnika.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// Brak nagłówka `Aura-Signature` albo `Aura-Delegation`.
    HeaderMissing,
    /// Nagłówek `Aura-Signature` albo `Aura-Delegation` jest więcej niż raz.
    HeaderRepeated,
    /// Nagłówek nie jest base64 w postaci kanonicznej.
    HeaderInvalid,
    /// Delegacja nie przechodzi sprawdzenia: kształt, podpis, łańcuch, rodzaj, klucz, okres.
    DelegationInvalid,
    /// Delegacja jeszcze nie obowiązuje.
    DelegationNotYetValid,
    /// Delegacja wygasła.
    DelegationExpired,
    /// Tożsamość odwołała delegację tego klucza.
    DelegationRevoked,
    /// Tożsamości z delegacji nie ma na łańcuchu.
    IdentityUnknown,
    /// Podpis wywołania nie przechodzi: podpis, kształt, łańcuch, metoda, delegacja, ciało,
    /// nonce.
    SignatureInvalid,
    /// Czas podpisu leży poza oknem; odmowa podaje czas strażnika ([`GUARD_TIME_HEADER`]).
    TimeOutsideWindow,
    /// Ten nonce już był.
    NonceUsed,
    /// Wywołanie nie jest podpisane później niż te, które strażnik już zapomniał, więc nie wiadomo,
    /// czy ten podpis już przeszedł; odmowa podaje czas strażnika ([`GUARD_TIME_HEADER`]).
    CallOvertaken,
    /// Tożsamość albo strażnik ma pełny limit wywołań w locie.
    CallsExhausted,
    /// Strażnik ma pełny limit bajtów ciał w locie.
    BodiesExhausted,
    /// Usługi strażnika nie ma na łańcuchu.
    TargetUnknown,
    /// Cel z podpisu nie jest usługą za tym strażnikiem albo ona nie jest na łańcuchu usługą
    /// tego typu w tej instalacji.
    TargetNotHere,
    /// Ścieżka nie jest metodą usługi za tym strażnikiem.
    ServiceNotHere,
    /// Żądanie nie jest POST bez zapytania: metoda i zapytanie leżą poza podpisem.
    RequestNotSupported,
    /// Ciało żądania jest za długie.
    BodyTooLarge,
    /// Ciała żądania nie da się przeczytać.
    BodyUnreadable,
    /// Ciało żądania nie doszło w czasie.
    BodyTooSlow,
    /// Usługa nie ma ważnej przypiętej polityki (FW-249): stan trwały, ponowienie nic nie da,
    /// dopóki usługa nie przypnie polityki.
    PolicyUnavailable,
    /// Przypięta polityka usługi nie wpuszcza dzwoniącego do tej metody.
    PolicyDenied,
    /// Dzwoni klient tożsamości, która ma wpis usługi: takiej tożsamości używa tylko sama usługa,
    /// z delegacją `SERVICE`.
    ClientOfAService,
    /// Delegacja `SERVICE` jest dla innej instalacji aury niż ta, w której stoi strażnik.
    CallerInstallation,
    /// Delegację `SERVICE` pokazuje tożsamość bez wpisu usługi w tej instalacji.
    CallerNotAService,
    /// Wiązanie dzwoniącej usługi nie wskazuje najmu ani miejsca z jej delegacji: dzwoni miejsce, w
    /// którym usługa już nie działa. Odmowa podaje licznik wiązania, które strażnik widzi
    /// ([`CALLER_BINDING_SEQUENCE_HEADER`]).
    CallerUnbound,
    /// Najem, z którego dzwoni usługa, się skończył albo nie ma już środków.
    CallerLease,
    /// Łańcuch Mirrorboards nie odpowiada.
    ChainUnavailable,
    /// Usługa za strażnikiem nie odpowiada.
    ServiceUnavailable,
    /// Wiadomość odpowiedzi usługi ma więcej niż `MAX_MESSAGE_BYTES` (FW-294).
    AnswerTooLarge,
    /// Odpowiedź usługi łamie kontrakt strażnika (FW-294): kompresja albo unarna odpowiedź bez
    /// dokładnego `Content-Length`.
    AnswerNotSupported,
    /// Strażnik jeszcze nie obsługuje wywołań (czeka na sekrety albo na zaufaną aurę) albo już
    /// tylko odmawia; szczegół mówi, który stan.
    NotServing,
    /// Wywołanie podpisane dla innej wersji katalogu albo innej instancji strażnika (FW-311,
    /// FW-321): podpisane dla innego uruchomienia, które mogło je wykonać, więc dzwoniący nie
    /// ponawia go sam. Odmowa podaje wersję, którą strażnik obsługuje ([`CATALOG_VERSION_HEADER`]).
    OtherGuard,
    /// Podpis wywołania jest dla innego najmu niż najem tej komórki (K18.7 §5, FW-321): wywołanie
    /// dla strażnika innej komórki. Jak [`Reason::OtherGuard`] stała dla tego podpisu: dzwoniący
    /// nie ponawia go sam, bo mogło wykonać się tam, dla kogo je podpisał.
    OtherLease,
    /// Podpis wywołania jest dla innego miejsca niż miejsce tej wspólnej usługi. Dla dzwoniącego to
    /// samo co [`Reason::OtherLease`].
    OtherPlace,
    /// Katalog aury nie ma wpisu typu usługi w wersji, którą strażnik obsługuje (FW-311).
    NoCatalogEntry,
    /// Wiązanie usługi nie wskazuje tego strażnika (FW-316, K18.6): strażnik odmawia przed
    /// usługą. Odmowa podaje licznik wiązania, które strażnik widzi ([`BINDING_SEQUENCE_HEADER`]).
    /// TLS kończy się u providera, który mógłby podrobić tę odmowę po wykonaniu (FW-321), więc
    /// dzwoniący nie bierze jej za dowód, że wywołanie się nie wykonało, i nie ponawia sam.
    Unbound,
    /// Strumień otwarty przed utratą wiązania albo przed zmianą instancji strażnika (K18.6):
    /// mógł już zrobić swoje, więc dzwoniący go nie powtarza w ciemno.
    Moved,
}

impl Reason {
    /// Wszystkie powody, w kolejności tej tabeli.
    pub const ALL: [Reason; 39] = [
        Self::HeaderMissing,
        Self::HeaderRepeated,
        Self::HeaderInvalid,
        Self::DelegationInvalid,
        Self::DelegationNotYetValid,
        Self::DelegationExpired,
        Self::DelegationRevoked,
        Self::IdentityUnknown,
        Self::SignatureInvalid,
        Self::TimeOutsideWindow,
        Self::NonceUsed,
        Self::CallOvertaken,
        Self::CallsExhausted,
        Self::BodiesExhausted,
        Self::TargetUnknown,
        Self::TargetNotHere,
        Self::ServiceNotHere,
        Self::RequestNotSupported,
        Self::BodyTooLarge,
        Self::BodyUnreadable,
        Self::BodyTooSlow,
        Self::PolicyUnavailable,
        Self::PolicyDenied,
        Self::ClientOfAService,
        Self::CallerInstallation,
        Self::CallerNotAService,
        Self::CallerUnbound,
        Self::CallerLease,
        Self::ChainUnavailable,
        Self::ServiceUnavailable,
        Self::AnswerTooLarge,
        Self::AnswerNotSupported,
        Self::NotServing,
        Self::OtherGuard,
        Self::OtherLease,
        Self::OtherPlace,
        Self::NoCatalogEntry,
        Self::Unbound,
        Self::Moved,
    ];

    /// Stała nazwa powodu, na początku komunikatu odmowy.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HeaderMissing => "header_missing",
            Self::HeaderRepeated => "header_repeated",
            Self::HeaderInvalid => "header_invalid",
            Self::DelegationInvalid => "delegation_invalid",
            Self::DelegationNotYetValid => "delegation_not_yet_valid",
            Self::DelegationExpired => "delegation_expired",
            Self::DelegationRevoked => "delegation_revoked",
            Self::IdentityUnknown => "identity_unknown",
            Self::SignatureInvalid => "signature_invalid",
            Self::TimeOutsideWindow => "time_outside_window",
            Self::NonceUsed => "nonce_used",
            Self::CallOvertaken => "call_overtaken",
            Self::CallsExhausted => "calls_exhausted",
            Self::BodiesExhausted => "bodies_exhausted",
            Self::TargetUnknown => "target_unknown",
            Self::TargetNotHere => "target_not_here",
            Self::ServiceNotHere => "service_not_here",
            Self::RequestNotSupported => "request_not_supported",
            Self::BodyTooLarge => "body_too_large",
            Self::BodyUnreadable => "body_unreadable",
            Self::BodyTooSlow => "body_too_slow",
            Self::PolicyUnavailable => "policy_unavailable",
            Self::PolicyDenied => "policy_denied",
            Self::ClientOfAService => "client_of_a_service",
            Self::CallerInstallation => "caller_installation",
            Self::CallerNotAService => "caller_not_a_service",
            Self::CallerUnbound => "caller_unbound",
            Self::CallerLease => "caller_lease",
            Self::ChainUnavailable => "chain_unavailable",
            Self::ServiceUnavailable => "service_unavailable",
            Self::AnswerTooLarge => "answer_too_large",
            Self::AnswerNotSupported => "answer_not_supported",
            Self::NotServing => "not_serving",
            Self::OtherGuard => "other_guard",
            Self::OtherLease => "other_lease",
            Self::OtherPlace => "other_place",
            Self::NoCatalogEntry => "no_catalog_entry",
            Self::Unbound => "unbound",
            Self::Moved => "moved",
        }
    }

    /// Kod Connect i gRPC powodu w zapisie Connect (`unauthenticated`, `failed_precondition`, …).
    pub fn code(self) -> &'static str {
        match self {
            Self::HeaderMissing
            | Self::HeaderRepeated
            | Self::HeaderInvalid
            | Self::DelegationInvalid
            | Self::DelegationNotYetValid
            | Self::DelegationExpired
            | Self::DelegationRevoked
            | Self::IdentityUnknown
            | Self::SignatureInvalid
            | Self::TimeOutsideWindow
            | Self::NonceUsed => "unauthenticated",
            Self::TargetUnknown
            | Self::TargetNotHere
            | Self::PolicyDenied
            | Self::ClientOfAService
            | Self::CallerInstallation
            | Self::CallerNotAService => "permission_denied",
            Self::PolicyUnavailable
            | Self::CallerUnbound
            | Self::CallerLease
            | Self::OtherGuard
            | Self::OtherLease
            | Self::OtherPlace
            | Self::NoCatalogEntry
            | Self::Unbound => "failed_precondition",
            Self::Moved => "aborted",
            Self::ServiceNotHere | Self::RequestNotSupported => "unimplemented",
            Self::CallOvertaken
            | Self::CallsExhausted
            | Self::BodiesExhausted
            | Self::BodyTooLarge
            | Self::AnswerTooLarge => "resource_exhausted",
            Self::AnswerNotSupported => "internal",
            Self::BodyUnreadable => "invalid_argument",
            Self::BodyTooSlow => "deadline_exceeded",
            Self::ChainUnavailable | Self::ServiceUnavailable | Self::NotServing => "unavailable",
        }
    }

    /// Powód odmowy z komunikatu `<powód>: <szczegół>` (albo samego `<powód>`): tylko z nazwy na
    /// jego początku, nigdy z reszty tekstu.
    pub fn of_message(message: &str) -> Option<Reason> {
        let name = message.split_once(':').map_or(message, |(name, _)| name);
        Self::ALL.into_iter().find(|reason| reason.as_str() == name)
    }
}

/// Nagłówek odmów [`Reason::OtherGuard`] i [`Reason::NoCatalogEntry`]: wersja katalogu, którą
/// strażnik obsługuje, dziesiętnie.
pub const CATALOG_VERSION_HEADER: &str = "aura-catalog-version";

/// Nagłówek odmowy [`Reason::Unbound`]: licznik wiązania usługi, które strażnik widzi,
/// dziesiętnie; 0, gdy nie widzi żadnego. Strażnik zdejmuje każdy nagłówek `aura-*` z odpowiedzi
/// usługi, więc sama usługa go nie poda; dzwoniący mówi z nim, czemu odmowa, ale skutek wywołania
/// zostaje dla niego nieznany (jak przy [`CATALOG_VERSION_HEADER`]).
pub const BINDING_SEQUENCE_HEADER: &str = "aura-binding-sequence";

/// Nagłówek odmowy [`Reason::CallerUnbound`]: licznik wiązania dzwoniącej usługi, które strażnik
/// widzi, dziesiętnie; 0, gdy nie widzi żadnego. Wyższy od licznika, który zna dzwoniący, mówi mu, że
/// usługa działa już gdzie indziej.
pub const CALLER_BINDING_SEQUENCE_HEADER: &str = "aura-caller-binding-sequence";

/// Nagłówek odmów [`Reason::TimeOutsideWindow`] i [`Reason::CallOvertaken`]: czas strażnika w milisekundach od epoki Unix,
/// dziesiętnie, żeby dzwoniący wiedział, o ile rozjechał się jego zegar.
pub const GUARD_TIME_HEADER: &str = "aura-guard-time";

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[derive(serde::Deserialize)]
    struct Vectors {
        reasons: Vec<(String, String)>,
        headers: BTreeMap<String, String>,
    }

    /// The table of the refusals is the one of the vectors, both ways, names once each.
    #[test]
    fn the_refusals_are_the_ones_of_the_vectors() {
        let file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../testdata/guard/refusals.json"
        );
        let vectors: Vectors =
            serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
        let ours: Vec<(String, String)> = Reason::ALL
            .map(|reason| (reason.as_str().to_owned(), reason.code().to_owned()))
            .into();
        assert_eq!(ours, vectors.reasons);
        let names: std::collections::BTreeSet<_> = Reason::ALL.map(Reason::as_str).into();
        assert_eq!(names.len(), Reason::ALL.len());
        assert_eq!(
            vectors.headers,
            [
                ("binding_sequence", BINDING_SEQUENCE_HEADER),
                ("caller_binding_sequence", CALLER_BINDING_SEQUENCE_HEADER),
                ("catalog_version", CATALOG_VERSION_HEADER),
                ("guard_time", GUARD_TIME_HEADER),
            ]
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .into()
        );
    }

    /// A refusal is known by the name at the start of its message only.
    #[test]
    fn a_refusal_is_known_by_its_name() {
        for reason in Reason::ALL {
            assert_eq!(Reason::of_message(reason.as_str()), Some(reason));
            let message = format!("{}: the detail", reason.as_str());
            assert_eq!(Reason::of_message(&message), Some(reason));
        }
        for message in [
            "",
            "other_lease_",
            " other_lease: x",
            "Other_lease: x",
            "the call: other_lease",
            "unknown: other_lease",
        ] {
            assert_eq!(Reason::of_message(message), None, "{message:?}");
        }
    }
}
