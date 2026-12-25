//! Reguły aura chaina dla Rust (FW-71): adres providera, z którym łączy się dzwoniący ([`address`]), typy katalogu `aura.catalog.v1` i kopii nagłówków
//! Mirrorboards `aura.mirrorlink.v1` z klientami connectrpc, limity katalogu i klient węzła
//! (`chain::Chain` z cechą `rpc`: także transakcje), adres i konto aury z dowodem ([`account`]),
//! bieżący korzeń mirrorlink z dowodem ([`mirrorlink`]), lekki klient ([`light`]) z dostawcą
//! bloków z CometBFT RPC ([`comet`]), wynik transakcji z dowodem ([`outcome`]) i jej
//! rozstrzygnięcie ([`settlement`]), klasy najmów
//! ([`class`]), opłatę transakcji z ceny gazu ([`fee`]) i jedyny kształt grantu opłat, który
//! podpisuje skarbiec ([`grant`]), odmowy strażnika komórki ([`guard`]), rejestr zasobów wspólnych usług ([`resource`]), składnię chain-id aury ([`chain_id`]), postać kanoniczną pól zasobu programu ([`deploy`]), token do providera ([`provider_token`]) oraz najem, `report_data` i sprawdzenie raportu komórki ([`cell`]) z pakietem jej sekretów (`secrets`,
//! cecha `secrets`) i podpisanym żądaniem nadawcy do bramy providera (`sender`, cecha `secrets`), połączenie z tą bramą przypięte do jej certyfikatu z łańcucha (`gateway`, cecha `gateway`), klucz publiczny nadawcy z jego tekstem dla osoby ([`sender_key`]) oraz klucze zasobów z kopertą dla usługi kluczy (`keys`, cecha `keys`) i format zapisu schowka XS3 z podpisem klucza zapisu (`xs3`, cecha `keys`). Te same reguły ma pakiet Go w tym repozytorium (opłatę sprawdza
//! tylko na wektorach, grantu nie ma, z formatu schowka XS3 ma same typy, bez podpisu i sprawdzenia), a obie
//! implementacje czytają wektory tych wspólnych reguł z `testdata/`.

pub mod account;
pub mod address;
pub mod binding;
pub mod catalog;
pub mod cell;
#[cfg(feature = "rpc")]
pub mod chain;
pub mod chain_id;
#[cfg(feature = "secrets")]
pub mod checkpoint;
pub mod class;
pub mod comet;
pub mod deploy;
pub mod deployment;
pub mod fee;
#[cfg(feature = "gateway")]
pub mod gateway;
pub mod grant;
pub mod guard;
#[cfg(feature = "keys")]
pub mod keys;
pub mod light;
pub mod manifest;
pub mod market;
pub mod mirrorlink;
pub mod outcome;
pub mod policy;
pub mod proto;
pub mod provider_token;
pub mod resource;
#[cfg(feature = "secrets")]
pub mod secrets;
#[cfg(feature = "secrets")]
pub mod sender;
pub mod sender_key;
pub mod serving;
pub mod settlement;
#[cfg(feature = "keys")]
pub mod xs3;

// Zależność tylko dla cechy `zeroize` (klucz prywatny HPKE czyści się przy zwolnieniu).
#[cfg(any(feature = "keys", feature = "secrets"))]
use x25519_dalek as _;
