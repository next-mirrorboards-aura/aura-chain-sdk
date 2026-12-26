# aura-chain-sdk

Reguły aura chaina w jednym miejscu, dla Go i Rust, z jednym zestawem wektorów (FW-71). Usługi
i moduły importują te reguły i czytają wektory stąd; nie kopiują ich.

SDK ma tylko nasze pakiety `aura.*.v1`: katalog, mirrorlink, politykę akcji, widok strażnika
(`aura.guard.v1`) i rozmowę wdrożenia (`aura.deploy.v1`), oraz klasy najmów (bez proto). Crate Rust bierze do tego
z Cosmos SDK typy grantów opłat (`cosmos.feegrant.v1beta1`, z `cosmos.base.v1beta1.Coin`), a z Akasha
wiadomości wdrożenia i najmu, które podpisuje osoba w `x deploy`. Węzeł
(`aura-node`, fork Akasha) bierze typy Akasha bez zmian z `pkg.akt.dev/go` (AF-Q159, AF-Q180).

## Układ

- `go.mod`: moduł Go `github.com/next-mirrorboards-aura/aura-chain-sdk`, z tymi samymi
  zamianami forka Cosmos SDK Akasha co węzeł (D1).
- `proto/`: proto aura chaina, pakiety `aura.<moduł>.v1` (FW-65); część jednego grafu buf.
- `aura/`: kod Go z proto (gocosmos, `buf.gen.yaml`) i kod obok niego: codec, błędy, reguły.
- `aura-chain-sdk/`: crate Rust z typami proto aura chaina i klientami connectrpc, generowanymi
  z grafu buf (`build.rs`, FW-225), z tymi samymi stałymi i z klientem węzła (`chain`).
- `aura-policy/`: crate Rust silnika polityki akcji, jedna kratka dla bramy i strażnika (FW-256),
  i drogi do polityki przypiętej usłudze (`pinned`: od udowodnionych bajtów aury do stanu
  „gotowe” i ocena wywołania), wspólnej dla strażnika i `x`; dlatego zależy od `aura-chain-sdk`.
- `aura-seal/`: binarka nadawcy sekretów komórki (FW-304): pieczętuje sekrety z stdin funkcją
  `seal_for_cell` i oddaje pakiet na stdout.
- `aura-policy-cedar-diff/`: testy różnicowe silnika z Cedarem jako wyrocznią (FW-257); poza
  grafem produktu.
- `aura-chain-testing/`: atrapy aury dla testów lekkiego klienta w SDK, strażniku i `x`: bloki
  z tendermint-testgen podpisane prawdziwymi kluczami, węzeł CometBFT RPC, stany aury
  z dowodami z wektorów (`testdata/light/states.json`, `staking.json`) i certyfikaty bramy
  providera; tylko jako dev-dependency, poza grafem produktu.
- `testdata/`: wektory, czytane przez testy obu języków.
- `generate` i `tool/`: deepcopy typów API komórek; `tool/` to osobny moduł Go poza `go.work`
  z `controller-gen` jako dyrektywą `tool`, w tej samej wersji co w `tool/` operatora aury.

## Katalog

Katalog trzyma typy usług aury. Wpis to jedna wersja typu:
`Entry{type, version, publisher, descriptor_set}`.

- `type` to pełna nazwa usługi produktu, np. `xboards.echo.v1.Echo` (FW-76, FW-77).
- `version` idzie od 1 dla każdego typu. Nowa publikacja dodaje następną wersję, a starsze
  zostają.
- `descriptor_set` to wpis z kitu: zakodowany `FileDescriptorSet` produktu z importami
  i komentarzami (`aura-kit`, `CATALOG_ENTRY`). Z niego `x` czyta typ i akcje.

`MsgPublishRequest` publikuje wpis; nazwa Amino to `aura/catalog/MsgPublish` (FW-68). Publikować może
tylko adres `publisher` z parametrów modułu (D6); wpis zapisuje go w postaci kanonicznej.
Wydawcę zmienia `MsgUpdateParamsRequest` (Amino `aura/catalog/MsgUpdateParams`), który podpisuje zarząd
łańcucha: konto modułu gov, jak w modułach Akasha. Przy publikacji łańcuch sprawdza
(`CheckEntry` w Go):

- typ według reguł wpisu usługi z `mirrorboards-chain-sdk` (`services.IsType`, w Rust
  `catalog::is_type`);
- długość wpisu, najwyżej 256 KiB (`MaxDescriptorSetBytes`, Rust
  `catalog::MAX_DESCRIPTOR_SET_BYTES`, wektory `testdata/catalog/vectors.json`);
- czy wpis jest `FileDescriptorSet`, którego pliki z importami tworzą spójny zbiór
  (`protodesc`);
- czy zbiór ma usługę o nazwie typu.

Przypadki wpisów, przyjętych i odrzuconych, z odpowiedzią łańcucha są w
`testdata/catalog/vectors.json` (FW-71); zapisuje je test Go (`-update`), a Rust sprawdza na nich
stałe i regułę typu.

Pełny wspólny test wejścia do katalogu (FW-42) jest w kicie (`aura-kit`, `conformance`) i ma
jedną implementację. Zanim do katalogu dojdą obcy wydawcy, łańcuch musi go uruchamiać.

Zapytania: `Latest` (najnowsza wersja typu), `Entry` (wskazana wersja), `Entries` (wszystkie
wpisy rosnąco po typie i wersji, najwyżej 10 na stronę, `MaxEntriesPerPage`, bez liczenia
wszystkich: `count_total` jest odrzucane) i `Params` (FW-74).

### Przypięcie polityki

Usługa przypina sobie politykę akcji (FW-282) wiadomością `MsgPinPolicyRequest` (Amino
`aura/catalog/MsgPinPolicy`). Podpisuje ją klucz tożsamości usługi na Mirrorboards, a wysłać
może każde konto aury:

- `content` to bajty `PinContent{aura_chain_id, mirrorboards_chain_id, service, policy,
  sequence, expires_at, admin}`; `policy` = 0 odpina usługę, `expires_at` to sekundy od epoki
  Unix (zwykła liczba: zagnieżdżony `Timestamp` przenosiłby nieznane pola przez sprawdzenie
  kanonicznych bajtów), `admin` to kanoniczny adres konta aury, które rządzi polityką, pusty przy
  odpięciu (FW-282);
- `signature` to 64 bajty `r ‖ s` secp256k1 nad SHA-256(`aura/catalog/pin/v2` ‖ `content`)
  (`SignBytes`, `VerifySignature` z `PinDomain`): 0 < r < N, 0 < s ≤ N/2. Domena nie jest
  przedrostkiem innej domeny podpisu ani SignDoc;
- `identity`, `identity_height` i `proof` to bajty tożsamości usługi z dowodem ICS23
  (`ics23:iavl`, `ics23:simple`) z wysokości H: dowód z H sprawdza korzeń z nagłówka H+1
  przypiętego klienta mirrorlink. Nagłówek H+1 to najnowszy albo starszy, którego czas jest
  najwyżej `RootWindow` (30 s) przed czasem najnowszego (FW-282); inny stan to odmowa 10
  (`ErrStaleIdentityProof`), po której narzędzie dowodzi jeszcze raz. Przy tym samym łańcuchu
  Mirrorboards H nie może być niższe niż `min_identity_height` zapisanego przypięcia, czyli
  najnowszy stan w chwili jego przyjęcia (nie wysokość wybrana przez wysyłającego): okno nie
  pozwala staremu kluczowi zastąpić przypięcia nowszym kluczem. Ani najnowszy, ani wybrany
  korzeń nie może być starszy od bloku o więcej niż parametr katalogu
  `root_max_age_seconds` (domyślnie 600 s, `DefaultRootMaxAgeSeconds`): po rotacji klucza stary
  klucz podpisuje najwyżej tak długo.

Łańcuch sprawdza po kolei: kształt (`ValidateBasic`: treść do 1 KiB, tożsamość do
`MaxIdentityBytes`, dwie operacje dowodu: typ do 16 bajtów, klucz do 64, dane do 16 KiB), gaz (`GasOf`: stała i opłata za bajt,
przed dowodem i podpisem), dowód, tożsamość (numer usługi, klucz 33 bajty, właściciel ≠ 0, więc
tożsamość najwyższego poziomu nie przypina), podpis, kanoniczne bajty treści, zgodność treści
(łańcuchy, usługa, licznik równy zapisanemu, `blok ≤ expires_at ≤ blok + 1 h`) i właściciela
polityki, który musi być właścicielem tożsamości usługi, i admina polityki, który musi być
dokładnie adminem z głowy w bloku (`ErrPolicyAdmin`, kod 16). Zapisuje `Pin{policy, sequence,
mirrorboards_chain_id, client_id, key, min_identity_height}` pod `0x04 ‖ usługa` (BE) w magazynie `catalog` z licznikiem
o jeden większym, więc każdy podpis przechodzi raz, i emituje `EventPolicyPinned`.

Rust czyta przypięcie z dowodem przez `catalog::pin_key` i `catalog::decode_pin`. Przypięcie
wiąże klucz i klienta: czytelnik przyjmuje je tylko z kluczem równym najnowszemu kluczowi
tożsamości usługi i z klientem i chain-id równymi przypięciu mirrorlink. Zapytanie `Pin` zwraca przypięcie usługi (puste, gdy go nie ma).

Wektory podpisu z przypadkami odrzuconymi są w `testdata/catalog/pin.json` (`go test -run
TestPinVectors ./aura/catalog/v1 -update-pin`); Rust sprawdza na nich klucz przypięcia i
dekodowanie. Limit gazu transakcji przypięcia w narzędziu to `PinMaxGas` z zapasem
`PinGasAdjustment` (`gas.go`); sprawdza go test gazu w aura-node.

### Wiązanie z najmem albo z miejscem

Usługa mówi, gdzie działa (FW-316, FW-326), wiadomością `MsgBindServiceRequest` (Amino
`aura/catalog/MsgBindService`). Podpis, dowód tożsamości, licznik, termin i gaz idą tą samą ścieżką
co przy przypięciu (`signed.go`), z własną domeną `aura/catalog/binding/v2` i własnym licznikiem.
`content` to bajty `BindingContent` z łańcuchami, usługą, licznikiem, terminem i jedną z trzech
postaci (`CheckBinding`):

- **najem**: `lease` w jedynej formie `owner/dseq/gseq/oseq/provider` (`attestation.ParseLease`), tej
  samej co w `AURA_CELL_LEASE`, i `manifest_service`, nazwa usługi w manifeście najmu;
- **miejsce wspólnej usługi u providera, poza najmem**: `place` w jedynej formie `provider/nazwa`
  (`ParsePlace`), `address`, czyli `host:port` w jedynym zapisie (`address.ParseEndpoint`), i najwyżej
  jeden `sealing_key`, klucz X25519, którym pieczętuje się dla tej usługi (`CheckSealingKey`);
- **odwołanie**: żadnego z tych pól.

Obie pierwsze mają `guard_config_hash`, skrót jawnej konfiguracji strażnika (FW-306), a pola jednej
postaci nie występują z polami drugiej. Wiązanie wnosi właściciel najmu albo provider miejsca
z treści (`At.Account`, `ErrBindingAccount`, kod 17), więc cudza transakcja nie wyprzedzi tej, która
razem z wiązaniem zakłada najem; odwołanie wnosi dowolne konto. Każdą z tych treści, tak jak przypięcie
i zapis zasobu, wnosi tylko konto `sender`, które treść wymienia, i tylko gdy to konto podpisało
transakcję: łańcuch odrzuca treść z innego konta i treść bez `sender` (`ErrMismatch`), a wiadomość, której
podpisujący transakcji nie podpisał, np. udzielającego grantu w `MsgExec` albo wykonaną przez propozycję
(`ErrNotTxSigner`, kod 18).

Katalog nie zna rynku ani providerów: nie sprawdza, czy najem jest aktywny i czy pod adresem miejsca
coś odpowiada. Robi to każdy, kto czyta wiązanie. Łańcuch zapisuje `Binding` pod `0x05 ‖ usługa`
(BE), emituje `EventServiceBound`, a zapytanie `Binding` zwraca wpis (pusty, gdy go nie ma).
`Bindings` daje wszystkie wiązania rosnąco po numerze usługi, z odwołanymi, najwyżej 100 na stronę
(`MaxBindingsPerPage`), bez liczenia wszystkich: `count_total` jest odrzucane. Czyta je nadawca
sekretów (FW-316).

Czy usługa naprawdę działa, mówi moduł Rust `serving`: z dowodzonych odczytów jednej wysokości (cecha
`Proofs`) łączy wiązanie, stan najmu i środki na koncie depozytu. Samo wiązanie nie wystarcza, bo
zostaje na łańcuchu po końcu najmu. Powód, dla którego usługa nie działa, to `Idle`, a nieudany odczyt
to błąd, nigdy „nie działa”. Pytają o to dzwoniący i strażnik, gdy dzwoni usługa.

W Rust wiąże i czyta moduł `binding`. `binding::proven` sprawdza dowód wpisu albo jego braku,
a `Binding::serving(chain, key)` daje cel (`Target`, z `At::Lease` albo `At::Place`) dopiero wtedy,
gdy łańcuch Mirrorboards i klucz są tymi, które wołający widzi na najnowszym zaufanym stanie. Wynik,
`Serving`, nie ma innego konstruktora, więc adres usługi, najem i skrót konfiguracji nie wezmą się
z niesprawdzonej odpowiedzi. Wektory podpisu i dowodów są w `testdata/catalog/binding.json` (`go test
./aura/catalog/v1 -run TestBindingVectors -args -update-binding`).

### Rejestr zasobów

Moduł `resource` trzyma wpisy zasobów wspólnych usług (FW-326): czyj jest zasób, jakiego typu,
u której usługi, w jakim jest stanie i jaki ma opis. Wpis zakłada i zmienia `MsgWriteRequest`,
podpisany kluczem tożsamości właściciela, najwyższego poziomu, w domenie `aura/resource/write/v1`.
Sprawdzenia są te same co przy przypięciu i wiązaniu, z tymi samymi kodami odmów.

- `content` to bajty `WriteContent`: cały wynikowy wpis, numer zasobu (0 zakłada nowy), licznik
  i termin. Licznik jest jeden dla wszystkich zapisów właściciela, więc także założenie, które nie
  zna jeszcze numeru, przechodzi raz.
- Płatnik, typ i usługa nie zmieniają się nigdy. Nowy opis ma następną wersję i inny skrót,
  a zmienia się tylko w zasobie, który po zapisie jest otwarty.
- Zamknięcie podaje `delete_from`, czas w sekundach, od którego usługa kasuje dane; wcześniejszy niż
  blok staje się czasem bloku. Do tej chwili zasób można otworzyć z powrotem, od niej wpis jest
  ostateczny (`ErrDeleted`). Wyjątek to ten sam wpis udowodniony nowym klientem mirrorlink albo
  łańcuchem Mirrorboards: bez niego po wymianie klienta nikt nie przyjąłby wpisu i dane leżałyby
  na zawsze.
- Właściciel ma najwyżej `max_per_owner` zasobów, razem z zamkniętymi; przy 0
  odpadają tylko nowe, a te, które już są, właściciel dalej zmienia.

Numer zasobu nie wraca do obiegu, a wpisów łańcuch nie usuwa. Wpis leży pod `0x03 ‖ numer` (BE),
a licznik i liczba zasobów właściciela pod `0x04 ‖ numer tożsamości`. W Rust pisze i czyta moduł
`resource`: `Resource::life` mówi z czasu nagłówka, który dowiódł wpisu, czy zasób jest otwarty,
zamknięty czy do skasowania, i odmawia wpisu z innego łańcucha Mirrorboards albo klienta. Lista
z węzła jest pełna, gdy ma tyle wpisów, ile mówi udowodnione `Owner.created`. Wektory są w
`testdata/resource/vectors.json` (`go test ./aura/resource/v1 -args -update-resource`).

Klient węzła w Rust: `chain::Chain` nad dowolnym transportem connectrpc, w kształcie `Chain`
z `mirrorboards-chain-sdk`. Katalogu i konta nie czyta bez dowodu (FW-296): `proven(store, key,
height)` daje wpis magazynu z dowodem ICS-23, a sprawdza go AppHash nagłówka `height + 1`, któremu
ufa lekki klient. `catalog::latest_key(type)` i `catalog::proven_latest` dają najnowszą wersję
typu (`None` z dowodem braku), `catalog::entry_key(type, version)` i `catalog::proven_entry` wpis
tej wersji (typ i wersja wpisu muszą być tymi z klucza), a `account::key(address)`
i `account::proven` numer i sekwencję konta (`BaseAccount` pod kluczem swojego adresu; konto
modułu, inny adres albo bajty, które się nie dekodują, to błąd; `None` z dowodem braku). Wektory
z przypadkami odrzuconymi są w `testdata/catalog/proofs.json` (`go test ./aura/catalog/v1 -run
TestProofVectors -args -update-proofs`) i `testdata/light/account.json` (`go test ./aura/light
-run TestAccountVectors -update`); `CATALOG_MESSAGE_LIMIT` mieści dowód największego wpisu
z wektorów. `mirrorboards_root()` czyta kopię nagłówków Mirrorboards: korzeń
najnowszego nagłówka przypiętego klienta razem z przypięciem (klient, chain-id, limit wieku)
z jednej odpowiedzi, czyli z tego samego stanu aury; `mirrorboards_root_at(height)` czyta to samo
w stanie aury na wysokości `height` (nagłówek gRPC `x-cosmos-block-height`, `HEIGHT_HEADER`)
i odrzuca odpowiedź, której nagłówek nie mówi, że pochodzi z tego stanu. `pin(service)` czyta przypięcie usługi
(`None` przy liczniku 0), `policy_head(id)` głowę polityki (`None` przy `NotFound`),
`policy(id)` cały wpis z jednej odpowiedzi `Query/Policy`, czyli z jednego stanu: głowę, bajty
bieżącej wersji i oczekującą ofertę admina (`StoredPolicy`); bajty bez skrótu z głowy to
odpowiedź nie do przeczytania, a `chain_id()` chain-id, który węzeł podaje o sobie. `latest_stored(store, key)` czyta wpis
magazynu aury na najnowszej wysokości razem z nią (bez dowodu). Droga przypięcia jest tu cała,
żeby `x service pin` i test strażnika przypinały tak samo: `catalog::pin_content` koduje treść
z licznikiem zapisanego przypięcia (0 bez niego; łańcuch zapisuje następne z licznikiem o jeden
wyższym), `catalog::sign_pin` ją podpisuje,
`service_proof(mirrorboards, service, key)` to jedna próba dowodu tożsamości usługi ze stanu
tuż pod nagłówkiem korzenia mirrorlink, który był najnowszy w stanie aury H − 1, gdzie H to
najnowsza wysokość węzła aury (`None`, gdy ten stan Mirrorboards nie ma jeszcze tożsamości
z kluczem `key`: wołający próbuje znowu po chwili; węzeł bez stanu pod najnowszym, korzeń na
wysokości 0 albo wpis innej tożsamości to `ServiceProofError`). Wysokość jest wybrana tak, żeby
korzeń był widoczny w stanie symulacji: zaraz po zapisie bloku H zapytania widzą już H, a
symulacja i CheckTx jeszcze H − 1, więc korzeń najnowszy w H byłby dla nich „ponad najnowszym”;
korzeń z H − 1 jest w nich najnowszy albo starszy, w oknie 30 s (FW-282). Odmowa dowodu
w symulacji to wtedy prawdziwy błąd, nie wyścig. Dalej `catalog::pin_message` buduje z treści, podpisu
i dowodu `MsgPinPolicyRequest`. Symulacja, wysłanie i blok
idą przez `Transactions` z `mirrorboards-chain-sdk`; adres konta aury to `account::of_key`
(przedrostek `akash`). Limit gazu przypięcia w narzędziu (`catalog::pin_gas_limit`) i kody
odmów, po których narzędzie dowodzi jeszcze raz albo mówi, co jest przypięte, są w wektorach
`testdata/catalog/pin.json`. Testy: `tests/chain.rs` z atrapami usług zapytań i węzła na serwerze Korei
i `tests/localnet.rs` na świeżym localnecie (echo w katalogu z bajtami wpisu z kitu, z dowodem
względem nagłówka lekkiego klienta):

```
axmx localnet up
cargo test -p aura-chain-sdk --test localnet -- --ignored
axmx localnet down
```

Port: gRPC aury 9190 albo szósty port jednego zakresu `AXMX_E2E_PORTS` (szesnaście portów).

## Mirrorlink

Kopia nagłówków Mirrorboards w aurze (FW-11): moduł `mirrorlink` w `aura-node-modules` przypina
klienta IBC 07-tendermint Mirrorboards i oddaje korzenie stanu z jego nagłówków, względem
których strażnik sprawdza dowody wpisów tożsamości (`mirrorboards-chain-sdk`, `proof`).

- `Params`: `client_id`, `chain_id`, `trusted` (zaufany stan zgody na wysokości: czas
  w nanosekundach, AppHash, skrót walidatorów następnego bloku) i `max_age_seconds`. Zmienia je
  `MsgUpdateParamsRequest` (Amino `aura/mirrorlink/MsgUpdateParams`) od zarządu łańcucha.
- `Root`: wysokość nagłówka, jego czas i AppHash. Dowód z zapytania na wysokości H sprawdza się
  korzeniem nagłówka H+1.
- Zapytania: `Latest` (najnowszy nagłówek klienta), `Root` (nagłówek na wysokości) i `Params`;
  korzeń starszy niż limit wieku względem czasu bloku aury jest odrzucany (`ErrStale`).
- `CurrentRoot` (KP3): rekord bieżącego korzenia w magazynie `mirrorlink` pod kluczem `0x02`
  (`CurrentRootKey`, Rust `mirrorlink::current_root_key`): klient, chain-id, limit wieku
  i najnowszy korzeń aktywnego klienta, bez limitu wieku po stronie aury. EndBlocker zapisuje go
  tylko przy zmianie i usuwa, gdy klient nie jest aktywny. Czytelnik (strażnik) bierze nagłówek
  aury L z CometBFT RPC `/commit` (Rust `header::parse_commit`, najwyżej 1 MiB) i sprawdza rekord
  z zapytania na wysokości L−1 jego AppHashem (`mirrorlink::current_root`); rekord mówi tylko,
  że klient był aktywny w bloku L−1, więc limit wieku stosuje sam, do czasu nagłówka aury
  i nagłówka Mirrorboards.
- Wektory: `testdata/mirrorlink/proofs.json` (prawdziwe dowody rekordu, także odrzucane)
  i `testdata/mirrorlink/readers.json` (stany aury dla testów czytelników, z korzeniem wektorów
  tożsamości `mirrorboards-chain-sdk`); zapisują je `go test -run TestProofVectors -update`
  i `go test -run TestReaderStates -update-readers` w `aura/mirrorlink/v1`.
- Parametry klienta Mirrorboards (E5) są stałymi w `aura/mirrorlink/v1/client.go`: typ
  07-tendermint, zaufanie 1/3, okres zaufania 14 d, odblokowanie 21 d, dryf zegara 20 s,
  domyślny limit wieku 60 s. Moduł zakłada z przypięcia klienta z tymi parametrami i tylko
  takiego czyta.
- Gaz transakcji `aura-mirrorlink` jest w `aura/mirrorlink/v1/gas.go`: zapas symulacji 1,5,
  domyślny limit jednej transakcji 4 mln, domyślny odstęp updatera 5 s i budżet aktualizacji
  1 mld gazu na godzinę; wartości sprawdza test gazu w `aura-node`.

## Klasy

Klasa najmu to granica zasobów jednej komórki (FW-240…FW-243). Lista jest zamknięta: rozmiary
z AF-Q202, dysk i klasy GPU z AF-Q217, w jednej tabeli w każdym języku (`aura/class/table.go`,
`class.rs`).

- Rodziny CPU `s`, `c`, `g`, `m`: nazwa `<rodzina>-<vCPU>vcpu-<pamięć>`, pamięć 1, 2, 4 i 8 GiB
  na vCPU, CPU współdzielony tylko w `s`; dysk tymczasowy 2 GiB na vCPU, najmniej 1 GiB.
- Klasy GPU: nazwa `gpu-<model>x<karty>-<pamięć kart>`, rodzina `gpu-<model>`; modele `l4`
  i `h100`, 1, 2, 4 albo 8 kart, a vCPU, pamięć i dysk na kartę zależą od modelu.
- Jednostki w nazwach są binarne: `256mb` to 256 MiB, `4gb` to 4 GiB.

`Parse` (Rust `class::parse`) zwraca klasę o nazwie z listy, a każdą inną nazwę odrzuca.
`Match` (Rust `class::matching`) zwraca klasę, której zasoby są dokładnie zasobami najmu (vCPU,
pamięć, dysk tymczasowy, model i liczba kart GPU); żadne dwie klasy nie mają tych samych
zasobów, a zasoby spoza klas nie są żadną klasą.
`Smallest` to klasa, w której budzi się komórka rodziny, a `Within` mówi, czy klasa mieści się
w granicy: ta sama rodzina, nie więcej zasobów. `Class.Pool` to pula węzłów klasy (FW-239):
klasy GPU w puli `jobs`, pozostałe w puli `agents`; tylko w Go, bo pule zna tylko operator
aury w klastrze providera. Wektory `testdata/class/vectors.json` zapisuje
Go (`go test ./aura/class -update`).

`aura/class/akash` (tylko Go) przekłada jednostkę zasobów grupy Akash na klasę. Provider licytuje
grupę i stawia jej usługę tylko wtedy, gdy każda jednostka to jedna replika o zasobach dokładnie
jednej klasy: CPU, pamięć, jeden wolumen tymczasowy klasy domyślnej, a w klasie GPU karty
z jednym atrybutem `vendor/nvidia/model/<model>`, bez pamięci i interfejsu karty. `ResourcesOf` daje
odwrotnie zasoby, które opisują klasę.

## Zlecenie najmu

`manifest` (tylko Rust) składa zlecenie najmu jednej komórki poufnej: grupę, którą licytują
providerzy (`group`), i manifest wybranego providera (`Service::manifest`) ze skrótem, który stoi we
wdrożeniu na łańcuchu. Kształt jest jeden: usługa `service` w grupie `aura`, jedna replika klasy bez
kart, jeden port HTTP, bez poleceń, wolumenów, własnych hostów i danych do rejestru. Czego
manifest nie przeniósłby bez zmiany znaczenia (np. `$` w wartości zmiennej, które rozwija
Kubernetes), tego odmawia, zanim osoba zablokuje pieniądze.

Skrót to SHA-256 z JSON-a biblioteki Akasha (`manifest.Version`), więc liczy się każdy bajt. Wektory
`testdata/manifest/vectors.json` zapisuje test Go z prawdziwych typów Akasha
(`go test ./aura/class/akash -update`), który sprawdza też, że Akash przyjmuje manifest do tej grupy,
i granice (cena, nazwy zmiennych i atrybutów) funkcjami, którymi odmawia łańcuch i provider.

## Token do providera

`provider_token` (tylko Rust) podpisuje kluczem konta token, którym najemca wysyła manifest i czyta
stan usługi (FW-317): jeden provider, jedno wdrożenie, `send-manifest` i `status`, godzina ważności
liczona od minuty przed „teraz”. Wektory `testdata/provider/token.json` zapisuje test Go z typów
Akasha (`go test ./aura/provider/client -update`) i sprawdza na nich uprawnienia funkcjami providera.

## Rynek najmów

`market` (tylko Rust) czyta z dowodem względem zaufanego nagłówka (FW-296) to, na czym stoi
wdrożenie: wdrożenie ze skrótem manifestu, najem z ceną, otwarte konto z depozytem, adres i
certyfikat providera, atrybuty, które poświadczył audytor instalacji (FW-319), oraz grupę wdrożenia
z jej stanem i atrybutami, których wymaga od providera (`proven_group`, np. `tee/type`). Grupa mówi,
co najemca zamówił, a nie co stoi: jest warunkiem obok raportu komórki, nie zamiast niego. Obok każdej
funkcji `proven_*` jest klucz wpisu w magazynie modułu Akasha. Wpis pod kluczem innego albo
niejednoznaczny to odmowa. Łańcuch rozlicza najem dopiero przy transakcji, która go dotyczy, więc
trwający najem i otwarte konto nie znaczą, że usługa jest opłacona: mówi to `Escrow::pays_at`.
Wektory `testdata/market/vectors.json` zapisuje test Go (`go test ./aura/market -update`), a test
węzła aury (`app/market_vectors_test.go`) czyta te same wpisy prawdziwymi keeperami, więc zmiana
modułów Akasha, która przenosi wpis, zatrzymuje się tam.

## Polityka akcji

Polityka akcji (`aura.policy.v1.ActionPolicy`, FW-249…FW-262) mówi, kto wchodzi do usługi, która
ją wskazuje. Reguła ma skutek (zgoda albo zakaz), dokładnie jeden rodzaj podmiotu (tożsamości,
przestrzenie, uczestnicy w rolach albo każdy) i czynności (`wake`, `call` wszystkich albo
wybranych akcji, `subscribe` wszystkich albo wybranych zdarzeń). Reguły nie mają warunków.

- `Policy::decode` czyta bajty w granicach z komentarzy proto: najwyżej 64 KiB, niezerowe
  numer polityki, właściciel i wersja, 1–64 reguły, 1–256 wpisów w liście bez zera i bez
  powtórzeń, nazwy metod (`/pakiet.Usługa/Metoda`) i zdarzeń (`pakiet.Zdarzenie`) do 256 bajtów,
  role w składni z FW-277 bez `anyone`, co najmniej jedna czynność. Przyjmuje tylko kodowanie
  kanoniczne (te same bajty po ponownym zakodowaniu), a pole nieznane formatowi `v1` czyni
  politykę nieczytelną. Kod błędu (`PolicyError::code`) jest wspólny z wektorami i z Go, poza
  `memory` (granica pamięci dekodera Rust).
- `Policies::decode` czyta wszystkie polityki usługi naraz; nieczytelna jedna czyni nieczytelnym
  cały zbiór, a nieczytelny zbiór to odmowa (FW-256).
- `Caller` to tożsamość najwyższego poziomu albo członek przestrzeni właściciela, z rolami
  w składni z FW-277 i rodzajem: klient albo działająca usługa. Zgoda dla przestrzeni obejmuje
  tylko klientów, zakaz obu. `Act` przyjmuje tylko nazwy metod i zdarzeń z FW-277.
- `decide`: zakaz zawsze wygrywa, bez pasującej zgody odmowa, bez polityk odmowa; kolejność reguł
  i podział na polityki nie mają znaczenia. Obudzenie wymaga zgody na `wake` i na wołaną akcję
  naraz (FW-247). Przestrzeń dzwoniącego to jego właściciel albo, dla tożsamości najwyższego
  poziomu, on sam; dopasowanie idzie tylko po numerach (FW-258).
- `explain` daje pasujące reguły każdej czynności (dla `x policy explain`); dzwoniącemu odmowa
  ich nie zdradza.
- Role dzwoniącego to `Roles::Complete` (pełny zbiór ról w obiektach usługi) albo
  `Roles::Unknown`: strażnik do KP6 ich nie zna i ocenia dolnym oszacowaniem, zgodą tylko taką,
  jaka byłaby przy każdym zbiorze ról. Zgoda dla roli nie obejmuje wtedy nikogo, a zakaz dla roli
  każdego; `explain` mówi to w `roles_unknown`. Niepełna lista ról (np. lista budzenia bramy) to
  nie `Complete`.
- Przypięcie wersji (KP3) idzie po wpisie polityki z łańcucha ze sprawdzonym dowodem: numer,
  właściciel, wersja i skrót bajtów; wersja się nie cofa, a nowsza nieczytelna to odmowa.
  Brama bez ról dzwoniącego (KP6) daje zgodę na obudzenie jako górne oszacowanie; zakaz dla roli
  działa wtedy u strażnika. Oba wymagania opisuje dokumentacja kratki.

Wektory kształtu i decyzji są w `testdata/policy/vectors.json`; plik piszą przypadki testu
`vectors`, a test pilnuje, że plik się z nimi zgadza. Polityka w JSON proto ma przy sobie swoje
bajty kanoniczne, zapisane w teście ręcznie, więc koder każdej implementacji musi dać dokładnie
je. Zapis pliku:

```
AURA_POLICY_UPDATE_VECTORS=1 cargo test --offline -p aura-policy --test vectors the_vectors_file
```

Testy kratki: wektory; mały świat, w którym każda reguła i każda para reguł z węższego zbioru
daje decyzję oceny wzorcowej; własności na losowych politykach; losowe i zmutowane bajty dla
dekodera, który przyjmuje tylko kodowanie kanoniczne i mieści się w czasie. `aura-policy-cedar-diff` przekłada reguły testu jeden do jednego na
zasady Cedara bez warunków i porównuje decyzje na wektorach i losowych politykach; przestrzeń
dzwoniącego i rozbicie obudzenia liczy z faktów testu, nie z silnika. Przy rolach nieznanych
ocena wzorcowa i Cedar wyliczają każdy zbiór ról wymienionych w politykach. Jego test grafu sprawdza,
że od `cedar-policy` zależą tylko jego testy.

### Moduł polityk na łańcuchu

Moduł `policy` aury (`aura.policy.v1`: `tx.proto`, `query.proto`, `genesis.proto`, `events.proto`,
`head.proto`; Rust ma typy `head.proto`, `query.proto` i `tx.proto`, a `policy.proto` daje
`aura-policy`) trzyma wpisy polityk: głowę `PolicyHead{admin, owner, version, hash}` i bajty
bieżącej wersji. Wpis zakłada dowolne konto aury i zostaje jego adminem; zapisuje admin z oczekiwaną
wersją, a wpis przechodzi na inne konto, gdy admin go zaoferuje, a konto przyjmie z oczekiwaną
wersją (`MsgAcceptPolicyAdmin.expected_version`: zapis starego admina po ofercie kończy
przyjęcie konfliktem wersji, więc konto nie przejmuje treści, której nie widziało); `owner` jest
deklaracją (FW-281). `hash` to SHA-256 zapisanych bajtów (`ContentHash`).
Kontrakt magazynu dla strażnika (FW-71): magazyn `policy`, głowy pod przedrostkiem 1 i treści
(dokładnie zapisane bajty) pod przedrostkiem 2, oba z kluczem `id` u64 BE (`HeadKey`,
`ContentKey`, `policy::head_key`, `policy::content_key`), z wektorami `testdata/policy/keys.json`,
które pisze

```
go test -run TestKeyVectors -update-keys ./aura/policy/v1
```

Prawdziwe dowody tego, co strażnik czyta przy bramce polityki (przypięcie w `catalog`, głowa
i treść w `policy`, także odrzucane przeróbki, i rozmiar dowodu treści największej polityki: dowód
niesie wartość drugi raz) są w `testdata/policy/proofs.json`; Go i Rust sprawdzają je swoim
weryfikatorem. Zapis:

```
go test ./aura/policy/v1 -run TestProofVectors -args -update-proofs
```

Kody błędów modułu mają codespace `policy` (`errors.go`); konflikt wersji ma kod gRPC `Aborted`
(warto ponowić z nową wersją), a ostatnia wersja i zmiana poza localnetem `FailedPrecondition`.
Rust ma te kody, po których narzędzie mówi, co się stało (`policy::NOT_ADMIN`,
`VERSION_CONFLICT`, `TOO_MANY_POLICIES`, `LAST_VERSION`, `NOT_OFFERED`), wiadomości modułu
(`policy::create_message`, `write_message`, `offer_message`, `accept_message`) i limit gazu
transakcji modułu w narzędziu (`policy::gas_limit`: ⌈gaz symulacji × 1,5⌉, najwyżej
`policy::MAX_GAS` = 5 mln, w którym e2e `x` zapisuje politykę ponad 64 000 bajtów).
Transakcji modułu CLI węzła (`akash tx policy`) nie ma: wpisy zakłada i zmienia `x policy`
(KP4); zapytania (`akash query policy`) zostają do diagnostyki. Adres konta aury w zapisie
`account::of_key` sprawdza `account::is_address`.

## Rozmowa wdrożenia

`aura.deploy.v1` to rozmowa providera Pulumi (`aura-pulumi`) z `x` przez gniazdo jednego przebiegu
`x deploy`. Ramka to 4 bajty długości (big-endian) i `Request` albo `Response`; pierwsza ramka
połączenia to `Hello` z tokenem przebiegu. Provider nie ma kluczy ani adresów węzłów: pyta o stan
zasobu (`Read`), zgłasza w podglądzie założenia i zmiany (`Propose`), a po zgodzie osoby prosi o ich
wykonanie (`Apply`) i o usunięcia (`Delete`). Rozmowa nie jest częścią łańcucha i nie ma usługi connectrpc.

## Opłata

Opłata transakcji aury z ceny gazu, tak jak liczy ją ante węzła
(`checkTxFeeWithValidatorMinGasPrices` w `x/auth/ante/validator_tx_fee.go` forka Cosmos SDK
Akasha): `gp.Amount.Mul(LegacyNewDec(int64(gas))).Ceil().RoundInt()`. `fee::price` (tylko Rust;
opłatę wycenia `x`) bierze cenę gazu jako `LegacyDec` w jednostkach atto (10⁻¹⁸, jak na drucie
`DecCoin.amount`) i limit gazu, a zwraca ⌈cena × gaz / 10¹⁸⌉, liczone dokładnie na 192 bitach.
`None` dostaje gaz ponad `i64::MAX` (węzeł zamienia gaz na `int64`) i opłata ponad `u128`.

Wektory `testdata/fee/vectors.json` (liczby jako napisy dziesiętne, `null` to brak opłaty)
sprawdza pakiet Go `aura/fee`: liczy każdy przypadek z `cosmossdk.io/math` tak jak ante,
a przypadki z gazem ponad `int64` pomija, bo odrzuca je tylko Rust.

## Grant opłat

Instalacje Mirrorboards płacą opłaty transakcji aury z grantu opłat (moduł `feegrant` Cosmos SDK,
`cosmos.feegrant.v1beta1`). Skarbiec podpisuje `MsgGrantAllowance` tylko w jednym kształcie
(`grant`, tylko Rust):

- `Any` z `AllowedMsgAllowance`, której `allowed_messages` to dokładnie `grant::MESSAGES`, w tej
  kolejności: `MsgPinPolicyRequest` katalogu, `MsgCreatePolicyRequest`,
  `MsgWritePolicyRequest`, `MsgOfferPolicyAdminRequest`, `MsgAcceptPolicyAdminRequest` modułu
  polityk, `MsgBindServiceRequest` katalogu, `MsgWriteRequest` zasobów (zapisy zasobów płaci
  operator aury, jak usługi) oraz `MsgCreateDeployment`, `MsgUpdateDeployment`,
  `MsgCloseDeployment`, `MsgAccountDeposit` i `MsgCreateLease` Akasha;
- w niej `Any` z `PeriodicAllowance`: `basic.spend_limit` jedna moneta bez `expiration`, okres
  w pełnych sekundach od `LEAST_PERIOD_SECONDS` (godzina) do `MOST_PERIOD_SECONDS` (30 dni),
  `period_spend_limit` jedna moneta tej samej nazwy, bez `period_can_spend` i z `period_reset`
  równym czasowi zerowemu Go (`grant::PERIOD_RESET_SECONDS`, 0001-01-01T00:00:00Z); stan okresu
  ustawia łańcuch przy pierwszej opłacie z grantu. Cosmos koduje `period_reset` zawsze, więc
  węzeł oddaje transakcję grantu z tym polem: grant bez niego miałby po `GetTx` inny skrót;
- nazwa monety według reguły Cosmos SDK (litera, potem 2–127 znaków `[A-Za-z0-9/:._-]`), kwoty
  od 1 do `u128::MAX`, limit całkowity nie mniejszy niż limit okresu.

`grant::allowance` buduje grant z `Allowance{denom, spend_limit, period_seconds, period_limit}`,
a `grant::read` czyta go ściśle na każdym poziomie: bez nieznanych pól i z bajtami każdego
poziomu równymi ich ponownemu zakodowaniu (bez pól w innej kolejności, powtórzonych albo jawnie
domyślnych), więc `allowance(read(x))` daje te same bajty. Oba odmawiają tego samego, każdy powód
osobnym wariantem `GrantError`. `grant::grant_message` i `grant::revoke_message` budują
`MsgGrantAllowance` i `MsgRevokeAllowance`; adresów nie sprawdzają (sprawdza je skarbiec).

Wektory `testdata/grant/vectors.json` pisze niezależny generator z własnym kodowaniem protobuf
(z katalogu repozytorium):

```
python3 -B testdata/gen/grant.py           # zapisuje wektory
python3 -B testdata/gen/grant.py --check   # błąd, gdy plik się różni
```

## Komórki

`aura/cell/v1alpha1` (tylko Go) to API komórek najmów: zasób `Cell` w grupie
`aura.mirrorboards.io`, który provider zakłada dla usługi najmu, a operator aury przyjmuje i stawia
z niego pod na węzłach puli klasy (`Class.Pool`). Komórka ma klasę, znacznik poufności i szablon
poda; stan to warunki `Admitted` i `PodReady`, nazwa i adres poda. Typy zależą tylko od
`k8s.io/api` i `k8s.io/apimachinery`. CRD i rolę z nich generuje operator.

Raport komórki (`report_data`, FW-279, FW-304) ma trzy domeny: `nonce`, `tls` i `secrets`. Liczą je
Go (`aura/attestation`) i Rust (`cell::report_data`, którym liczy je też aura-cell), oba na tych
samych wektorach `aura/attestation/testdata/report-data.json` z niezależnego generatora
`testdata/gen/report_data.py`. `cell::quote` w Rust sprawdza raport: `dev` tylko dla najmu z TEE
na łańcuchu localnetu, `none` tylko dla najmu bez TEE, SNP i TDX odmawia.

Host, pod którym wejście providera wystawia usługę najmu, wynika z najmu i nazwy usługi: Go
(`aura/ingress`) liczy go dla providera, Rust (`cell::ingress`) dla dzwoniącego, który ma najem
z wiązania. Domenę i port wejścia provider ogłasza w atrybutach `aura-ingress/domain`
i `aura-ingress/port`, a audytor je poświadcza. Host usługi na miejscu to dokładnie nazwa miejsca pod
tą domeną (`Domain.PlaceHost`, `Ingress::place_host`): host w niej ma każdy najemca providera, więc
sama domena nie wystarcza. Nazwa miejsca ma najwyżej 51 znaków, mniej niż etykieta hosta najmu. Oba języki czytają `testdata/ingress/vectors.json`
z niezależnego generatora `testdata/gen/ingress.py`.

Sekrety idą do komórki pakietem z `secrets` (cecha `secrets`): koperta FW-208 z HPKE zestawu 1
(FW-209) i podpisem nadawcy. `seal_for_cell` pieczętuje dopiero po sprawdzeniu raportu domeny
`secrets`, `open_in_cell` otwiera w komórce i nazywa każdą odmowę. Cecha jest osobna, bo hpke
ciągnie `getrandom` 0.2, który nie buduje się do przeglądarki. Nadawcą na localnecie jest
`aura-seal`: sekrety tylko na stdin (`nazwa=base64` w linii), klucz nadawcy z pliku, nigdy
w argumentach ani zmiennych środowiska. `aura-seal seal` pieczętuje, `aura-seal held` sprawdza dowód,
że komórka trzyma klucz stanu (klucz stanu też na stdin); raport, którego nadawca nie przyjmuje,
i dowód, który się nie zgadza, kończą się kodem 3, każdy inny błąd nadawcy kodem 1.

Skrót jawnej konfiguracji strażnika, który wiąże pakiet, liczą Rust (`cell::guard_config`) i Go
(`GuardConfigHash`, `ServiceGuard.ConfigHash` z kopertą, punktami łańcuchów, stałymi operatora
i adresem nasłuchu aura-cell) na wektorach `testdata/cell/guard-config.json` z niezależnego
generatora `testdata/gen/guard_config.py`. Dostawę klucza stanu przez bramę providera opisuje
`aura/cell/v1alpha1/delivery.go` (nagłówki, zdarzenie komórki, zamknięty zbiór odmów z rodzajem dla
nadawcy) i klient bramy (`SecretsQuote`, `DeliverSecrets`, `LeaseCells`); odmowy, nagłówki bramy
i największy pakiet trzyma też `testdata/cell/delivery.json`, który czytają Rust (`sender`) i aura-cell.

`cell::connections` i pakiet Go `aura/cell/connections` to lista połączeń usługi (FW-182): jeden zapis JSON w zmiennej
`AURA_CONNECTOR_LIST`, limity i pytanie, czy połączenie pozwala na metodę. Oba czytają `testdata/cell/connections.json`
z niezależnego generatora `testdata/gen/connections.py`. Usługa bez połączeń nie ma tej zmiennej i nie ma łącznika
(AF-Q335), więc pusta lista to odmowa. Zamówienie usługi z łącznikiem ma atrybut `aura/connector` = `true`
(`manifest::Order::connector`, `v1alpha1.OrdersConnector`): provider poznaje z niego narzut i cenę, zanim zobaczy manifest.

`cell::places` i pakiet Go `aura/cell/places` to lista miejsc łącznika: `nazwa=IP:port` po przecinku, rosnąco po nazwie,
w zmiennej `AURA_CONNECTOR_PLACES` koperty i w atrybucie `aura/places` providera, oba w jednym zapisie. Parser bierze
chain-id aury, bo adresy prywatne przechodzą tylko na `aura-localnet`. Oba czytają `testdata/cell/places.json`
z niezależnego generatora `testdata/gen/places.py`.

`cell::connector` (cecha `secrets`) to część łącznika z pakietu sekretów komórki: sekret `connector` z bajtami
`aura.cell.v1.ConnectorSecrets`, czyli delegacja, klucz podpisu, klucze zasobów z listy połączeń, powody przy zasobach bez
kluczy i termin (FW-333). Usługa kluczy składa ją i sprawdza tymi samymi regułami, którymi czyta ją komórka: jeden zapis,
klucze po 32 bajty, zasoby i epoki rosnąco, termin najwyżej 7 dni po podpisie pakietu.

Pod komórki poufnej ma od operatora dwa natywne sidecary z jednego obrazu: `aura-cell` i strażnika
(`aura-guard`). Ich nazwy, polecenia, użytkownika strażnika, porty, ścieżki sond i wolumen z ich
gniazdem trzyma `testdata/cell/containers.json`, z którym zgadzają się `aura/cell/v1alpha1`
i aura-cell. Narzut ponad klasą, razem z łącznikiem usługi z połączeniami, ma `aura/class` (`OverheadOf`)
i `class::overhead`.

Nadawca wchodzi do bramy własnym podpisem (`aura/cell/v1alpha1/sender_request.go`, FW-316): kluczem,
który wskazuje koperta strażnika usługi, podpisuje łańcuch, najem, usługę, trasę, cel, skrót ciała
i termin. Trasy są cztery: koperta strażnika, strumień stanu komórek, raport w domenie sekretów
i dostawa pakietu. Podpisywane bajty przypina `testdata/cell/sender-request.json` z niezależnego
generatora `testdata/gen/sender_request.py`; ten sam plik ma wiadomości strumienia i to, przy których
nadawca prosi o raport. Stronę nadawcy ma też Rust (`sender`, cecha `secrets`): kształt żądania, cel,
nagłówek `Aura-Sender` i wiadomości strumienia (`sender::cells`). Ten sam plik ma też żądania, których
obie strony nie podpisują (`refused`), z polem, przez które odpadają, i teksty, których nadawca nie
przyjmuje jako wiadomości strumienia (`refused_events`), z powodem; te czyta tylko Rust.

Klucz nadawcy osoba czyta i przepisuje jako `aurasender1…`: Bech32 jego 32 bajtów, z sumą kontrolną. Tekst piszą Rust
(`sender_key::SenderKey`, `Display`; bez cechy) i Go (`SenderKey.String`), a czyta tylko Rust (`SenderKey::parse`), z nazwanym powodem odmowy.
Koperta strażnika (`AURA_GUARD_SENDER`) ma ten klucz szesnastkowo. Oba języki sprawdza `testdata/cell/sender-key.json`
z niezależnego generatora `testdata/gen/sender_key.py`.

Połączenie z bramą providera ma Rust (`gateway`, cecha `gateway`): z odpowiedzi DNS bierze jeden adres dla wszystkich
połączeń (`address::Answer`), czyta certyfikat, który brama pokazuje pod `mtls.<host>`, i łączy się tylko z tym, kto pokaże
dokładnie certyfikat podany z łańcucha i ma klucz do niego. Dowodu certyfikatu, jego wieku i ponowień pilnuje wołający.
Jedyną postać adresu bramy (`https://<host>[:<port>]`) sprawdzają Rust i Go na `testdata/address/vectors.json` (`gateways`);
powód odmowy nazywa tylko Rust. Klucze i certyfikaty testów liczy sam test z etykiet `TEST ONLY`.

Kontenery komórki, ich użytkowników i gniazda ma `testdata/cell/containers.json`; czytają go Go
(`guard.go`, `connector.go`) i aura-cell.

Program wspólnej usługi, który sam sprawdza dowody, czyta łańcuchy przez strażnika obok siebie
(`aura.guard.v1.Relay`, `proto/aura/guard/v1/relay.proto`): nagłówek aury, któremu ufa lekki klient
strażnika, z chain-id obu łańcuchów i punktem instalacji, wpisy aury i Mirrorboards z zamkniętej
listy z dowodem od węzła, którego strażnik nie sprawdza, i strony numerów usług z wiązaniem bez
dowodu (`chain::Chain::bindings`).

Otwarty pakiet (`Delivered`) niesie sekrety, warunki (`Terms`: epoka i skrót konfiguracji są te
z odbiorcy, czas i wysokość z pakietu) i odbiorcę (`OpenedFor`: najem, usługa, nadawca), dla
którego komórka go otworzyła. Strażnik komórki dostaje z pakietu tylko klucz stanu z tymi
danymi i punkt kontrolny: `Delivered::for_guard` przyjmuje pakiet z dokładnie dwoma sekretami,
`state-key` o 32 bajtach i `checkpoint`, i odmawia każdemu innemu, podając same nazwy. `DeliveredKey` nie ma porównania (klucz nie byłby
porównany w stałym czasie) ani klucza w `Debug`.

Punkt kontrolny z dostawy (`aura.cell.v1.Checkpoint`, moduł `checkpoint`) to wysokość i skrót
nagłówka aury, z podpisem operatora instalacji albo bez (FW-332). Podpis Ed25519 obejmuje domenę
`aura/checkpoint/v1` i treść z chain-id instalacji (`CheckpointContent`), więc punkt jednej
instalacji nie przejdzie w drugiej. Czy podpis jest potrzebny, rozstrzyga strażnik.

Komórka, która przyjęła pakiet albo już ma klucz stanu, odpowiada dowodem `held_proof`:
HMAC-SHA256(klucz stanu, `aura-cell/v1/held` ‖ klucz HPKE tej dostawy). Nadawca sprawdza go
swoim kluczem stanu (`verify_held`), bo samo „przyjęty” nie mówi, czyj klucz komórka trzyma.

Pakiet wiąże skrót jawnej konfiguracji strażnika komórki (`Terms::config`, FW-306): funkcja
`cell::guard_config::GuardConfig`, dostępna także bez cechy `secrets` (np. w `x deploy`). Skrót to
SHA-256(`aura-cell/v1/guard-config` ‖ CBOR mapy nazwa → wartość) nad podanymi zmiennymi
z przedrostkami `AURA_CONNECTOR_`, `AURA_GUARD_`, `KOREA_CALLER_` i `KOREA_SERVER_`, w kodowaniu
deterministycznym (RFC 8949, 4.2.1). Skrót niczego nie pomija po cichu: zmienna `AURA_*` albo `KOREA_*`, której
nie obejmuje i której nie ma na liście `GuardOf::outside` (w Go `OutsideTheHash`) z powodem, to odmowa
(`GuardConfigError::NotInTheHash`, w Go `ErrNotInTheHash`), tak samo zmienna podana dwa razy, choćby z tą samą
wartością (`Repeated`, w Go `ErrRepeated`). Wartości domyślnych w nim nie ma: wiąże je pomiar kodu strażnika, a strażnik
odrzuca każdą nieznaną zmienną z tymi przedrostkami. Każdy, kto zna kopertę z SDL, liczy więc skrót
bez znajomości pól strażnika. Test `cell` sprawdza go na skrócie policzonym niezależnie.

Format pakietu przypina złoty wektor `testdata/secrets/package.json`: pakiet z ziarnistego
ChaCha20, sprawdzany bajt w bajt (test `secrets_vector`). Komórka i nadawca chodzą w różnych
wersjach, więc zmiana formatu to zawsze świadoma zmiana tego pliku
(`AURA_SECRETS_UPDATE_VECTOR=1 cargo test -p aura-chain-sdk --features secrets --test secrets_vector`).

## Generowanie

Kod Go z proto, z korzenia workspace'u:

```
toolkit/toolkit-proto/proto-toolchain/tool buf generate \
  --template core/aura/aura-chain/aura-chain-sdk/buf.gen.yaml \
  --path core/aura/aura-chain/aura-chain-sdk/proto/aura
```

Typy Rust generuje `build.rs` przy budowie.

Deepcopy typów komórek (`aura/cell/v1alpha1/zz_generated.deepcopy.go`):

```
core/aura/aura-chain/aura-chain-sdk/generate
```

Test pakietu sprawdza, że plik w repozytorium jest tym, co daje skrypt.

## Zależności Go

`go.mod` nie wymienia modułów-sąsiadów z workspace'u (`mirrorboards-chain-sdk`): rozwiązuje je
`go.work` w korzeniu. Dlatego `go mod tidy` tu nie działa.

## Testy

Z korzenia workspace'u:

```
go test github.com/next-mirrorboards-aura/aura-chain-sdk/...
cargo test -p aura-chain-sdk -p aura-policy -p aura-policy-cedar-diff -p aura-seal
```

## Opisy proto w crate'ach

Kod z proto crate'y generują w `build.rs` z gotowego zbioru w `descriptors/` crate'a
(`korea-build`, AF-Q278): `files` to pliki proto crate'a, `set.binpb` to ich
`FileDescriptorSet` z importami i komentarzami, a `sums` podaje dla każdego pliku zbioru jego
źródło i SHA-256 (`sha256 źródło nazwa`, po linii `# github.com/bufbuild/buf@v…` z wersją buf,
który zbudował zbiór). Budowanie nie potrzebuje więc buf, Go ani sieci.

Pliki z `proto/` tego repozytorium leżą obok. Importy spoza niego mają w `sums` publiczne źródło
z wersją:
- Cosmos SDK z forka Akasha: `github.com/akash-network/cosmos-sdk@<wersja>/proto/<nazwa>`;
- zależności Cosmos z BSR: `buf.build/<właściciel>/<moduł>:<commit>`, plik `<nazwa>` w module;
- typy wbudowane buf: `github.com/protocolbuffers/protobuf@v<wersja>/src/<nazwa>`.

Zbiór można odtworzyć samemu: każdy plik z `sums` poza typami wbudowanymi położyć pod jego
nazwą w jednym katalogu (np. `go mod download github.com/akash-network/cosmos-sdk@<wersja>`,
`buf export buf.build/<moduł>:<commit>`), sprawdzić `sha256sum`, dopisać `buf.yaml`
z `version: v2` i zbudować buf w wersji z pierwszej linii `sums` (typy wbudowane daje sam
buf; ich sumy sprawdza się z wydaniem protobuf):

```sh
buf build --as-file-descriptor-set --path <plik z files>… -o set.binpb
```

Wynik ma być co do bajtu `descriptors/set.binpb`. W workspace'ie robi to generator
`toolkit/toolkit-proto/proto-toolchain/tool descriptors`; test `descriptors` crate'a łapie zbiór
zapomniany po zmianie proto, a heavy sprawdza równość bajtów.
