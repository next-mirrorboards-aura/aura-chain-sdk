package catalogv1_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"cosmossdk.io/collections"
	"github.com/cosmos/cosmos-sdk/types/bech32"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	catalogv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/catalog/v1"
)

// bindingPath to wektory wiązania: podpis treści (Go) i dowody zapisanego wiązania, które czyta też
// Rust (`aura_chain_sdk::binding`); pisze je -update-binding.
const bindingPath = "../../../testdata/catalog/binding.json"

var updateBinding = flag.Bool("update-binding", false, "write testdata/catalog/binding.json")

// BindingVectors to wektory wiązania usługi z najmem albo z miejscem.
type BindingVectors struct {
	Description string `json:"description"`
	Domain      string `json:"domain"`
	// PrivateKey to stały klucz testowy wektorów (z jawnego ziarna), Key jego klucz publiczny.
	PrivateKey string `json:"private_key"`
	Key        string `json:"key"`
	// Bind to wiązanie z najmem, Place z miejscem usługi kluczy, Revoke odwołanie, tym samym kluczem.
	Bind     BindingContentVector `json:"bind"`
	Place    BindingContentVector `json:"place"`
	Revoke   BindingContentVector `json:"revoke"`
	StoreKey string               `json:"store_key"`
	Codes    BindingCodes         `json:"codes"`
	Proofs   []BindingProof       `json:"proofs"`
	// Places i SealingKeys to teksty miejsc i klucze pieczętowania z odpowiedzią, czy są przyjmowane.
	Places      []Taken `json:"places"`
	SealingKeys []Taken `json:"sealing_keys"`
}

// Taken to wartość (tekst albo hex) z odpowiedzią, czy kod ją przyjmuje.
type Taken struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Accepted bool   `json:"accepted"`
}

// BindingCodes to kody odmów wiązania, które rozróżnia narzędzie.
type BindingCodes struct {
	StaleIdentityProof uint32 `json:"stale_identity_proof"`
	Sequence           uint32 `json:"sequence"`
	BindingAccount     uint32 `json:"binding_account"`
}

// BindingContentVector to pola treści, jej bajty, domena z treścią i podpis.
type BindingContentVector struct {
	Fields    BindingFields `json:"fields"`
	Content   string        `json:"content"`
	SignBytes string        `json:"sign_bytes"`
	Signature string        `json:"signature"`
}

// BindingFields to pola BindingContent wektorów.
type BindingFields struct {
	AuraChainID         string `json:"aura_chain_id"`
	MirrorboardsChainID string `json:"mirrorboards_chain_id"`
	Service             uint64 `json:"service,string"`
	Lease               string `json:"lease"`
	ManifestService     string `json:"manifest_service"`
	Place               string `json:"place"`
	Address             string `json:"address"`
	SealingKey          string `json:"sealing_key"`
	GuardConfigHash     string `json:"guard_config_hash"`
	Sequence            uint64 `json:"sequence,string"`
	ExpiresAt           uint64 `json:"expires_at,string"`
	Sender              string `json:"sender"`
}

// BindingProof to dowód wiązania usługi Service sprawdzany korzeniem Root: obecność Value albo, przy
// Value null, brak. Stored to pola wiązania, gdy da się je przeczytać. Error to nazwa odmowy: proof
// albo undecodable.
type BindingProof struct {
	Name    string         `json:"name"`
	Service uint64         `json:"service,string"`
	Key     string         `json:"key"`
	Root    string         `json:"root"`
	Ops     []ProofOp      `json:"ops"`
	Value   *string        `json:"value"`
	Stored  *StoredBinding `json:"stored,omitempty"`
	Error   string         `json:"error,omitempty"`
}

// StoredBinding to pola wiązania w magazynie.
type StoredBinding struct {
	Lease               string `json:"lease"`
	ManifestService     string `json:"manifest_service"`
	Place               string `json:"place"`
	Address             string `json:"address"`
	SealingKey          string `json:"sealing_key"`
	GuardConfigHash     string `json:"guard_config_hash"`
	Sequence            uint64 `json:"sequence,string"`
	MirrorboardsChainID string `json:"mirrorboards_chain_id"`
	ClientID            string `json:"client_id"`
	Key                 string `json:"key"`
	MinIdentityHeight   uint64 `json:"min_identity_height,string"`
}

// account to adres konta aury z 20 bajtów b.
func account(t *testing.T, b byte) string {
	t.Helper()

	address, err := bech32.ConvertAndEncode("akash", bytes.Repeat([]byte{b}, 20))
	if err != nil {
		t.Fatal(err)
	}

	return address
}

// lease to najem w jedynej formie.
func lease(t *testing.T) string {
	t.Helper()

	return account(t, 1) + "/42/1/1/" + account(t, 2)
}

func buildBinding(t *testing.T) BindingVectors {
	t.Helper()

	signer := privateKey("aura/catalog/binding/v2 vector key")
	key := signer.PubKey().SerializeCompressed()
	config := sha256.Sum256([]byte("a guard config"))

	signed := func(fields BindingFields) BindingContentVector {
		hash, err := hex.DecodeString(fields.GuardConfigHash)
		if err != nil {
			t.Fatal(err)
		}
		sealing, err := hex.DecodeString(fields.SealingKey)
		if err != nil {
			t.Fatal(err)
		}
		content, err := (&catalogv1.BindingContent{
			AuraChainId:         fields.AuraChainID,
			MirrorboardsChainId: fields.MirrorboardsChainID,
			Service:             fields.Service,
			Lease:               fields.Lease,
			ManifestService:     fields.ManifestService,
			Place:               fields.Place,
			Address:             fields.Address,
			SealingKey:          sealing,
			GuardConfigHash:     hash,
			Sequence:            fields.Sequence,
			ExpiresAt:           fields.ExpiresAt,
			Sender:              fields.Sender,
		}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		signBytes := catalogv1.SignBytes(catalogv1.BindingDomain, content)
		digest := sha256.Sum256(signBytes)
		signature := ecdsa.Sign(signer, digest[:])
		r, s := signature.R(), signature.S()

		return BindingContentVector{Fields: fields, Content: hex.EncodeToString(content), SignBytes: hex.EncodeToString(signBytes), Signature: hex.EncodeToString(rs(&r, &s))}
	}
	bind := BindingFields{
		AuraChainID: "aura-localnet", MirrorboardsChainID: "mirrorboards-localnet", Service: 12, Lease: lease(t),
		ManifestService: "service", GuardConfigHash: hex.EncodeToString(config[:]), Sequence: 0, ExpiresAt: 1_797_500_000,
		Sender: account(t, 3),
	}
	place := bind
	place.Lease, place.ManifestService, place.Sequence = "", "", 1
	place.Place, place.Address, place.SealingKey = placeOf(t), "keys.provider.example:8443", hex.EncodeToString(sealingKey(t))
	revoke := bind
	revoke.Lease, revoke.ManifestService, revoke.GuardConfigHash, revoke.Sequence = "", "", "", 4

	return BindingVectors{
		Description: "The binding of a service to the lease or the place that serves it, in the catalog of aura (FW-316). The identity key of a service signs SHA-256(domain || content), r || s with a low s from RFC 6979; private_key is a fixed test key from a public seed; place binds a key service to a place outside a lease, revoke names neither. places and sealing_keys: which texts and which X25519 keys (hex) a binding may name. proofs: bindings under their raw key in the catalog store as an ABCI query with prove=true gives them, the proven absence of one, and changed ones that must be refused. codes: the refusals the tools tell apart. go test -run TestBindingVectors -update-binding ./aura/catalog/v1 writes this file.",
		Domain:      catalogv1.BindingDomain,
		PrivateKey:  hex.EncodeToString(signer.Serialize()),
		Key:         hex.EncodeToString(key),
		Bind:        signed(bind),
		Place:       signed(place),
		Revoke:      signed(revoke),
		StoreKey:    catalogv1.StoreKey,
		Codes: BindingCodes{
			StaleIdentityProof: catalogv1.ErrStaleIdentityProof.ABCICode(),
			Sequence:           catalogv1.ErrSequence.ABCICode(),
			BindingAccount:     catalogv1.ErrBindingAccount.ABCICode(),
		},
		Proofs:      buildBindingProofs(t, key, config[:]),
		Places:      takenPlaces(t),
		SealingKeys: takenSealingKeys(t),
	}
}

// placeOf to miejsce wspólnej usługi w jedynej formie.
func placeOf(t *testing.T) string {
	t.Helper()

	return account(t, 2) + "/keys"
}

// sealingKey to klucz publiczny X25519 stałego klucza testowego z jawnego ziarna.
func sealingKey(t *testing.T) []byte {
	t.Helper()

	seed := sha256.Sum256([]byte("aura/catalog/binding/v2 sealing key"))
	private, err := ecdh.X25519().NewPrivateKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}

	return private.PublicKey().Bytes()
}

// takenPlaces to miejsca z odpowiedzią wpisaną ręcznie.
func takenPlaces(t *testing.T) []Taken {
	t.Helper()

	provider, longest := account(t, 2), strings.Repeat("a", catalogv1.MaxPlaceNameBytes)
	foreign, err := bech32.ConvertAndEncode("cosmos", bytes.Repeat([]byte{2}, 20))
	if err != nil {
		t.Fatal(err)
	}
	empty, err := bech32.ConvertAndEncode("akash", nil)
	if err != nil {
		t.Fatal(err)
	}

	return []Taken{
		{"a place", provider + "/xs3", true},
		{"a name with a dash", provider + "/xs3-1", true},
		{"a name of one letter", provider + "/a", true},
		{"the longest name", provider + "/" + longest, true},
		{"nothing", "", false},
		{"a provider alone", provider, false},
		{"an empty name", provider + "/", false},
		{"a name alone", "/xs3", false},
		{"a name over its limit", provider + "/" + longest + "a", false},
		{"a name in capitals", provider + "/XS3", false},
		{"a name that starts with a digit", provider + "/3xs", false},
		{"a name that ends with a dash", provider + "/xs3-", false},
		{"a name with a dot", provider + "/xs3.a", false},
		{"a name with a new line", provider + "/xs3\n", false},
		{"a third part", provider + "/xs3/1", false},
		{"a provider in capitals", strings.ToUpper(provider) + "/xs3", false},
		{"a provider of another chain", foreign + "/xs3", false},
		{"a provider without bytes", empty + "/xs3", false},
		{"a provider with a wrong checksum", provider[:len(provider)-1] + "/xs3", false},
		{"a space before the place", " " + provider + "/xs3", false},
	}
}

// prime to moduł pola Curve25519, 2^255 − 19.
var prime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// coordinate zapisuje u jako 32 bajty little-endian.
func coordinate(u *big.Int) []byte {
	key := u.FillBytes(make([]byte, 32))
	slices.Reverse(key)

	return key
}

// smallOrder to współrzędne u punktów małego rzędu Curve25519 i jej skręcenia, z publikacji
// D. J. Bernsteina, dziesiętnie, czyli inaczej niż w sprawdzanym kodzie.
func smallOrder(t *testing.T) []*big.Int {
	t.Helper()

	eighth, ok := new(big.Int).SetString("325606250916557431795983626356110631294008115727848805560023387167927233504", 10)
	other, second := new(big.Int).SetString("39382357235489614581723060781553021112529911719440698176882885853963445705823", 10)
	if !ok || !second {
		t.Fatal("not decimal")
	}

	return []*big.Int{big.NewInt(0), big.NewInt(1), eighth, other, new(big.Int).Sub(prime, big.NewInt(1))}
}

// takenSealingKeys to klucze pieczętowania z odpowiedzią wpisaną ręcznie.
func takenSealingKeys(t *testing.T) []Taken {
	t.Helper()

	offset := func(u *big.Int, by int64) string {
		return hex.EncodeToString(coordinate(new(big.Int).Add(u, big.NewInt(by))))
	}
	small := smallOrder(t)
	good := sealingKey(t)
	high := bytes.Clone(good)
	high[31] |= 0x80
	taken := []Taken{
		{"a key", hex.EncodeToString(good), true},
		{"the generator", offset(big.NewInt(9), 0), true},
		{"the largest in its one form", offset(prime, -2), true},
		{"a key with its highest bit", hex.EncodeToString(high), false},
		{"the prime, another form of 0", offset(prime, 0), false},
		{"another form of 1", offset(prime, 1), false},
		{"another form of the generator", offset(prime, 9), false},
		{"the largest of 255 bits", offset(prime, 18), false},
		{"nothing", "", false},
		{"31 bytes", hex.EncodeToString(good[:31]), false},
		{"33 bytes", hex.EncodeToString(append(bytes.Clone(good), 0)), false},
	}
	for i, u := range small {
		taken = append(taken, Taken{fmt.Sprintf("a point of small order (%d)", i+1), offset(u, 0), false})
	}
	// Sąsiedzi punktów małego rzędu są zwykłymi kluczami.
	for i, u := range small[2:4] {
		taken = append(taken, Taken{fmt.Sprintf("the neighbour of a point of small order (%d)", i+1), offset(u, 1), true})
	}

	return taken
}

func buildBindingProofs(t *testing.T, key, config []byte) []BindingProof {
	t.Helper()

	from := catalogv1.Binding{MirrorboardsChainId: "mirrorboards-localnet", ClientId: "07-tendermint-0", Key: key, MinIdentityHeight: 41}
	bound := from
	bound.Lease, bound.ManifestService, bound.GuardConfigHash, bound.Sequence = lease(t), "service", config, 1
	revoked := from
	revoked.Sequence = math.MaxUint64
	never := bound
	never.Sequence = 0
	short := bound
	short.GuardConfigHash = config[:31]
	padded := bound
	padded.Lease = strings.Replace(bound.Lease, "/42/", "/042/", 1)
	leftover := revoked
	leftover.GuardConfigHash = config
	named := revoked
	named.ManifestService = "service"
	nameless, capital := bound, bound
	nameless.ManifestService, capital.ManifestService = "", "Service"
	keyless, half := bound, bound
	keyless.Key, half.Key = nil, key[:32]
	chainless := bound
	chainless.MirrorboardsChainId = ""
	shared := from
	shared.Place, shared.Address, shared.GuardConfigHash, shared.Sequence = placeOf(t), "xs3.provider.example:8443", config, 3
	keys := shared
	keys.SealingKey = sealingKey(t)
	both, addressed, mixed := bound, bound, shared
	both.Place, addressed.Address, mixed.ManifestService = shared.Place, shared.Address, "service"
	homeless, unguarded, weak := shared, shared, shared
	homeless.Address, unguarded.GuardConfigHash, weak.SealingKey = "", nil, make([]byte, 32)
	stray, sealed := revoked, revoked
	stray.Address, sealed.SealingKey = shared.Address, keys.SealingKey

	store := newCatalogStore(t)
	raw := store.store.GetKVStore(store.keys[catalogv1.StoreKey])
	put := func(service uint64, binding catalogv1.Binding) {
		value, err := binding.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		raw.Set(catalogv1.BindingKey(service), value)
	}
	put(12, bound)
	put(math.MaxUint64, revoked)
	put(20, never)
	put(21, short)
	put(22, padded)
	put(23, leftover)
	put(24, named)
	raw.Set(catalogv1.BindingKey(25), []byte{0xff, 0xff})
	put(26, nameless)
	put(27, capital)
	put(28, keyless)
	put(29, half)
	put(30, chainless)
	for i, binding := range []catalogv1.Binding{shared, keys, both, addressed, mixed, homeless, unguarded, weak, stray, sealed} {
		put(31+uint64(i), binding)
	}
	height, root := store.commit()

	proof := func(name string, service uint64, binding *catalogv1.Binding, failure string) BindingProof {
		k := catalogv1.BindingKey(service)
		value := hex.EncodeToString(store.stored(k))
		c := BindingProof{Name: name, Service: service, Key: hex.EncodeToString(k), Root: root, Ops: store.prove(k, height), Value: &value, Error: failure}
		if binding != nil {
			c.Stored = &StoredBinding{
				Lease: binding.Lease, ManifestService: binding.ManifestService,
				Place: binding.Place, Address: binding.Address, SealingKey: hex.EncodeToString(binding.SealingKey), GuardConfigHash: hex.EncodeToString(binding.GuardConfigHash), Sequence: binding.Sequence,
				MirrorboardsChainID: binding.MirrorboardsChainId, ClientID: binding.ClientId, Key: hex.EncodeToString(binding.Key), MinIdentityHeight: binding.MinIdentityHeight,
			}
		}

		return c
	}

	// Usługa bez wiązania z dowodem braku; obecne wiązanie podane jako brak i pod inną usługą.
	absent := BindingProof{Name: "a service that was never bound", Service: 13, Key: hex.EncodeToString(catalogv1.BindingKey(13)), Root: root, Ops: store.prove(catalogv1.BindingKey(13), height)}
	hidden := proof("a present binding is not absent", 12, nil, "proof")
	hidden.Value = nil
	moved := proof("the binding of another service", 12, nil, "proof")
	moved.Service, moved.Key = 13, absent.Key
	forged := proof("a binding the proof does not prove", 12, nil, "proof")
	forged.Value = proof("", math.MaxUint64, nil, "").Value

	return []BindingProof{
		proof("a bound service", 12, &bound, ""),
		proof("a revoked binding at the largest numbers", math.MaxUint64, &revoked, ""),
		absent, hidden, moved, forged,
		proof("a binding of sequence 0", 20, nil, "undecodable"),
		proof("a guard config hash of 31 bytes", 21, nil, "undecodable"),
		proof("a lease with a leading zero", 22, nil, "undecodable"),
		proof("a revoked binding with a guard config hash", 23, nil, "undecodable"),
		proof("a revoked binding with a manifest service", 24, nil, "undecodable"),
		proof("bytes that are not a binding", 25, nil, "undecodable"),
		proof("a lease without a manifest service", 26, nil, "undecodable"),
		proof("a manifest service in capitals", 27, nil, "undecodable"),
		proof("a binding without a key", 28, nil, "undecodable"),
		proof("a key of 32 bytes", 29, nil, "undecodable"),
		proof("a binding without a Mirrorboards chain", 30, nil, "undecodable"),
		proof("a service at a place", 31, &shared, ""),
		proof("a key service at a place", 32, &keys, ""),
		proof("a lease and a place", 33, nil, "undecodable"),
		proof("a lease with an address", 34, nil, "undecodable"),
		proof("a place with a manifest service", 35, nil, "undecodable"),
		proof("a place without an address", 36, nil, "undecodable"),
		proof("a place without a guard config hash", 37, nil, "undecodable"),
		proof("a sealing key of small order", 38, nil, "undecodable"),
		proof("a revoked binding with an address", 39, nil, "undecodable"),
		proof("a revoked binding with a sealing key", 40, nil, "undecodable"),
	}
}

// Wektory wiązania są takie, jakie daje kod; podpisy przechodzą w swojej domenie, a w domenie
// przypięcia nie.
func TestBindingVectors(t *testing.T) {
	built := buildBinding(t)
	data, err := json.MarshalIndent(built, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if *updateBinding {
		if err := os.WriteFile(bindingPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	written, err := os.ReadFile(bindingPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(written, data) {
		t.Fatalf("%s is not what the code gives; write it with -update-binding", filepath.Base(bindingPath))
	}

	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}

		return b
	}
	for _, vector := range []BindingContentVector{built.Bind, built.Place, built.Revoke} {
		key, content, signature := decode(built.Key), decode(vector.Content), decode(vector.Signature)
		if err := catalogv1.VerifySignature(catalogv1.BindingDomain, key, content, signature); err != nil {
			t.Fatalf("sequence %d: %v", vector.Fields.Sequence, err)
		}
		if err := catalogv1.VerifySignature(catalogv1.PinDomain, key, content, signature); !errors.Is(err, catalogv1.ErrInvalidSignature) {
			t.Fatalf("a binding signature in the domain of pins: %v", err)
		}
	}
}

// Klucz wiązania to klucz, który keeper pisze kolekcją collections.Map z Uint64Key pod
// BindingsPrefix.
func TestTheKeyOfABindingIsTheKeyOfItsCollection(t *testing.T) {
	prefix := collections.NewPrefix(catalogv1.BindingsPrefix)
	for _, service := range []uint64{0, 1, 256, math.MaxUint64} {
		want, err := collections.EncodeKeyWithPrefix(prefix.Bytes(), collections.Uint64Key, service)
		if err != nil {
			t.Fatal(err)
		}
		if got := catalogv1.BindingKey(service); !bytes.Equal(got, want) {
			t.Errorf("BindingKey(%d) = %x, the collection writes %x", service, got, want)
		}
	}
}

// Teksty miejsc i klucze pieczętowania przechodzą dokładnie wtedy, gdy mówią to wektory.
func TestThePlacesAndTheSealingKeysOfTheVectors(t *testing.T) {
	for _, c := range takenPlaces(t) {
		place, err := catalogv1.ParsePlace(c.Value)
		if (err == nil) != c.Accepted || err != nil && !errors.Is(err, catalogv1.ErrPlace) || err == nil && place.String() != c.Value {
			t.Errorf("%s: %v, %v", c.Name, place, err)
		}
	}
	for _, c := range takenSealingKeys(t) {
		key, err := hex.DecodeString(c.Value)
		if err != nil {
			t.Fatal(err)
		}
		if err := catalogv1.CheckSealingKey(key); (err == nil) != c.Accepted || err != nil && !errors.Is(err, catalogv1.ErrSealingKey) {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
}

// Odrzucone punkty małego rzędu to dokładnie te, z którymi X25519 daje zerowy sekret: biblioteka
// standardowa odmawia ich, a każdy inny kanoniczny klucz z wektorów przyjmuje.
func TestTheRefusedPointsAreThoseWithNoSharedSecret(t *testing.T) {
	seed := sha256.Sum256([]byte("a sender"))
	private, err := ecdh.X25519().NewPrivateKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	shares := func(u []byte) bool {
		public, err := ecdh.X25519().NewPublicKey(u)
		if err != nil {
			t.Fatal(err)
		}
		_, err = private.ECDH(public)

		return err == nil
	}
	for _, u := range smallOrder(t) {
		if key := coordinate(u); shares(key) || catalogv1.CheckSealingKey(key) == nil {
			t.Errorf("%x is taken", key)
		}
	}
	for _, c := range takenSealingKeys(t) {
		if key, _ := hex.DecodeString(c.Value); c.Accepted && !shares(key) {
			t.Errorf("%s gives no secret", c.Name)
		}
	}
}

func TestABindingNamesAWholeLeaseAWholePlaceOrNothing(t *testing.T) {
	hash, key := make([]byte, catalogv1.GuardConfigHashBytes), sealingKey(t)
	atLease := catalogv1.BindingContent{Lease: lease(t), ManifestService: "service", GuardConfigHash: hash}
	atPlace := catalogv1.BindingContent{Place: placeOf(t), Address: "keys.provider.example:8443", GuardConfigHash: hash}
	good := func(name string, b catalogv1.BindingContent) catalogv1.At {
		t.Helper()
		at, err := catalogv1.CheckBinding(&b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		return at
	}

	if at := good("a lease", atLease); at.Lease == nil || at.Place != nil || at.Lease.String() != lease(t) || at.Account() != account(t, 1) {
		t.Fatalf("a lease: %+v", at)
	}
	if at := good("a place", atPlace); at.Place == nil || at.Lease != nil || at.Place.String() != placeOf(t) || at.Account() != account(t, 2) {
		t.Fatalf("a place: %+v", at)
	}
	withKey := atPlace
	withKey.SealingKey = key
	good("a place with a sealing key", withKey)
	if at := good("a revocation", catalogv1.BindingContent{}); at.Lease != nil || at.Place != nil || at.Account() != "" {
		t.Fatalf("a revocation: %+v", at)
	}
	longest := strings.Repeat("a", catalogv1.MaxManifestServiceBytes)
	for _, name := range []string{"a", "a-1", longest} {
		named := atLease
		named.ManifestService = name
		good(name, named)
	}

	named := func(service string) func(*catalogv1.BindingContent) {
		return func(b *catalogv1.BindingContent) { b.ManifestService = service }
	}
	leased := func(lease string) func(*catalogv1.BindingContent) {
		return func(b *catalogv1.BindingContent) { b.Lease = lease }
	}
	hashed := func(hash []byte) func(*catalogv1.BindingContent) {
		return func(b *catalogv1.BindingContent) { b.GuardConfigHash = hash }
	}
	addressed := func(address string) func(*catalogv1.BindingContent) {
		return func(b *catalogv1.BindingContent) { b.Address = address }
	}
	sealed := func(key []byte) func(*catalogv1.BindingContent) {
		return func(b *catalogv1.BindingContent) { b.SealingKey = key }
	}
	placed := func(place string) func(*catalogv1.BindingContent) {
		return func(b *catalogv1.BindingContent) { b.Place = place }
	}
	nothing := catalogv1.BindingContent{}
	for _, c := range []struct {
		name   string
		from   catalogv1.BindingContent
		change func(*catalogv1.BindingContent)
	}{
		{"a revocation with a manifest service", nothing, named("service")},
		{"a revocation with an address", nothing, addressed(atPlace.Address)},
		{"a revocation with a sealing key", nothing, sealed(key)},
		{"a revocation with a guard config hash", nothing, hashed(hash)},
		{"a lease and a place", atLease, placed(atPlace.Place)},
		{"a lease with an address", atLease, addressed(atPlace.Address)},
		{"a lease with a sealing key", atLease, sealed(key)},
		{"a lease without a manifest service", atLease, named("")},
		{"a manifest service in capitals", atLease, named("Service")},
		{"a manifest service with a dot", atLease, named("a.b")},
		{"a manifest service with a new line", atLease, named("service\n")},
		{"a manifest service that starts with a digit", atLease, named("1a")},
		{"a manifest service that ends with a dash", atLease, named("a-")},
		{"a manifest service over its limit", atLease, named(longest + "a")},
		{"a guard config hash of 31 bytes", atLease, hashed(hash[:31])},
		{"a guard config hash of 33 bytes", atLease, hashed(append([]byte{0}, hash...))},
		{"a lease without a guard config hash", atLease, hashed(nil)},
		{"a lease of four fields", atLease, leased(strings.Join(strings.Split(lease(t), "/")[:4], "/"))},
		{"a lease with a leading zero", atLease, leased(strings.Replace(lease(t), "/42/", "/042/", 1))},
		{"a lease in capitals", atLease, leased(strings.ToUpper(lease(t)))},
		{"a lease with a space", atLease, leased(" " + lease(t))},
		{"a place with a manifest service", atPlace, named("service")},
		{"a place without an address", atPlace, addressed("")},
		{"a place at an address without a port", atPlace, addressed("keys.provider.example")},
		{"a place at an IP address", atPlace, addressed("8.8.8.8:8443")},
		{"a place without a name", atPlace, placed(account(t, 2) + "/")},
		{"a place with a sealing key of 31 bytes", atPlace, sealed(key[:31])},
		{"a place with a sealing key of small order", atPlace, sealed(make([]byte, 32))},
		{"a place without a guard config hash", atPlace, hashed(nil)},
	} {
		b := c.from
		c.change(&b)
		if at, err := catalogv1.CheckBinding(&b); !errors.Is(err, catalogv1.ErrInvalidMessage) || at != (catalogv1.At{}) {
			t.Errorf("%s: %+v, %v", c.name, at, err)
		}
	}
}

// Wiązanie ma te same granice kształtu i ten sam gaz co przypięcie.
func TestABindingHasTheShapeAndTheGasOfAPin(t *testing.T) {
	good := &catalogv1.MsgBindServiceRequest{Service: 12, Content: []byte{1}, Signature: make([]byte, catalogv1.SignatureBytes), Proof: []*catalogv1.ProofOp{{}, {}}}
	if err := good.ValidateBasic(); err != nil {
		t.Fatal(err)
	}
	if got, want := catalogv1.GasOf(good), uint64(catalogv1.Gas+catalogv1.GasPerByte*(1+catalogv1.SignatureBytes)); got != want {
		t.Fatalf("gas %d, want %d", got, want)
	}
	good.Service = 0
	if err := good.ValidateBasic(); !errors.Is(err, catalogv1.ErrInvalidMessage) {
		t.Fatalf("service 0: %v", err)
	}
}
