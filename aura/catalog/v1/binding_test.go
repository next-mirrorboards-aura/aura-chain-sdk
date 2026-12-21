package catalogv1_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"math"
	"os"
	"path/filepath"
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

// BindingVectors to wektory wiązania usługi z najmem.
type BindingVectors struct {
	Description string `json:"description"`
	Domain      string `json:"domain"`
	// PrivateKey to stały klucz testowy wektorów (z jawnego ziarna), Key jego klucz publiczny.
	PrivateKey string `json:"private_key"`
	Key        string `json:"key"`
	// Bind to wiązanie, Revoke odwołanie tym samym kluczem.
	Bind     BindingContentVector `json:"bind"`
	Revoke   BindingContentVector `json:"revoke"`
	StoreKey string               `json:"store_key"`
	Codes    BindingCodes         `json:"codes"`
	Proofs   []BindingProof       `json:"proofs"`
}

// BindingCodes to kody odmów wiązania, które rozróżnia narzędzie.
type BindingCodes struct {
	StaleIdentityProof uint32 `json:"stale_identity_proof"`
	Sequence           uint32 `json:"sequence"`
	LeaseOwner         uint32 `json:"lease_owner"`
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
	GuardConfigHash     string `json:"guard_config_hash"`
	Sequence            uint64 `json:"sequence,string"`
	ExpiresAt           uint64 `json:"expires_at,string"`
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

	signer := privateKey("aura/catalog/binding/v1 vector key")
	key := signer.PubKey().SerializeCompressed()
	config := sha256.Sum256([]byte("a guard config"))

	signed := func(fields BindingFields) BindingContentVector {
		hash, err := hex.DecodeString(fields.GuardConfigHash)
		if err != nil {
			t.Fatal(err)
		}
		content, err := (&catalogv1.BindingContent{
			AuraChainId:         fields.AuraChainID,
			MirrorboardsChainId: fields.MirrorboardsChainID,
			Service:             fields.Service,
			Lease:               fields.Lease,
			ManifestService:     fields.ManifestService,
			GuardConfigHash:     hash,
			Sequence:            fields.Sequence,
			ExpiresAt:           fields.ExpiresAt,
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
	}
	revoke := bind
	revoke.Lease, revoke.ManifestService, revoke.GuardConfigHash, revoke.Sequence = "", "", "", 4

	return BindingVectors{
		Description: "The binding of a service to the lease that serves it, in the catalog of aura (FW-316). The identity key of a service signs SHA-256(domain || content), r || s with a low s from RFC 6979; private_key is a fixed test key from a public seed; revoke names no lease. proofs: bindings under their raw key in the catalog store as an ABCI query with prove=true gives them, the proven absence of one, and changed ones that must be refused. codes: the refusals the tools tell apart. go test -run TestBindingVectors -update-binding ./aura/catalog/v1 writes this file.",
		Domain:      catalogv1.BindingDomain,
		PrivateKey:  hex.EncodeToString(signer.Serialize()),
		Key:         hex.EncodeToString(key),
		Bind:        signed(bind),
		Revoke:      signed(revoke),
		StoreKey:    catalogv1.StoreKey,
		Codes: BindingCodes{
			StaleIdentityProof: catalogv1.ErrStaleIdentityProof.ABCICode(),
			Sequence:           catalogv1.ErrSequence.ABCICode(),
			LeaseOwner:         catalogv1.ErrLeaseOwner.ABCICode(),
		},
		Proofs: buildBindingProofs(t, key, config[:]),
	}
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
	height, root := store.commit()

	proof := func(name string, service uint64, binding *catalogv1.Binding, failure string) BindingProof {
		k := catalogv1.BindingKey(service)
		value := hex.EncodeToString(store.stored(k))
		c := BindingProof{Name: name, Service: service, Key: hex.EncodeToString(k), Root: root, Ops: store.prove(k, height), Value: &value, Error: failure}
		if binding != nil {
			c.Stored = &StoredBinding{
				Lease: binding.Lease, ManifestService: binding.ManifestService, GuardConfigHash: hex.EncodeToString(binding.GuardConfigHash), Sequence: binding.Sequence,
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
	}
}

// Wektory wiązania są takie, jakie daje kod; oba podpisy przechodzą w swojej domenie, a w domenie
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
	for _, vector := range []BindingContentVector{built.Bind, built.Revoke} {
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

func TestABindingNamesAWholeLeaseOrNothing(t *testing.T) {
	good, hash := lease(t), make([]byte, catalogv1.GuardConfigHashBytes)

	parsed, err := catalogv1.CheckBinding(good, "service", hash)
	if err != nil || parsed == nil || parsed.String() != good || parsed.Owner != account(t, 1) {
		t.Fatalf("%v, %v", parsed, err)
	}
	if parsed, err := catalogv1.CheckBinding("", "", nil); err != nil || parsed != nil {
		t.Fatalf("a revocation: %v, %v", parsed, err)
	}
	longest := strings.Repeat("a", catalogv1.MaxManifestServiceBytes)
	for _, name := range []string{"a", "a-1", longest} {
		if _, err := catalogv1.CheckBinding(good, name, hash); err != nil {
			t.Errorf("manifest service %q: %v", name, err)
		}
	}

	for _, c := range []struct {
		name, lease, service string
		hash                 []byte
	}{
		{"a revocation with a manifest service", "", "service", nil},
		{"a revocation with a guard config hash", "", "", hash},
		{"a lease without a manifest service", good, "", hash},
		{"a manifest service in capitals", good, "Service", hash},
		{"a manifest service with a dot", good, "a.b", hash},
		{"a manifest service with a new line", good, "service\n", hash},
		{"a manifest service that starts with a digit", good, "1a", hash},
		{"a manifest service that ends with a dash", good, "a-", hash},
		{"a manifest service over its limit", good, longest + "a", hash},
		{"a guard config hash of 31 bytes", good, "service", hash[:31]},
		{"a guard config hash of 33 bytes", good, "service", append([]byte{0}, hash...)},
		{"a lease without a guard config hash", good, "service", nil},
		{"a lease of four fields", strings.Join(strings.Split(good, "/")[:4], "/"), "service", hash},
		{"a lease with a leading zero", strings.Replace(good, "/42/", "/042/", 1), "service", hash},
		{"a lease in capitals", strings.ToUpper(good), "service", hash},
		{"a lease with a space", " " + good, "service", hash},
	} {
		if parsed, err := catalogv1.CheckBinding(c.lease, c.service, c.hash); !errors.Is(err, catalogv1.ErrInvalidMessage) || parsed != nil {
			t.Errorf("%s: %v, %v", c.name, parsed, err)
		}
	}
}

// Wiązanie ma te same granice kształtu i ten sam gaz co przypięcie.
func TestABindingHasTheShapeAndTheGasOfAPin(t *testing.T) {
	good := &catalogv1.MsgBindLeaseRequest{Service: 12, Content: []byte{1}, Signature: make([]byte, catalogv1.SignatureBytes), Proof: []*catalogv1.ProofOp{{}, {}}}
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
