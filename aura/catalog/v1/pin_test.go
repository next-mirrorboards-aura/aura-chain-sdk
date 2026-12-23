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

	cosmossecp256k1 "github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	catalogv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/catalog/v1"
	identityv1 "github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/mirrorboards/identity/v1"
)

// pinPath to wektory przypięcia: podpis treści (Go) i zapisane przypięcie, które czyta też Rust
// (`aura_chain_sdk::catalog`); pisze je -update-pin.
const pinPath = "../../../testdata/catalog/pin.json"

var updatePin = flag.Bool("update-pin", false, "write testdata/catalog/pin.json")

// PinVectors to wektory przypięcia.
type PinVectors struct {
	Description string `json:"description"`
	Domain      string `json:"domain"`
	// PrivateKey to stały klucz testowy wektorów (z jawnego ziarna), Key jego klucz publiczny:
	// klucz tożsamości usługi, który podpisuje.
	PrivateKey string `json:"private_key"`
	Key        string `json:"key"`
	// Fields to pola treści, Content jej bajty, SignBytes domena i treść, Digest ich SHA-256.
	Fields    PinFields `json:"fields"`
	Content   string    `json:"content"`
	SignBytes string    `json:"sign_bytes"`
	Digest    string    `json:"digest"`
	// Signature to podpis RFC 6979 z niskim s.
	Signature string `json:"signature"`
	// Unpin to odpięcie tym samym kluczem: polityka 0 i pusty admin, którego treść nie niesie.
	Unpin    PinContentVector `json:"unpin"`
	Refused  []RefusedPin     `json:"refused"`
	StoreKey string           `json:"store_key"`
	Pins     []StoredPin      `json:"pins"`
	Gas      PinGasLimits     `json:"gas"`
	Codes    PinCodes         `json:"codes"`
}

// PinContentVector to pola treści, jej bajty, domena z treścią i podpis.
type PinContentVector struct {
	Fields    PinFields `json:"fields"`
	Content   string    `json:"content"`
	SignBytes string    `json:"sign_bytes"`
	Signature string    `json:"signature"`
}

// PinCodes to kody odmów przypięcia, po których narzędzie ponawia albo mówi, co jest przypięte.
type PinCodes struct {
	Codespace          string `json:"codespace"`
	StaleIdentityProof uint32 `json:"stale_identity_proof"`
	Sequence           uint32 `json:"sequence"`
	PolicyAdmin        uint32 `json:"policy_admin"`
	NotTxSigner        uint32 `json:"not_tx_signer"`
}

// PinGasLimits to limit gazu transakcji przypięcia w narzędziu: ⌈gaz symulacji ×
// PinGasAdjustment⌉, a ponad PinMaxGas i przy symulacji bez gazu narzędzie odmawia.
type PinGasLimits struct {
	Adjustment float64       `json:"adjustment"`
	Max        uint64        `json:"max,string"`
	Limits     []PinGasLimit `json:"limits"`
}

// PinGasLimit to limit dla gazu jednej symulacji; Refused, gdy przekracza PinMaxGas.
type PinGasLimit struct {
	Simulated uint64 `json:"simulated,string"`
	Limit     uint64 `json:"limit,string"`
	Refused   bool   `json:"refused"`
}

// PinFields to pola PinContent wektorów.
type PinFields struct {
	AuraChainID         string `json:"aura_chain_id"`
	MirrorboardsChainID string `json:"mirrorboards_chain_id"`
	Service             uint64 `json:"service,string"`
	Policy              uint64 `json:"policy,string"`
	Sequence            uint64 `json:"sequence,string"`
	ExpiresAt           uint64 `json:"expires_at,string"`
	Admin               string `json:"admin"`
	Sender              string `json:"sender"`
}

// RefusedPin to podpis, którego weryfikacja nie przyjmuje.
type RefusedPin struct {
	Name      string `json:"name"`
	Key       string `json:"key"`
	Signature string `json:"signature"`
}

// StoredPin to przypięcie usługi w magazynie: surowy klucz i zakodowana wartość.
type StoredPin struct {
	Service             uint64 `json:"service,string"`
	Key                 string `json:"key"`
	Policy              uint64 `json:"policy,string"`
	Sequence            uint64 `json:"sequence,string"`
	MirrorboardsChainID string `json:"mirrorboards_chain_id"`
	ClientID            string `json:"client_id"`
	IdentityKey         string `json:"identity_key"`
	MinIdentityHeight   uint64 `json:"min_identity_height,string"`
	Value               string `json:"value"`
}

// privateKey to stały klucz wektorów.
func privateKey(seed string) *secp256k1.PrivateKey {
	sum := sha256.Sum256([]byte(seed))

	return secp256k1.PrivKeyFromBytes(sum[:])
}

// rs to podpis r || s.
func rs(r, s *secp256k1.ModNScalar) []byte {
	var out [64]byte
	r.PutBytesUnchecked(out[:32])
	s.PutBytesUnchecked(out[32:])

	return out[:]
}

func buildPin(t *testing.T) PinVectors {
	t.Helper()

	signer, other := privateKey("aura/catalog/pin/v2 vector key"), privateKey("aura/catalog/pin/v2 another key")
	key := signer.PubKey().SerializeCompressed()
	// Admin to konto aury klucza wektorów: Rust sprawdza przy okazji wyprowadzenie adresu.
	admin, err := bech32.ConvertAndEncode("akash", (&cosmossecp256k1.PubKey{Key: key}).Address())
	if err != nil {
		t.Fatal(err)
	}
	fields := PinFields{AuraChainID: "aura-localnet", MirrorboardsChainID: "mirrorboards-localnet", Service: 12, Policy: 1, Sequence: 3, ExpiresAt: 1_797_500_000, Admin: admin, Sender: account(t, 4)}
	content, err := (&catalogv1.PinContent{
		AuraChainId:         fields.AuraChainID,
		MirrorboardsChainId: fields.MirrorboardsChainID,
		Service:             fields.Service,
		Policy:              fields.Policy,
		Sequence:            fields.Sequence,
		ExpiresAt:           fields.ExpiresAt,
		Admin:               fields.Admin,
		Sender:              fields.Sender,
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}

	signBytes := catalogv1.SignBytes(catalogv1.PinDomain, content)
	digest := sha256.Sum256(signBytes)
	signature := ecdsa.Sign(signer, digest[:])
	r, s := signature.R(), signature.S()
	good := rs(&r, &s)

	var high secp256k1.ModNScalar
	high.NegateVal(&s)
	var zero secp256k1.ModNScalar
	n := secp256k1.Params().N.FillBytes(make([]byte, 32))
	doubled := sha256.Sum256(digest[:])
	twice := ecdsa.Sign(signer, doubled[:])
	tr, ts := twice.R(), twice.S()
	byOther := ecdsa.Sign(other, digest[:])
	or, os := byOther.R(), byOther.S()

	refused := []RefusedPin{
		{Name: "the same signature with a high s", Key: hex.EncodeToString(key), Signature: hex.EncodeToString(rs(&r, &high))},
		{Name: "r = 0", Key: hex.EncodeToString(key), Signature: hex.EncodeToString(rs(&zero, &s))},
		{Name: "r = N", Key: hex.EncodeToString(key), Signature: hex.EncodeToString(append(append([]byte{}, n...), good[32:]...))},
		{Name: "s = 0", Key: hex.EncodeToString(key), Signature: hex.EncodeToString(rs(&r, &zero))},
		{Name: "s = N", Key: hex.EncodeToString(key), Signature: hex.EncodeToString(append(append([]byte{}, good[:32]...), n...))},
		{Name: "a signature over the digest hashed twice", Key: hex.EncodeToString(key), Signature: hex.EncodeToString(rs(&tr, &ts))},
		{Name: "a signature of another key", Key: hex.EncodeToString(key), Signature: hex.EncodeToString(rs(&or, &os))},
		{Name: "the signature under another key", Key: hex.EncodeToString(other.PubKey().SerializeCompressed()), Signature: hex.EncodeToString(good)},
		{Name: "63 bytes", Key: hex.EncodeToString(key), Signature: hex.EncodeToString(good[:63])},
	}

	unpinFields := fields
	unpinFields.Policy, unpinFields.Sequence, unpinFields.Admin = 0, 4, ""
	unpinContent, err := (&catalogv1.PinContent{
		AuraChainId:         unpinFields.AuraChainID,
		MirrorboardsChainId: unpinFields.MirrorboardsChainID,
		Service:             unpinFields.Service,
		Sequence:            unpinFields.Sequence,
		ExpiresAt:           unpinFields.ExpiresAt,
		Sender:              unpinFields.Sender,
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	unpinDigest := sha256.Sum256(catalogv1.SignBytes(catalogv1.PinDomain, unpinContent))
	unpinSignature := ecdsa.Sign(signer, unpinDigest[:])
	ur, us := unpinSignature.R(), unpinSignature.S()
	unpin := PinContentVector{
		Fields:    unpinFields,
		Content:   hex.EncodeToString(unpinContent),
		SignBytes: hex.EncodeToString(catalogv1.SignBytes(catalogv1.PinDomain, unpinContent)),
		Signature: hex.EncodeToString(rs(&ur, &us)),
	}

	var pins []StoredPin
	for _, p := range []struct {
		service uint64
		pin     catalogv1.Pin
	}{
		{12, catalogv1.Pin{Policy: 1, Sequence: 1, MirrorboardsChainId: "mirrorboards-localnet", ClientId: "07-tendermint-0", Key: key, MinIdentityHeight: 41}},
		// Odpięcie zostawia wpis z licznikiem; największe liczby.
		{math.MaxUint64, catalogv1.Pin{Sequence: math.MaxUint64, MirrorboardsChainId: "mirrorboards-localnet", ClientId: "07-tendermint-18446744073709551615", Key: key, MinIdentityHeight: math.MaxUint64}},
	} {
		value, err := p.pin.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		pins = append(pins, StoredPin{
			Service:             p.service,
			Key:                 hex.EncodeToString(catalogv1.PinKey(p.service)),
			Policy:              p.pin.Policy,
			Sequence:            p.pin.Sequence,
			MirrorboardsChainID: p.pin.MirrorboardsChainId,
			ClientID:            p.pin.ClientId,
			IdentityKey:         hex.EncodeToString(p.pin.Key),
			MinIdentityHeight:   p.pin.MinIdentityHeight,
			Value:               hex.EncodeToString(value),
		})
	}

	gas := PinGasLimits{Adjustment: catalogv1.PinGasAdjustment, Max: catalogv1.PinMaxGas}
	for _, simulated := range []uint64{0, 1, 98_000, 1_333_333, 1_333_334, catalogv1.PinMaxGas, math.MaxUint64} {
		limit := math.Ceil(float64(simulated) * catalogv1.PinGasAdjustment)
		// Symulacja bez gazu nie jest symulacją przypięcia, a limit 0 zawsze kończy się brakiem gazu.
		if simulated == 0 || limit > catalogv1.PinMaxGas {
			gas.Limits = append(gas.Limits, PinGasLimit{Simulated: simulated, Refused: true})
			continue
		}
		gas.Limits = append(gas.Limits, PinGasLimit{Simulated: simulated, Limit: uint64(limit)})
	}

	return PinVectors{
		Description: "The pin of a policy in the catalog of aura (FW-282). The identity key of a service signs SHA-256(domain || content), r || s with a low s from RFC 6979; private_key is a fixed test key from a public seed; refused holds signatures no verification takes. pins: the pins under their raw key in the catalog store, which the guard proves. gas: the gas limit of a pin transaction in the tools, the gas of its simulation times adjustment rounded up, refused over max and for a simulation without gas. codes: the refusals after which the tools prove again, tell what is pinned or tell that another account governs the policy. fields.admin is the aura account of key; unpin is an unpin by the same key, whose content carries no admin. go test -run TestPinVectors -update-pin ./aura/catalog/v1 writes this file.",
		Domain:      catalogv1.PinDomain,
		PrivateKey:  hex.EncodeToString(signer.Serialize()),
		Key:         hex.EncodeToString(key),
		Fields:      fields,
		Content:     hex.EncodeToString(content),
		SignBytes:   hex.EncodeToString(signBytes),
		Digest:      hex.EncodeToString(digest[:]),
		Signature:   hex.EncodeToString(good),
		Unpin:       unpin,
		Refused:     refused,
		StoreKey:    catalogv1.StoreKey,
		Pins:        pins,
		Gas:         gas,
		Codes: PinCodes{
			Codespace:          catalogv1.Codespace,
			StaleIdentityProof: catalogv1.ErrStaleIdentityProof.ABCICode(),
			Sequence:           catalogv1.ErrSequence.ABCICode(),
			PolicyAdmin:        catalogv1.ErrPolicyAdmin.ABCICode(),
			NotTxSigner:        catalogv1.ErrNotTxSigner.ABCICode(),
		},
	}
}

// Wektory przypięcia są takie, jakie daje kod; podpis z wektorów przechodzi, a każdy z odrzuconych
// nie.
func TestPinVectors(t *testing.T) {
	built := buildPin(t)
	data, err := json.MarshalIndent(built, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if *updatePin {
		if err := os.WriteFile(pinPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	written, err := os.ReadFile(pinPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(written, data) {
		t.Fatalf("%s is not what the code gives; write it with -update-pin", filepath.Base(pinPath))
	}

	var vectors PinVectors
	if err := json.Unmarshal(written, &vectors); err != nil {
		t.Fatal(err)
	}
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}

		return b
	}

	content := decode(vectors.Content)
	if err := catalogv1.VerifySignature(catalogv1.PinDomain, decode(vectors.Key), content, decode(vectors.Signature)); err != nil {
		t.Fatalf("the signature of the vectors: %v", err)
	}
	for _, refused := range vectors.Refused {
		err := catalogv1.VerifySignature(catalogv1.PinDomain, decode(refused.Key), content, decode(refused.Signature))
		if !errors.Is(err, catalogv1.ErrInvalidSignature) {
			t.Errorf("%s: %v", refused.Name, err)
		}
	}
	if err := catalogv1.VerifySignature(catalogv1.PinDomain, decode(vectors.Key), append(content, 0), decode(vectors.Signature)); !errors.Is(err, catalogv1.ErrInvalidSignature) {
		t.Errorf("the signature over other content: %v", err)
	}
	if err := catalogv1.VerifySignature(catalogv1.PinDomain, append([]byte{0x04}, decode(vectors.Key)[1:]...), content, decode(vectors.Signature)); !errors.Is(err, catalogv1.ErrInvalidSignature) {
		t.Errorf("a key that is no compressed point: %v", err)
	}
}

// Klucz przypięcia to klucz, który keeper pisze kolekcją collections.Map z Uint64Key pod
// PinsPrefix.
func TestTheKeyOfAPinIsTheKeyOfItsCollection(t *testing.T) {
	prefix := collections.NewPrefix(catalogv1.PinsPrefix)
	for _, service := range []uint64{0, 1, 256, math.MaxUint64} {
		want, err := collections.EncodeKeyWithPrefix(prefix.Bytes(), collections.Uint64Key, service)
		if err != nil {
			t.Fatal(err)
		}
		if got := catalogv1.PinKey(service); !bytes.Equal(got, want) {
			t.Errorf("PinKey(%d) = %x, the collection writes %x", service, got, want)
		}
	}
}

// Klucz wpisu to klucz, który keeper pisze kolekcją collections.Map z parą StringKey i Uint64Key
// pod EntriesPrefix.
func TestTheKeyOfAnEntryIsTheKeyOfItsCollection(t *testing.T) {
	prefix := collections.NewPrefix(catalogv1.EntriesPrefix)
	codec := collections.PairKeyCodec(collections.StringKey, collections.Uint64Key)
	for _, typ := range []string{"a.B", "xboards.echo.v1.Echo"} {
		for _, version := range []uint64{1, 256, math.MaxUint64} {
			want, err := collections.EncodeKeyWithPrefix(prefix.Bytes(), codec, collections.Join(typ, version))
			if err != nil {
				t.Fatal(err)
			}
			if got := catalogv1.EntryKey(typ, version); !bytes.Equal(got, want) {
				t.Errorf("EntryKey(%s, %d) = %x, the collection writes %x", typ, version, got, want)
			}
		}
	}
}

// signingDomains to rejestr domen podpisów aury i Mirrorboards: klucz tożsamości najwyższego
// poziomu jest też kluczem konta, więc żadna domena nie jest przedrostkiem innej i żadna nie zaczyna
// się bajtem 0x0a (SignDoc w protobuf) ani `{` (amino JSON). Domeny Mirrorboards są w ich wektorach.
func signingDomains(t *testing.T) []string {
	t.Helper()

	domains := []string{catalogv1.PinDomain, catalogv1.BindingDomain}
	for _, file := range []struct {
		name   string
		fields []string
	}{
		{"delegation", []string{"domain"}},
		{"call", []string{"domain"}},
		{"grant_request", []string{"identity_domain", "account_domain"}},
	} {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "..", "mirrorboards", "mirrorboards-chain", "mirrorboards-chain-sdk", "testdata", file.name, "vectors.json"))
		if err != nil {
			t.Fatal(err)
		}
		var vectors map[string]json.RawMessage
		if err := json.Unmarshal(data, &vectors); err != nil {
			t.Fatal(err)
		}
		for _, field := range file.fields {
			var domain string
			if err := json.Unmarshal(vectors[field], &domain); err != nil || domain == "" {
				t.Fatalf("the %s of %s: %v", field, file.name, err)
			}
			domains = append(domains, domain)
		}
	}

	return domains
}

func TestNoSigningDomainIsAPrefixOfAnotherOrASignDoc(t *testing.T) {
	domains := signingDomains(t)
	if len(domains) != 6 {
		t.Fatalf("domains %v", domains)
	}

	for i, a := range domains {
		if a[0] == 0x0a || a[0] == '{' {
			t.Errorf("%q starts like a SignDoc or amino JSON", a)
		}
		for j, b := range domains {
			if i != j && strings.HasPrefix(b, a) {
				t.Errorf("%q is a prefix of %q", a, b)
			}
		}
	}
}

// CheckTx odrzuca przypięcie poza granicami kształtu, zanim keeper zużyje gaz na dowód i podpis.
func TestCheckTxRefusesAPinOutsideItsShape(t *testing.T) {
	good := func() *catalogv1.MsgPinPolicyRequest {
		return &catalogv1.MsgPinPolicyRequest{
			Service:   12,
			Content:   make([]byte, catalogv1.MaxContentBytes),
			Signature: make([]byte, catalogv1.SignatureBytes),
			Identity:  make([]byte, identityv1.MaxIdentityBytes),
			Proof: []*catalogv1.ProofOp{
				{Type: strings.Repeat("t", catalogv1.MaxProofOpTypeBytes), Key: make([]byte, catalogv1.MaxProofOpKeyBytes), Data: make([]byte, catalogv1.MaxProofOpBytes)},
				{Data: []byte{1}},
			},
		}
	}
	if err := good().ValidateBasic(); err != nil {
		t.Fatalf("a pin at its limits: %v", err)
	}

	for _, c := range []struct {
		name   string
		change func(*catalogv1.MsgPinPolicyRequest)
		want   error
	}{
		{"service 0", func(m *catalogv1.MsgPinPolicyRequest) { m.Service = 0 }, catalogv1.ErrInvalidMessage},
		{"a signature of 63 bytes", func(m *catalogv1.MsgPinPolicyRequest) { m.Signature = m.Signature[:63] }, catalogv1.ErrInvalidSignature},
		{"content over the limit", func(m *catalogv1.MsgPinPolicyRequest) { m.Content = append(m.Content, 0) }, catalogv1.ErrInvalidMessage},
		{"an identity over the limit", func(m *catalogv1.MsgPinPolicyRequest) { m.Identity = append(m.Identity, 0) }, catalogv1.ErrInvalidIdentityProof},
		{"one proof operation", func(m *catalogv1.MsgPinPolicyRequest) { m.Proof = m.Proof[:1] }, catalogv1.ErrInvalidIdentityProof},
		{"three proof operations", func(m *catalogv1.MsgPinPolicyRequest) { m.Proof = append(m.Proof, &catalogv1.ProofOp{}) }, catalogv1.ErrInvalidIdentityProof},
		{"an empty proof operation", func(m *catalogv1.MsgPinPolicyRequest) { m.Proof[1] = nil }, catalogv1.ErrInvalidIdentityProof},
		{"proof data over the limit", func(m *catalogv1.MsgPinPolicyRequest) { m.Proof[1].Data = make([]byte, catalogv1.MaxProofOpBytes+1) }, catalogv1.ErrInvalidIdentityProof},
		{"a proof type over the limit", func(m *catalogv1.MsgPinPolicyRequest) {
			m.Proof[1].Type = strings.Repeat("t", catalogv1.MaxProofOpTypeBytes+1)
		}, catalogv1.ErrInvalidIdentityProof},
		{"a proof key over the limit", func(m *catalogv1.MsgPinPolicyRequest) {
			m.Proof[1].Key = make([]byte, catalogv1.MaxProofOpKeyBytes+1)
		}, catalogv1.ErrInvalidIdentityProof},
	} {
		m := good()
		c.change(m)
		if err := m.ValidateBasic(); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

// Gaz przypięcia rośnie z każdym bajtem treści, tożsamości, podpisu i dowodu.
func TestThePinPaysForEveryByte(t *testing.T) {
	m := &catalogv1.MsgPinPolicyRequest{Content: []byte{1}, Identity: []byte{1, 2}, Signature: []byte{1, 2, 3}, Proof: []*catalogv1.ProofOp{{Type: "t", Key: []byte{1}, Data: []byte{1, 2}}, nil}}
	if got, want := catalogv1.GasOf(m), uint64(catalogv1.Gas+catalogv1.GasPerByte*10); got != want {
		t.Fatalf("gas %d, want %d", got, want)
	}
}
