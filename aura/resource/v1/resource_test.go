package resourcev1_test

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
	"cosmossdk.io/log"
	"cosmossdk.io/store/metrics"
	"cosmossdk.io/store/rootmulti"
	storetypes "cosmossdk.io/store/types"
	dbm "github.com/cosmos/cosmos-db"
	"github.com/cosmos/cosmos-sdk/types/bech32"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	catalogv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/catalog/v1"
	resourcev1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/resource/v1"
)

// vectorsPath to wektory zapisu zasobu: podpisane treści i dowody wpisów i zapisów właścicieli, które
// czyta też Rust (`aura_chain_sdk::resource`); pisze je -update-resource.
const vectorsPath = "../../../testdata/resource/vectors.json"

var update = flag.Bool("update-resource", false, "write testdata/resource/vectors.json")

type (
	// Vectors to wektory rejestru zasobów.
	Vectors struct {
		Description string `json:"description"`
		Domain      string `json:"domain"`
		// PrivateKey to stały klucz testowy wektorów (z jawnego ziarna), Key jego klucz publiczny.
		PrivateKey string    `json:"private_key"`
		Key        string    `json:"key"`
		Writes     []Write   `json:"writes"`
		StoreKey   string    `json:"store_key"`
		Codes      Codes     `json:"codes"`
		Resources  []Proof   `json:"resources"`
		Owners     []Proof   `json:"owners"`
		Fields     []Refused `json:"fields"`
	}
	// Codes to kody odmów rejestru, które rozróżnia narzędzie.
	Codes struct {
		NotFound           uint32 `json:"not_found"`
		Disabled           uint32 `json:"disabled"`
		OwnerNotTopLevel   uint32 `json:"owner_not_top_level"`
		TooMany            uint32 `json:"too_many"`
		Fields             uint32 `json:"fields"`
		NotOwner           uint32 `json:"not_owner"`
		Fixed              uint32 `json:"fixed"`
		DescriptionVersion uint32 `json:"description_version"`
		State              uint32 `json:"state"`
		Unchanged          uint32 `json:"unchanged"`
		Deleted            uint32 `json:"deleted"`
	}
	// Entry to pola wpisu, wspólne dla treści i stanu.
	Entry struct {
		Owner              uint64 `json:"owner,string"`
		Payer              uint64 `json:"payer,string"`
		Type               string `json:"type"`
		Service            uint64 `json:"service,string"`
		State              string `json:"state"`
		DeleteFrom         uint64 `json:"delete_from,string"`
		DescriptionVersion uint64 `json:"description_version,string"`
		DescriptionHash    string `json:"description_hash"`
	}
	// Write to treść zapisu, jej bajty, domena z treścią i podpis.
	Write struct {
		Name                string `json:"name"`
		AuraChainID         string `json:"aura_chain_id"`
		MirrorboardsChainID string `json:"mirrorboards_chain_id"`
		ID                  uint64 `json:"id,string"`
		Entry               Entry  `json:"entry"`
		Sequence            uint64 `json:"sequence,string"`
		ExpiresAt           uint64 `json:"expires_at,string"`
		Sender              string `json:"sender"`
		Content             string `json:"content"`
		SignBytes           string `json:"sign_bytes"`
		Signature           string `json:"signature"`
	}
	// Refused to treść z polami, których nikt nie przyjmuje, z poprawną resztą.
	Refused struct {
		Name    string `json:"name"`
		Content string `json:"content"`
	}
	// Proof to dowód wpisu Number sprawdzany korzeniem Root: obecność Value albo, przy Value null,
	// brak. Resource i Owner to pola wpisu, gdy da się je przeczytać. Error to nazwa odmowy: proof
	// albo undecodable.
	Proof struct {
		Name     string          `json:"name"`
		Number   uint64          `json:"number,string"`
		Key      string          `json:"key"`
		Root     string          `json:"root"`
		Ops      []ProofOp       `json:"ops"`
		Value    *string         `json:"value"`
		Resource *StoredResource `json:"resource,omitempty"`
		Owner    *StoredOwner    `json:"owner,omitempty"`
		Error    string          `json:"error,omitempty"`
	}
	// ProofOp to operacja dowodu z kluczem i danymi w hex.
	ProofOp struct {
		Type string `json:"type"`
		Key  string `json:"key"`
		Data string `json:"data"`
	}
	// StoredResource to pola wpisu w magazynie.
	StoredResource struct {
		Entry               Entry  `json:"entry"`
		Sequence            uint64 `json:"sequence,string"`
		MirrorboardsChainID string `json:"mirrorboards_chain_id"`
		ClientID            string `json:"client_id"`
		Key                 string `json:"key"`
	}
	// StoredOwner to pola zapisów właściciela w magazynie.
	StoredOwner struct {
		Sequence            uint64 `json:"sequence,string"`
		Created             uint64 `json:"created,string"`
		MirrorboardsChainID string `json:"mirrorboards_chain_id"`
		MinIdentityHeight   uint64 `json:"min_identity_height,string"`
	}
)

var states = map[string]resourcev1.State{"open": resourcev1.State_STATE_OPEN, "closed": resourcev1.State_STATE_CLOSED}

func hash(text string) string {
	sum := sha256.Sum256([]byte(text))

	return hex.EncodeToString(sum[:])
}

func unhex(t *testing.T, text string) []byte {
	t.Helper()

	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}

	return data
}

// bucket to wpis otwartego zasobu, od którego odchodzą inne.
func bucket() Entry {
	return Entry{Owner: 10, Payer: 10, Type: "aura.xs3.v1.Bucket", Service: 12, State: "open", DescriptionVersion: 1, DescriptionHash: hash("a description")}
}

func closed(e Entry, from uint64) Entry {
	e.State, e.DeleteFrom = "closed", from

	return e
}

func content(t *testing.T, w Write) *resourcev1.WriteContent {
	t.Helper()

	return &resourcev1.WriteContent{
		AuraChainId: w.AuraChainID, MirrorboardsChainId: w.MirrorboardsChainID, Id: w.ID,
		Owner: w.Entry.Owner, Payer: w.Entry.Payer, Type: w.Entry.Type, Service: w.Entry.Service, State: states[w.Entry.State], DeleteFrom: w.Entry.DeleteFrom,
		DescriptionVersion: w.Entry.DescriptionVersion, DescriptionHash: unhex(t, w.Entry.DescriptionHash), Sequence: w.Sequence, ExpiresAt: w.ExpiresAt,
		Sender: w.Sender,
	}
}

func marshal(t *testing.T, message interface{ Marshal() ([]byte, error) }) []byte {
	t.Helper()

	data, err := message.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	return data
}

func buildVectors(t *testing.T) Vectors {
	t.Helper()

	seed := sha256.Sum256([]byte(resourcev1.WriteDomain + " vector key"))
	signer := secp256k1.PrivKeyFromBytes(seed[:])
	key := signer.PubKey().SerializeCompressed()

	// Konto, które wysyła zapisy wektorów: adres z ustalonych bajtów, bez klucza.
	account := sha256.Sum256([]byte(resourcev1.WriteDomain + " vector sender"))
	sender, err := bech32.ConvertAndEncode("akash", account[:20])
	if err != nil {
		t.Fatal(err)
	}
	from := Write{AuraChainID: "aura-localnet", MirrorboardsChainID: "mirrorboards-localnet", ExpiresAt: 1_797_500_000, Sender: sender}
	write := func(name string, id, sequence uint64, entry Entry) Write {
		w := from
		w.Name, w.ID, w.Sequence, w.Entry = name, id, sequence, entry
		raw := marshal(t, content(t, w))
		signBytes := catalogv1.SignBytes(resourcev1.WriteDomain, raw)
		digest := sha256.Sum256(signBytes)
		signature := ecdsa.Sign(signer, digest[:])
		r, s := signature.R(), signature.S()
		out := make([]byte, catalogv1.SignatureBytes)
		r.PutBytesUnchecked(out[:32])
		s.PutBytesUnchecked(out[32:])
		w.Content, w.SignBytes, w.Signature = hex.EncodeToString(raw), hex.EncodeToString(signBytes), hex.EncodeToString(out)

		return w
	}
	described := bucket()
	described.DescriptionVersion, described.DescriptionHash = 2, hash("another description")

	v := Vectors{
		Description: "The entry of a resource of a shared service in the registry of aura (FW-326). The identity key of the owner signs SHA-256(domain || content), r || s with a low s from RFC 6979; private_key is a fixed test key from a public seed; id 0 makes a new resource. fields: contents with fields no entry has. resources and owners: entries under their raw keys in the resource store as an ABCI query with prove=true gives them, the proven absence of one, and changed ones that must be refused. codes: the refusals of the module the tools tell apart. go test ./aura/resource/v1 -run TestVectors -args -update-resource writes this file.",
		Domain:      resourcev1.WriteDomain,
		PrivateKey:  hex.EncodeToString(signer.Serialize()),
		Key:         hex.EncodeToString(key),
		Writes: []Write{
			write("a new resource", 0, 0, bucket()),
			write("a new description", 1, 1, described),
			write("closed", 1, 2, closed(described, 1_798_000_000)),
			write("open again", 1, 3, described),
		},
		StoreKey: resourcev1.StoreKey,
		Codes: Codes{
			NotFound: resourcev1.ErrNotFound.ABCICode(), Disabled: resourcev1.ErrDisabled.ABCICode(), OwnerNotTopLevel: resourcev1.ErrOwnerNotTopLevel.ABCICode(),
			TooMany: resourcev1.ErrTooMany.ABCICode(), Fields: resourcev1.ErrFields.ABCICode(), NotOwner: resourcev1.ErrNotOwner.ABCICode(),
			Fixed: resourcev1.ErrFixed.ABCICode(), DescriptionVersion: resourcev1.ErrDescriptionVersion.ABCICode(), State: resourcev1.ErrState.ABCICode(),
			Unchanged: resourcev1.ErrUnchanged.ABCICode(), Deleted: resourcev1.ErrDeleted.ABCICode(),
		},
	}
	for _, c := range refusedFields() {
		w := v.Writes[0]
		changed := content(t, w)
		c.change(changed)
		v.Fields = append(v.Fields, Refused{Name: c.name, Content: hex.EncodeToString(marshal(t, changed))})
	}
	v.Resources, v.Owners = proofs(t, key)

	return v
}

type fieldChange struct {
	name   string
	change func(*resourcev1.WriteContent)
}

// refusedFields to zmiany, po których treść nowego zasobu przestaje być wpisem.
func refusedFields() []fieldChange {
	return []fieldChange{
		{"no owner", func(c *resourcev1.WriteContent) { c.Owner, c.Payer = 0, 0 }},
		{"another payer", func(c *resourcev1.WriteContent) { c.Payer++ }},
		{"no payer", func(c *resourcev1.WriteContent) { c.Payer = 0 }},
		{"no type", func(c *resourcev1.WriteContent) { c.Type = "" }},
		{"a type that is no service", func(c *resourcev1.WriteContent) { c.Type = "aura.xs3.v1" }},
		{"a type of version 2", func(c *resourcev1.WriteContent) { c.Type = "aura.xs3.v2.Bucket" }},
		{"no service", func(c *resourcev1.WriteContent) { c.Service = 0 }},
		{"no state", func(c *resourcev1.WriteContent) { c.State = resourcev1.State_STATE_UNSPECIFIED }},
		{"an unknown state", func(c *resourcev1.WriteContent) { c.State = 3 }},
		{"open with a time to delete from", func(c *resourcev1.WriteContent) { c.DeleteFrom = 1 }},
		{"closed without a time to delete from", func(c *resourcev1.WriteContent) { c.State = resourcev1.State_STATE_CLOSED }},
		{"the description version 0", func(c *resourcev1.WriteContent) { c.DescriptionVersion = 0 }},
		{"no description hash", func(c *resourcev1.WriteContent) { c.DescriptionHash = nil }},
		{"a description hash of 31 bytes", func(c *resourcev1.WriteContent) { c.DescriptionHash = c.DescriptionHash[:31] }},
		{"a description hash of 33 bytes", func(c *resourcev1.WriteContent) { c.DescriptionHash = append(bytes.Clone(c.DescriptionHash), 0) }},
	}
}

// proofs to dowody wpisów i zapisów właścicieli z magazynu rejestru obok innych magazynów węzła.
func proofs(t *testing.T, key []byte) (resources, owners []Proof) {
	t.Helper()

	store := rootmulti.NewStore(dbm.NewMemDB(), log.NewNopLogger(), metrics.NewNoOpMetrics())
	keys := map[string]*storetypes.KVStoreKey{}
	for _, name := range []string{"acc", catalogv1.StoreKey, resourcev1.StoreKey} {
		keys[name] = storetypes.NewKVStoreKey(name)
		store.MountStoreWithDB(keys[name], storetypes.StoreTypeIAVL, nil)
	}
	if err := store.LoadLatestVersion(); err != nil {
		t.Fatal(err)
	}
	raw := store.GetKVStore(keys[resourcev1.StoreKey])

	stored := func(entry Entry) resourcev1.Resource {
		return resourcev1.Resource{
			Owner: entry.Owner, Payer: entry.Payer, Type: entry.Type, Service: entry.Service, State: states[entry.State], DeleteFrom: entry.DeleteFrom,
			DescriptionVersion: entry.DescriptionVersion, DescriptionHash: unhex(t, entry.DescriptionHash),
			Sequence: 7, MirrorboardsChainId: "mirrorboards-localnet", ClientId: "07-tendermint-0", Key: key,
		}
	}
	good := map[uint64]Entry{1: bucket(), 2: closed(bucket(), 1_798_000_000), math.MaxUint64: bucket()}
	for number, entry := range good {
		resource := stored(entry)
		raw.Set(resourcev1.ResourceKey(number), marshal(t, &resource))
	}
	broken := []struct {
		name   string
		change func(*resourcev1.Resource)
	}{
		{"sequence 0", func(r *resourcev1.Resource) { r.Sequence = 0 }},
		{"no Mirrorboards chain", func(r *resourcev1.Resource) { r.MirrorboardsChainId = "" }},
		{"no client", func(r *resourcev1.Resource) { r.ClientId = "" }},
		{"a key of 32 bytes", func(r *resourcev1.Resource) { r.Key = key[:32] }},
		{"another payer", func(r *resourcev1.Resource) { r.Payer++ }},
		{"no state", func(r *resourcev1.Resource) { r.State = resourcev1.State_STATE_UNSPECIFIED }},
		{"closed without a time to delete from", func(r *resourcev1.Resource) { r.State = resourcev1.State_STATE_CLOSED }},
		{"open with a time to delete from", func(r *resourcev1.Resource) { r.DeleteFrom = 1 }},
	}
	for i, c := range broken {
		resource := stored(bucket())
		c.change(&resource)
		raw.Set(resourcev1.ResourceKey(uint64(20+i)), marshal(t, &resource))
	}
	raw.Set(resourcev1.ResourceKey(40), []byte{0xff, 0xff})

	owner := resourcev1.Owner{Sequence: 7, Created: 3, MirrorboardsChainId: "mirrorboards-localnet", MinIdentityHeight: 41}
	raw.Set(resourcev1.OwnerKey(10), marshal(t, &owner))
	raw.Set(resourcev1.OwnerKey(11), marshal(t, &resourcev1.Owner{Created: 3, MirrorboardsChainId: "mirrorboards-localnet"}))
	raw.Set(resourcev1.OwnerKey(12), marshal(t, &resourcev1.Owner{Sequence: 3, MirrorboardsChainId: "mirrorboards-localnet"}))
	raw.Set(resourcev1.OwnerKey(13), marshal(t, &resourcev1.Owner{Sequence: 3, Created: 1}))
	raw.Set(resourcev1.OwnerKey(14), []byte{0xff, 0xff})
	id := store.Commit()

	prove := func(name string, number uint64, at []byte, failure string) Proof {
		response, err := store.Query(&storetypes.RequestQuery{Path: "/" + resourcev1.StoreKey + "/key", Data: at, Height: id.Version, Prove: true})
		if err != nil {
			t.Fatal(err)
		}
		p := Proof{Name: name, Number: number, Key: hex.EncodeToString(at), Root: hex.EncodeToString(id.Hash), Error: failure}
		for _, op := range response.ProofOps.Ops {
			p.Ops = append(p.Ops, ProofOp{Type: op.Type, Key: hex.EncodeToString(op.Key), Data: hex.EncodeToString(op.Data)})
		}
		if len(response.Value) != 0 {
			value := hex.EncodeToString(response.Value)
			p.Value = &value
		}

		return p
	}
	resource := func(name string, number uint64, failure string) Proof {
		p := prove(name, number, resourcev1.ResourceKey(number), failure)
		if entry, ok := good[number]; ok && failure == "" {
			p.Resource = &StoredResource{Entry: entry, Sequence: 7, MirrorboardsChainID: "mirrorboards-localnet", ClientID: "07-tendermint-0", Key: hex.EncodeToString(key)}
		}

		return p
	}

	hidden := resource("a present resource is not absent", 1, "proof")
	hidden.Value = nil
	moved := resource("the entry of another resource", 1, "proof")
	moved.Number, moved.Key = 3, hex.EncodeToString(resourcev1.ResourceKey(3))
	forged := resource("an entry the proof does not prove", 1, "proof")
	forged.Value = resource("", 2, "").Value
	resources = []Proof{
		resource("an open resource", 1, ""), resource("a closed resource", 2, ""), resource("the largest number", math.MaxUint64, ""),
		resource("a resource that was never made", 3, ""), hidden, moved, forged,
	}
	for i, c := range broken {
		resources = append(resources, resource(c.name, uint64(20+i), "undecodable"))
	}
	resources = append(resources, resource("bytes that are not a resource", 40, "undecodable"))

	of := func(name string, number uint64, failure string) Proof {
		return prove(name, number, resourcev1.OwnerKey(number), failure)
	}
	written := of("an owner", 10, "")
	written.Owner = &StoredOwner{Sequence: 7, Created: 3, MirrorboardsChainID: "mirrorboards-localnet", MinIdentityHeight: 41}
	unseen := of("a present owner is not absent", 10, "proof")
	unseen.Value = nil
	owners = []Proof{
		written, of("an identity without a resource", 9, ""), unseen, of("an owner at sequence 0", 11, "undecodable"),
		of("an owner of no resource", 12, "undecodable"), of("an owner without a Mirrorboards chain", 13, "undecodable"), of("bytes that are not an owner", 14, "undecodable"),
	}

	return resources, owners
}

// Wektory rejestru są takie, jakie daje kod; podpisy przechodzą w swojej domenie, a w domenie
// wiązania nie.
func TestVectors(t *testing.T) {
	built := buildVectors(t)
	data, err := json.MarshalIndent(built, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if *update {
		if err := os.WriteFile(vectorsPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	written, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(written, data) {
		t.Fatalf("%s is not what the code gives; write it with -update-resource", filepath.Base(vectorsPath))
	}

	key := unhex(t, built.Key)
	for _, w := range built.Writes {
		raw, signature := unhex(t, w.Content), unhex(t, w.Signature)
		if err := catalogv1.VerifySignature(resourcev1.WriteDomain, key, raw, signature); err != nil {
			t.Errorf("%s: %v", w.Name, err)
		}
		if err := catalogv1.VerifySignature(catalogv1.BindingDomain, key, raw, signature); !errors.Is(err, catalogv1.ErrInvalidSignature) {
			t.Errorf("%s in the domain of bindings: %v", w.Name, err)
		}
		if err := resourcev1.CheckFields(content(t, w)); err != nil {
			t.Errorf("%s: %v", w.Name, err)
		}
	}
	for _, c := range built.Fields {
		var refused resourcev1.WriteContent
		if err := refused.Unmarshal(unhex(t, c.Content)); err != nil {
			t.Fatal(err)
		}
		if err := resourcev1.CheckFields(&refused); !errors.Is(err, resourcev1.ErrFields) {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
}

// Klucze wpisów i właścicieli to klucze, które keeper pisze kolekcjami collections.Map z Uint64Key.
func TestTheKeysAreTheKeysOfTheCollections(t *testing.T) {
	for _, number := range []uint64{0, 1, 256, math.MaxUint64} {
		for _, c := range []struct {
			prefix int
			key    []byte
		}{{resourcev1.ResourcesPrefix, resourcev1.ResourceKey(number)}, {resourcev1.OwnersPrefix, resourcev1.OwnerKey(number)}} {
			want, err := collections.EncodeKeyWithPrefix(collections.NewPrefix(c.prefix).Bytes(), collections.Uint64Key, number)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(c.key, want) {
				t.Errorf("the key %x, the collection writes %x", c.key, want)
			}
		}
	}
}

// Zapis ma te same granice kształtu i ten sam gaz co przypięcie, a największy mieści się w treści.
func TestAWriteHasTheShapeAndTheGasOfAPin(t *testing.T) {
	good := &resourcev1.MsgWriteRequest{Owner: 10, Content: []byte{1}, Signature: make([]byte, catalogv1.SignatureBytes), Proof: []*catalogv1.ProofOp{{}, {}}}
	if err := good.ValidateBasic(); err != nil {
		t.Fatal(err)
	}
	if got, want := catalogv1.GasOf(good), uint64(catalogv1.Gas+catalogv1.GasPerByte*(1+catalogv1.SignatureBytes)); got != want {
		t.Fatalf("gas %d, want %d", got, want)
	}
	good.Owner = 0
	if err := good.ValidateBasic(); !errors.Is(err, catalogv1.ErrInvalidMessage) {
		t.Fatalf("owner 0: %v", err)
	}

	longest := &resourcev1.WriteContent{
		AuraChainId: strings.Repeat("a", 50), MirrorboardsChainId: strings.Repeat("a", 50), Id: math.MaxUint64, Owner: math.MaxUint64, Payer: math.MaxUint64,
		Type: "aura." + strings.Repeat("a", 110) + ".v1.Service", Service: math.MaxUint64, State: resourcev1.State_STATE_CLOSED, DeleteFrom: math.MaxUint64,
		DescriptionVersion: math.MaxUint64, DescriptionHash: make([]byte, 32), Sequence: math.MaxUint64, ExpiresAt: math.MaxUint64,
	}
	if err := resourcev1.CheckFields(longest); err != nil {
		t.Fatal(err)
	}
	if size := len(marshal(t, longest)); size > catalogv1.MaxContentBytes {
		t.Fatalf("a content of %d bytes, the most is %d", size, catalogv1.MaxContentBytes)
	}
}
