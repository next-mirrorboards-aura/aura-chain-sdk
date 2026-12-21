package light_test

import (
	"encoding/hex"
	"fmt"
	"testing"

	"cosmossdk.io/collections"
	"cosmossdk.io/log"
	"cosmossdk.io/store/metrics"
	"cosmossdk.io/store/rootmulti"
	storetypes "cosmossdk.io/store/types"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	dbm "github.com/cosmos/cosmos-db"
	"github.com/cosmos/cosmos-sdk/codec"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	cryptocodec "github.com/cosmos/cosmos-sdk/crypto/codec"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	"github.com/cosmos/cosmos-sdk/runtime"
	sdk "github.com/cosmos/cosmos-sdk/types"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
)

const accountPath = "../../testdata/light/account.json"

// Accounts to dowody kont modułu auth aury (numer i sekwencja konta, z których `x` buduje
// transakcję, FW-296): prawdziwe dowody magazynu aury, jakie oddaje zapytanie ABCI z prove=true,
// konta zapisane keeperem auth, i ich przeróbki.
type Accounts struct {
	Description string        `json:"description"`
	Store       string        `json:"store"`
	Prefix      string        `json:"prefix"`
	Cases       []AccountCase `json:"cases"`
}

// AccountCase to dowód konta Address (klucz Key magazynu Store) z zapytania na wysokości
// zatwierdzenia o korzeniu Root: obecność Value albo, przy Value null, brak. Account to numer
// i sekwencja konta, gdy przypadek przechodzi i konto jest; Error to nazwa odmowy: proof,
// undecodable, kind albo address; Reason to przy proof powód z proof.Reason.
type AccountCase struct {
	Name    string    `json:"name"`
	Address string    `json:"address"`
	Key     string    `json:"key"`
	Root    string    `json:"root"`
	Ops     []ProofOp `json:"ops"`
	Value   *string   `json:"value"`
	Account *Account  `json:"account,omitempty"`
	Error   string    `json:"error,omitempty"`
	Reason  string    `json:"reason,omitempty"`
}

// Account to numer i sekwencja konta.
type Account struct {
	Number   uint64 `json:"number"`
	Sequence uint64 `json:"sequence"`
}

// accountStore to magazyn aury z magazynem auth obok innych magazynów węzła i kolekcja kont,
// którą keeper auth zapisuje konta: ten sam przedrostek, klucz sdk.AccAddressKey i wartość
// codec.CollInterfaceValue (keeper z indeksami nie wchodzi, bo wciąga flagę -update
// gotest.tools).
type accountStore struct {
	t        *testing.T
	store    *rootmulti.Store
	keys     map[string]*storetypes.KVStoreKey
	accounts collections.Map[sdk.AccAddress, sdk.AccountI]
	cdc      codec.Codec
}

func newAccountStore(t *testing.T) *accountStore {
	s := &accountStore{
		t:     t,
		store: rootmulti.NewStore(dbm.NewMemDB(), log.NewNopLogger(), metrics.NewNoOpMetrics()),
		keys:  map[string]*storetypes.KVStoreKey{},
	}
	for _, name := range []string{authtypes.StoreKey, "mirrorlink", "staking"} {
		s.keys[name] = storetypes.NewKVStoreKey(name)
		s.store.MountStoreWithDB(s.keys[name], storetypes.StoreTypeIAVL, nil)
	}
	if err := s.store.LoadLatestVersion(); err != nil {
		t.Fatal(err)
	}
	registry := codectypes.NewInterfaceRegistry()
	authtypes.RegisterInterfaces(registry)
	cryptocodec.RegisterInterfaces(registry)
	s.cdc = codec.NewProtoCodec(registry)
	sb := collections.NewSchemaBuilder(runtime.NewKVStoreService(s.keys[authtypes.StoreKey]))
	s.accounts = collections.NewMap(sb, authtypes.AddressStoreKeyPrefix, "accounts", sdk.AccAddressKey, codec.CollInterfaceValue[sdk.AccountI](s.cdc))
	if _, err := sb.Build(); err != nil {
		t.Fatal(err)
	}

	return s
}

func (s *accountStore) context() sdk.Context {
	return sdk.NewContext(s.store, cmtproto.Header{}, false, log.NewNopLogger())
}

// set zapisuje konto account tak jak keeper auth.
func (s *accountStore) set(ctx sdk.Context, account sdk.AccountI) {
	s.t.Helper()
	if err := s.accounts.Set(ctx, account.GetAddress(), account); err != nil {
		s.t.Fatal(err)
	}
}

// key to surowy klucz konta address w magazynie auth: przedrostek kolekcji kont i bajty adresu
// (collections.Map z sdk.AccAddressKey).
func (s *accountStore) key(address sdk.AccAddress) []byte {
	s.t.Helper()
	key, err := collections.EncodeKeyWithPrefix(authtypes.AddressStoreKeyPrefix, sdk.AccAddressKey, address)
	if err != nil {
		s.t.Fatal(err)
	}

	return key
}

func (s *accountStore) commit() (int64, string) {
	id := s.store.Commit()

	return id.Version, hex.EncodeToString(id.Hash)
}

// prove pyta magazyn auth o key z dowodem na wysokości height, jak zapytanie ABCI /store/acc/key.
func (s *accountStore) prove(key []byte, height int64) []ProofOp {
	s.t.Helper()
	response, err := s.store.Query(&storetypes.RequestQuery{
		Path:   fmt.Sprintf("/%s/key", authtypes.StoreKey),
		Data:   key,
		Height: height,
		Prove:  true,
	})
	if err != nil {
		s.t.Fatal(err)
	}
	ops := make([]ProofOp, 0, len(response.ProofOps.Ops))
	for _, op := range response.ProofOps.Ops {
		ops = append(ops, ProofOp{Type: op.Type, Key: hex.EncodeToString(op.Key), Data: hex.EncodeToString(op.Data)})
	}

	return ops
}

// stored to bajty wpisu konta address w magazynie auth.
func (s *accountStore) stored(address sdk.AccAddress) []byte {
	s.t.Helper()
	value := s.store.GetKVStore(s.keys[authtypes.StoreKey]).Get(s.key(address))
	if value == nil {
		s.t.Fatalf("no account %s in the store", address)
	}

	return value
}

func accountVectors(t *testing.T) Accounts {
	// Adresy kont aury mają przedrostek akash, jak w węźle aury.
	config := sdk.GetConfig()
	config.SetBech32PrefixForAccount("akash", "akashpub")
	t.Cleanup(func() { config.SetBech32PrefixForAccount(sdk.Bech32PrefixAccAddr, sdk.Bech32PrefixAccPub) })
	s := newAccountStore(t)
	ctx := s.context()
	hexed := func(data []byte) *string {
		text := hex.EncodeToString(data)

		return &text
	}
	address := func(seed byte) sdk.AccAddress {
		return sdk.AccAddress(secp256k1.GenPrivKeyFromSecret([]byte{seed}).PubKey().Address())
	}

	// Konto, które podpisało już 12 transakcji: z kluczem publicznym.
	signer := address(1)
	signed := authtypes.NewBaseAccount(signer, secp256k1.GenPrivKeyFromSecret([]byte{1}).PubKey(), 7, 12)
	s.set(ctx, signed)
	// Konto, które dostało środki, a nic nie podpisało: bez klucza, sekwencja 0.
	funded := address(2)
	s.set(ctx, authtypes.NewBaseAccount(funded, nil, 8, 0))
	// Konto modułu: nie konto osoby, `x` go nie używa.
	module := authtypes.NewEmptyModuleAccount("fee_collector")
	module.AccountNumber = 9
	s.set(ctx, module)
	// Konto zapisane pod kluczem innego adresu: wpis, którego adres nie jest kluczem.
	moved := address(3)
	other := authtypes.NewBaseAccount(address(4), nil, 10, 3)
	movedValue, err := s.cdc.MarshalInterface(sdk.AccountI(other))
	if err != nil {
		t.Fatal(err)
	}
	s.store.GetKVStore(s.keys[authtypes.StoreKey]).Set(s.key(moved), movedValue)
	// Konto z adresem pod innym przedrostkiem niż akash: te same bajty adresu, inny napis.
	foreign := address(7)
	foreignAccount := authtypes.NewBaseAccount(foreign, nil, 11, 1)
	foreignAccount.Address = sdk.MustBech32ifyAddressBytes("cosmos", foreign)
	foreignValue, err := s.cdc.MarshalInterface(sdk.AccountI(foreignAccount))
	if err != nil {
		t.Fatal(err)
	}
	s.store.GetKVStore(s.keys[authtypes.StoreKey]).Set(s.key(foreign), foreignValue)
	// Wpis, który nie jest kontem.
	broken := address(5)
	s.store.GetKVStore(s.keys[authtypes.StoreKey]).Set(s.key(broken), []byte{0xff, 0xff, 0xff})
	s.store.GetKVStore(s.keys["staking"]).Set([]byte{0x51}, []byte("params"))
	height, root := s.commit()

	moduleAddress := module.GetAddress()
	present := func(name string, account sdk.AccAddress, result *Account, failure string) AccountCase {
		return AccountCase{
			Name: name, Address: account.String(), Key: hex.EncodeToString(s.key(account)), Root: root,
			Ops: s.prove(s.key(account), height), Value: hexed(s.stored(account)), Account: result, Error: failure,
		}
	}
	cases := []AccountCase{
		present("an account that signed transactions", signer, &Account{Number: 7, Sequence: 12}, ""),
		present("an account that never signed", funded, &Account{Number: 8, Sequence: 0}, ""),
		present("a module account", moduleAddress, nil, "kind"),
		present("an account stored under the key of another address", moved, nil, "address"),
		present("an account with its address under another prefix", foreign, nil, "address"),
		present("bytes that are not an account", broken, nil, "undecodable"),
	}

	// Sekwencja podmieniona pod prawdziwym dowodem.
	forged := present("a sequence the proof does not prove", signer, nil, "proof")
	forgedValue, err := s.cdc.MarshalInterface(sdk.AccountI(authtypes.NewBaseAccount(signer, signed.GetPubKey(), 7, 11)))
	if err != nil {
		t.Fatal(err)
	}
	forged.Value = hexed(forgedValue)
	cases = append(cases, forged)

	// Dowód konta innego adresu podany jako dowód konta.
	another := present("the proof of another account", funded, nil, "proof")
	another.Address = signer.String()
	another.Key = hex.EncodeToString(s.key(signer))
	cases = append(cases, another)

	// Dowód konta innego adresu z kluczem operacji przepisanym na klucz pytanego konta: płytkie
	// sprawdzenie klucza operacji przechodzi, odmówić musi samo ICS-23.
	rewritten := present("the proof of another account with its op key rewritten", funded, nil, "proof")
	rewritten.Address = signer.String()
	rewritten.Key = hex.EncodeToString(s.key(signer))
	rewritten.Ops[0].Key = rewritten.Key
	cases = append(cases, rewritten)

	// Brak konta dowiedziony dowodem braku.
	absent := address(6)
	cases = append(cases, AccountCase{
		Name: "no account in the store", Address: absent.String(), Key: hex.EncodeToString(s.key(absent)),
		Root: root, Ops: s.prove(s.key(absent), height),
	})
	// Obecne konto podane jako brak.
	cases = append(cases, AccountCase{
		Name: "a present account is not absent", Address: signer.String(), Key: hex.EncodeToString(s.key(signer)),
		Root: root, Ops: s.prove(s.key(signer), height), Error: "proof",
	})
	// Dowód braku innego klucza z kluczem operacji przepisanym na obecne konto.
	neighbour := s.prove(s.key(absent), height)
	neighbour[0].Key = hex.EncodeToString(s.key(signer))
	cases = append(cases, AccountCase{
		Name: "the absence of another key is not the absence of a present account", Address: signer.String(),
		Key: hex.EncodeToString(s.key(signer)), Root: root, Ops: neighbour, Error: "proof",
	})

	// Prawdziwy dowód sprawdzany korzeniem innej wysokości: zmiana w innym magazynie zmienia
	// korzeń, a nie magazyn kont.
	s.store.GetKVStore(s.keys["staking"]).Set([]byte{0x51}, []byte("params of the next height"))
	_, next := s.commit()
	later := present("a proof checked with the root of another height", signer, nil, "proof")
	later.Ops = s.prove(s.key(signer), height)
	later.Root = next
	cases = append(cases, later)

	// Powód odmowy każdego dowodu, który musi odpaść: nazwa proof.Reason, ta sama w Go i w Rust.
	// Każdy przypadek z odmową proof ma powód i każdy powód ma przypadek.
	reasons := map[string]string{
		"a sequence the proof does not prove":                                "value_not_proven",
		"the proof of another account":                                       "key_operation",
		"the proof of another account with its op key rewritten":             "value_not_proven",
		"a present account is not absent":                                    "not_non_existence",
		"the absence of another key is not the absence of a present account": "absence_not_proven",
		"a proof checked with the root of another height":                    "store_not_in_root",
	}
	for i := range cases {
		if cases[i].Error != "proof" {
			continue
		}
		reason, ok := reasons[cases[i].Name]
		if !ok {
			t.Fatalf("no reason for %q", cases[i].Name)
		}
		cases[i].Reason = reason
		delete(reasons, cases[i].Name)
	}
	if len(reasons) != 0 {
		t.Fatalf("reasons without a case: %v", reasons)
	}

	return Accounts{
		Description: "Proofs of the accounts of the auth module of aura (the number and the sequence of the account " +
			"x builds a transaction with, FW-296), written as the auth keeper writes them, as an ABCI query with prove=true gives " +
			"them, and changed ones that must be refused. The key of an account is the prefix and the 20 bytes of its " +
			"address. Generated by go test ./aura/light -run TestAccountVectors -update.",
		Store:  authtypes.StoreKey,
		Prefix: hex.EncodeToString(authtypes.AddressStoreKeyPrefix),
		Cases:  cases,
	}
}

func TestAccountVectors(t *testing.T) {
	written(t, accountPath, accountVectors(t))
}
