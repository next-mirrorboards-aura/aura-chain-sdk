// Package market_test zapisuje wektory wpisów rynku najmów. Osobno od aura/light, bo typy Akasha
// pieczętują przedrostek adresów kont, a tamte wektory go zmieniają.
package market_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"testing"
	"time"

	"cosmossdk.io/collections"
	"cosmossdk.io/log"
	sdkmath "cosmossdk.io/math"
	"cosmossdk.io/store/metrics"
	"cosmossdk.io/store/rootmulti"
	storetypes "cosmossdk.io/store/types"
	"cosmossdk.io/x/feegrant"
	dbm "github.com/cosmos/cosmos-db"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/address"
	"github.com/cosmos/cosmos-sdk/x/authz"
	authzkeeper "github.com/cosmos/cosmos-sdk/x/authz/keeper"
	banktypes "github.com/cosmos/cosmos-sdk/x/bank/types"
	"github.com/cosmos/gogoproto/proto"

	auditv1 "pkg.akt.dev/go/node/audit/v1"
	certv1 "pkg.akt.dev/go/node/cert/v1"
	deploymentv1 "pkg.akt.dev/go/node/deployment/v1"
	deploymentv1beta4 "pkg.akt.dev/go/node/deployment/v1beta4"
	escrowmodule "pkg.akt.dev/go/node/escrow/module"
	escrowv1 "pkg.akt.dev/go/node/escrow/types/v1"
	depositgrant "pkg.akt.dev/go/node/escrow/v1"
	marketv1 "pkg.akt.dev/go/node/market/v1"
	marketv1beta5 "pkg.akt.dev/go/node/market/v1beta5"
	providerv1 "pkg.akt.dev/go/node/provider/v1beta4"
	attributesv1 "pkg.akt.dev/go/node/types/attributes/v1"
	depositv1 "pkg.akt.dev/go/node/types/deposit/v1"
)

var update = flag.Bool("update", false, "zapisz testdata/market/vectors.json od nowa")

const vectorsPath = "../../testdata/market/vectors.json"

// MarketVectors to wpisy rynku najmów pod jednym korzeniem Root, każdy z dowodem.
type MarketVectors struct {
	Description string       `json:"description"`
	Root        string       `json:"root"`
	Entries     []MarketCase `json:"entries"`
}

// MarketCase to wpis rodzaju Kind (deployment, lease, escrow, host, attributes, certificate,
// deposit_grant, fee_grant, least_deposits, bid, balance), o który pytają Owner, DSeq, Lease, Provider,
// Auditor, Serial (hex), Payer i Denom. Want to wpis przeczytany, null, gdy go nie ma, a Error
// nazywa powód, z którego `x` odmawia wpisu.
type MarketCase struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Owner    string `json:"owner,omitempty"`
	DSeq     uint64 `json:"dseq,omitempty"`
	GSeq     uint32 `json:"gseq,omitempty"`
	Lease    string `json:"lease,omitempty"`
	Provider string `json:"provider,omitempty"`
	Auditor  string `json:"auditor,omitempty"`
	Serial   string `json:"serial,omitempty"`
	Payer    string `json:"payer,omitempty"`
	Denom    string `json:"denom,omitempty"`

	Proof Proof  `json:"proof"`
	Want  any    `json:"want"`
	Error string `json:"error,omitempty"`
}

// Proof to wpis Key magazynu Store z operacjami dowodu, jak z zapytania ABCI z prove=true: wartość
// Value albo, przy Value null, brak.
type Proof struct {
	Store string    `json:"store"`
	Key   string    `json:"key"`
	Ops   []ProofOp `json:"ops"`
	Value *string   `json:"value"`
}

// ProofOp to operacja dowodu z kluczem i danymi w hex.
type ProofOp struct {
	Type string `json:"type"`
	Key  string `json:"key"`
	Data string `json:"data"`
}

// marketStores to magazyny modułów Akasha i Cosmosa, z których czyta `x`.
var marketStores = []string{
	deploymentv1.StoreKey, marketv1.StoreKey, escrowmodule.StoreKey, auditv1.StoreKey, providerv1.StoreKey,
	certv1.StoreKey, authzkeeper.StoreKey, feegrant.StoreKey, banktypes.StoreKey,
}

// Klucze jak w modułach węzła: kolekcje wdrożeń i najmów (x/deployment/keeper/keys,
// x/market/keeper/keys), konta x/escrow, providerzy, audytorzy i certyfikaty x/provider, x/audit
// i x/cert. Test węzła
// aury (`app/market_vectors_test.go`) czyta te wpisy prawdziwymi keeperami.
func deploymentKey(t *testing.T, id deploymentv1.DeploymentID) []byte {
	t.Helper()
	codec := collections.PairKeyCodec(collections.StringKey, collections.Uint64Key)
	key, err := collections.EncodeKeyWithPrefix([]byte{0x11, 0x01}, codec, collections.Join(id.Owner, id.DSeq))
	if err != nil {
		t.Fatal(err)
	}

	return key
}

// groupKey to klucz grupy w x/deployment: przedrostek 0x12 0x01 i trójka (owner, dseq, gseq).
func groupKey(t *testing.T, id deploymentv1.GroupID) []byte {
	t.Helper()
	codec := collections.TripleKeyCodec(collections.StringKey, collections.Uint64Key, collections.Uint32Key)
	key, err := collections.EncodeKeyWithPrefix([]byte{0x12, 0x01}, codec, collections.Join3(id.Owner, id.DSeq, id.GSeq))
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func leaseKey(t *testing.T, id marketv1.LeaseID) []byte {
	t.Helper()

	return orderKey(t, []byte{0x13, 0x02}, id)
}

// orderKey to klucz najmu albo oferty, która ma ten sam numer.
func orderKey(t *testing.T, prefix []byte, id marketv1.LeaseID) []byte {
	t.Helper()
	codec := collections.PairKeyCodec(
		collections.QuadKeyCodec(collections.StringKey, collections.Uint64Key, collections.Uint32Key, collections.Uint32Key),
		collections.PairKeyCodec(collections.StringKey, collections.Uint32Key),
	)
	key, err := collections.EncodeKeyWithPrefix(prefix, codec, collections.Join(
		collections.Join4(id.Owner, id.DSeq, id.GSeq, id.OSeq), collections.Join(id.Provider, id.BSeq)))
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func balanceKey(t *testing.T, account sdk.AccAddress, denom string) []byte {
	t.Helper()
	codec := collections.PairKeyCodec(sdk.AccAddressKey, collections.StringKey)
	key, err := collections.EncodeKeyWithPrefix(banktypes.BalancesPrefix, codec, collections.Join(account, denom))
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func escrowKey(id deploymentv1.DeploymentID) []byte {
	account := id.ToEscrowAccountID()

	return append([]byte{0x11, 0x00, byte(escrowv1.StateOpen)}, "/"+account.Key()...)
}

func providerKey(id sdk.AccAddress) []byte {
	return append(providerv1.ProviderPrefix(), address.MustLengthPrefix(id)...)
}

func attributesKey(provider, auditor sdk.AccAddress) []byte {
	key := append(auditv1.PrefixProviderID(), address.MustLengthPrefix(provider)...)

	return append(key, address.MustLengthPrefix(auditor)...)
}

func certificateKey(owner sdk.AccAddress, serial []byte) []byte {
	key := append([]byte{0x11, 0x01}, address.MustLengthPrefix(owner)...)

	return append(append(key, byte(len(serial))), serial...)
}

// depositGrantKey to klucz przydziału w x/authz (GrantStoreKey z x/authz/keeper/keys).
func depositGrantKey(granter, grantee sdk.AccAddress) []byte {
	key := append([]byte{0x01}, address.MustLengthPrefix(granter)...)
	key = append(key, address.MustLengthPrefix(grantee)...)

	return append(key, (&depositgrant.DepositAuthorization{}).MsgTypeURL()...)
}

func marketVectors(t *testing.T) MarketVectors {
	store := rootmulti.NewStore(dbm.NewMemDB(), log.NewNopLogger(), metrics.NewNoOpMetrics())
	keys := map[string]*storetypes.KVStoreKey{}
	for _, name := range append([]string{"acc", "staking"}, marketStores...) {
		keys[name] = storetypes.NewKVStoreKey(name)
		store.MountStoreWithDB(keys[name], storetypes.StoreTypeIAVL, nil)
	}
	if err := store.LoadLatestVersion(); err != nil {
		t.Fatal(err)
	}

	account := func(seed byte) sdk.AccAddress {
		return sdk.AccAddress(secp256k1.GenPrivKeyFromSecret([]byte{seed}).PubKey().Address())
	}
	owner, provider, auditor, silent := account(1), account(2), account(3), account(4)
	hash := make([]byte, 32)
	for i := range hash {
		hash[i] = byte(i)
	}

	type asked struct {
		MarketCase
		key []byte
	}
	var cases []asked
	// ask pyta o klucz key i, gdy value nie jest puste, zapisuje je pod nim.
	ask := func(c MarketCase, in string, key, value []byte) {
		if len(value) != 0 {
			store.GetKVStore(keys[in]).Set(key, value)
		}
		c.Proof.Store = in
		cases = append(cases, asked{c, key})
	}
	// put to ask z wpisem w proto; nil to brak wpisu.
	put := func(c MarketCase, in string, key []byte, entry proto.Message) {
		var value []byte
		if entry != nil {
			var err error
			if value, err = proto.Marshal(entry); err != nil {
				t.Fatal(err)
			}
		}
		ask(c, in, key, value)
	}

	deployment := func(name string, dseq uint64, want any, refused string, entry *deploymentv1.Deployment) {
		id := deploymentv1.DeploymentID{Owner: owner.String(), DSeq: dseq}
		c := MarketCase{Name: name, Kind: "deployment", Owner: id.Owner, DSeq: dseq, Want: want, Error: refused}
		if entry == nil {
			put(c, deploymentv1.StoreKey, deploymentKey(t, id), nil)

			return
		}
		if entry.ID.Owner == "" {
			entry.ID = id
		}
		put(c, deploymentv1.StoreKey, deploymentKey(t, id), entry)
	}
	manifest := hex.EncodeToString(hash)
	deployment("an active deployment", 7, map[string]any{"active": true, "manifest_hash": manifest}, "",
		&deploymentv1.Deployment{State: deploymentv1.DeploymentActive, Hash: hash, CreatedAt: 5})
	deployment("a closed deployment", 8, map[string]any{"active": false, "manifest_hash": manifest}, "",
		&deploymentv1.Deployment{State: deploymentv1.DeploymentClosed, Hash: hash, CreatedAt: 5})
	deployment("no deployment", 9, nil, "", nil)
	deployment("a deployment without a state", 10, nil, "undecodable", &deploymentv1.Deployment{Hash: hash})
	deployment("a short hash", 11, nil, "undecodable", &deploymentv1.Deployment{State: deploymentv1.DeploymentActive, Hash: hash[:31]})
	deployment("another deployment", 12, nil, "another_entry", &deploymentv1.Deployment{
		ID: deploymentv1.DeploymentID{Owner: owner.String(), DSeq: 13}, State: deploymentv1.DeploymentActive, Hash: hash,
	})

	// Grupa mówi, co najemca zamówił: jej atrybuty x czyta po nazwie, bez oceny.
	group := func(name string, gseq uint32, want any, refused string, entry *deploymentv1beta4.Group) {
		id := deploymentv1.GroupID{Owner: owner.String(), DSeq: 7, GSeq: gseq}
		c := MarketCase{Name: name, Kind: "group", Owner: id.Owner, DSeq: id.DSeq, GSeq: gseq, Want: want, Error: refused}
		if entry == nil {
			put(c, deploymentv1.StoreKey, groupKey(t, id), nil)

			return
		}
		if entry.ID.Owner == "" {
			entry.ID = id
		}
		put(c, deploymentv1.StoreKey, groupKey(t, id), entry)
	}
	ordered := func(state deploymentv1beta4.Group_State, attributes ...string) *deploymentv1beta4.Group {
		spec := deploymentv1beta4.GroupSpec{Name: "aura"}
		for i := 0; i < len(attributes); i += 2 {
			spec.Requirements.Attributes = append(spec.Requirements.Attributes, attributesv1.Attribute{Key: attributes[i], Value: attributes[i+1]})
		}

		return &deploymentv1beta4.Group{State: state, GroupSpec: spec, CreatedAt: 5}
	}
	placed := func(state string, attributes map[string]string) any {
		return map[string]any{"state": state, "attributes": attributes}
	}
	confidential := map[string]string{"tee/type": "cpu"}
	group("a confidential group", 1, placed("open", confidential), "", ordered(deploymentv1beta4.GroupOpen, "tee/type", "cpu"))
	group("a confidential group with a connector", 2, placed("open", map[string]string{"tee/type": "cpu", "aura/connector": "true"}), "",
		ordered(deploymentv1beta4.GroupOpen, "aura/connector", "true", "tee/type", "cpu"))
	group("a group without tee/type", 3, placed("open", map[string]string{"aura/connector": "true"}), "",
		ordered(deploymentv1beta4.GroupOpen, "aura/connector", "true"))
	group("a group with an unknown tee/type", 4, placed("open", map[string]string{"tee/type": "enclave"}), "",
		ordered(deploymentv1beta4.GroupOpen, "tee/type", "enclave"))
	group("a group without attributes", 5, placed("open", map[string]string{}), "", ordered(deploymentv1beta4.GroupOpen))
	group("a paused group", 6, placed("paused", confidential), "", ordered(deploymentv1beta4.GroupPaused, "tee/type", "cpu"))
	group("a group without funds", 7, placed("insufficient_funds", confidential), "",
		ordered(deploymentv1beta4.GroupInsufficientFunds, "tee/type", "cpu"))
	group("a closed group", 8, placed("closed", confidential), "", ordered(deploymentv1beta4.GroupClosed, "tee/type", "cpu"))
	group("no group", 9, nil, "", nil)
	group("a group without a state", 10, nil, "undecodable", ordered(deploymentv1beta4.GroupStateInvalid, "tee/type", "cpu"))
	group("a group with tee/type twice", 11, nil, "undecodable", ordered(deploymentv1beta4.GroupOpen, "tee/type", "cpu", "tee/type", "enclave"))
	another := ordered(deploymentv1beta4.GroupOpen, "tee/type", "cpu")
	another.ID = deploymentv1.GroupID{Owner: owner.String(), DSeq: 7, GSeq: 13}
	group("another group", 12, nil, "another_entry", another)

	price := sdk.NewDecCoinFromDec("uact", sdkmath.LegacyMustNewDecFromStr("5096.25"))
	lease := func(name string, dseq uint64, state marketv1.Lease_State, want any, refused string, change func(*marketv1.Lease)) {
		id := marketv1.LeaseID{Owner: owner.String(), DSeq: dseq, GSeq: 1, OSeq: 2, Provider: provider.String()}
		c := MarketCase{Name: name, Kind: "lease", Lease: id.String(), Want: want, Error: refused}
		if change == nil {
			put(c, marketv1.StoreKey, leaseKey(t, id), nil)

			return
		}
		entry := marketv1.Lease{ID: id, State: state, Price: price, CreatedAt: 6}
		change(&entry)
		put(c, marketv1.StoreKey, leaseKey(t, id), &entry)
	}
	same := func(*marketv1.Lease) {}
	leased := func(state string, more ...any) any {
		want := map[string]any{"state": state, "denom": "uact", "amount": "5096250000000000000000"}
		for i := 0; i < len(more); i += 2 {
			want[more[i].(string)] = more[i+1]
		}

		return want
	}
	lease("an active lease", 7, marketv1.LeaseActive, leased("active"), "", same)
	lease("a lease its provider ends", 17, marketv1.LeaseReclaiming, leased("reclaiming", "deadline", 1_800_086_400), "", func(l *marketv1.Lease) {
		l.Reclamation = &marketv1.Reclamation{
			Window: 24 * time.Hour, StartedAt: 30, Deadline: 1_800_086_400, Reason: marketv1.LeaseClosedReasonDecommissioned,
		}
	})
	lease("a lease that ends at no time", 19, marketv1.LeaseReclaiming, nil, "undecodable", func(l *marketv1.Lease) {
		l.Reclamation = &marketv1.Reclamation{Window: 24 * time.Hour}
	})
	lease("a lease without funds", 18, marketv1.LeaseInsufficientFunds, leased("insufficient_funds"), "", same)
	lease("a lease its tenant closed", 8, marketv1.LeaseClosed, leased("closed", "by", "tenant"), "", func(l *marketv1.Lease) {
		l.ClosedOn, l.Reason = 9, marketv1.LeaseClosedReasonOwner
	})
	lease("a lease its provider closed", 20, marketv1.LeaseClosed, leased("closed", "by", "provider"), "", func(l *marketv1.Lease) {
		l.ClosedOn, l.Reason = 9, marketv1.LeaseClosedReasonUnstable
	})
	// Ten sam powód zapisuje zamknięcie wdrożenia przez najemcę (test TestWhoClosesALease węzła).
	lease("a lease closed with its deployment", 21, marketv1.LeaseClosed, leased("closed", "by", "unknown"), "", func(l *marketv1.Lease) {
		l.ClosedOn, l.Reason = 9, marketv1.LeaseClosedReasonUnspecified
	})
	lease("no lease", 9, marketv1.LeaseStateInvalid, nil, "", nil)
	lease("a lease without a state", 10, marketv1.LeaseStateInvalid, nil, "undecodable", same)
	lease("a negative price", 11, marketv1.LeaseActive, nil, "undecodable", func(l *marketv1.Lease) {
		l.Price.Amount = l.Price.Amount.Neg()
	})
	lease("another lease", 12, marketv1.LeaseActive, nil, "another_entry", func(l *marketv1.Lease) { l.ID.GSeq = 2 })

	escrow := func(name string, dseq uint64, want any, refused string, entry *escrowv1.AccountState) {
		id := deploymentv1.DeploymentID{Owner: owner.String(), DSeq: dseq}
		c := MarketCase{Name: name, Kind: "escrow", Owner: id.Owner, DSeq: dseq, Want: want, Error: refused}
		if entry == nil {
			put(c, escrowmodule.StoreKey, escrowKey(id), nil)

			return
		}
		if entry.Owner == "" {
			entry.Owner = owner.String()
		}
		put(c, escrowmodule.StoreKey, escrowKey(id), entry)
	}
	balance := func(denom, amount string) escrowv1.Balance {
		return escrowv1.Balance{Denom: denom, Amount: sdkmath.LegacyMustNewDecFromStr(amount)}
	}
	coin := func(denom, amount string) sdk.DecCoin {
		return sdk.DecCoin{Denom: denom, Amount: sdkmath.LegacyMustNewDecFromStr(amount)}
	}
	escrow("an open account", 7, map[string]any{
		"settled_at": 40, "funds": map[string]string{"uact": "1000000500000000000000000", "uakt": "0"},
		"deposits": []map[string]any{
			{"owner": provider.String(), "granted": true, "denom": "uact", "amount": "1000000500000000000000000"},
			{"owner": owner.String(), "granted": false, "denom": "uakt", "amount": "0"},
		},
	}, "", &escrowv1.AccountState{
		State: escrowv1.StateOpen, SettledAt: 40,
		Funds: []escrowv1.Balance{balance("uact", "1000000.5"), balance("uakt", "0")},
		Deposits: []escrowv1.Depositor{
			{Owner: provider.String(), Height: 7, Source: depositv1.SourceGrant, Balance: coin("uact", "1000000.5")},
			{Owner: owner.String(), Height: 8, Source: depositv1.SourceBalance, Balance: coin("uakt", "0")},
		},
	})
	escrow("a deposit without a source", 15, nil, "undecodable", &escrowv1.AccountState{
		State: escrowv1.StateOpen, SettledAt: 40, Funds: []escrowv1.Balance{balance("uact", "1")},
		Deposits: []escrowv1.Depositor{{Owner: owner.String(), Balance: coin("uact", "1")}},
	})
	escrow("no open account", 9, nil, "", nil)
	// Najem opłaciło uakt, a dług w uact został (settleFromAktFallback w x/escrow).
	escrow("an open account in debt", 10, map[string]any{
		"settled_at": 40, "funds": map[string]string{"uact": "0", "uakt": "7000000000000000000"}, "deposits": []any{},
	}, "", &escrowv1.AccountState{
		State: escrowv1.StateOpen, SettledAt: 40, Funds: []escrowv1.Balance{balance("uact", "-200"), balance("uakt", "7")},
	})
	escrow("an open account with nothing left", 14, map[string]any{
		"settled_at": 40, "funds": map[string]string{"uact": "0"}, "deposits": []any{},
	}, "", &escrowv1.AccountState{
		State: escrowv1.StateOpen, SettledAt: 40, Funds: []escrowv1.Balance{balance("uact", "0")},
	})
	escrow("one denom twice", 11, nil, "undecodable", &escrowv1.AccountState{
		State: escrowv1.StateOpen, SettledAt: 40, Funds: []escrowv1.Balance{balance("uact", "1"), balance("uact", "2")},
	})
	escrow("a closed account under the key of an open one", 12, nil, "another_entry", &escrowv1.AccountState{State: escrowv1.StateClosed, SettledAt: 40})
	escrow("the account of another owner", 13, nil, "another_entry", &escrowv1.AccountState{
		Owner: provider.String(), State: escrowv1.StateOpen, SettledAt: 40,
	})

	host := func(name string, of sdk.AccAddress, want any, refused string, entry proto.Message) {
		put(MarketCase{Name: name, Kind: "host", Provider: of.String(), Want: want, Error: refused}, providerv1.StoreKey, providerKey(of), entry)
	}
	host("a provider", provider, "https://provider.example:8443", "", &providerv1.Provider{Owner: provider.String(), HostURI: "https://provider.example:8443"})
	host("no provider", silent, nil, "", nil)
	host("another provider", auditor, nil, "another_entry", &providerv1.Provider{Owner: provider.String(), HostURI: "https://provider.example:8443"})

	attributes := func(name string, of sdk.AccAddress, want any, refused string, entry proto.Message) {
		put(MarketCase{Name: name, Kind: "attributes", Provider: of.String(), Auditor: auditor.String(), Want: want, Error: refused},
			auditv1.StoreKey, attributesKey(of, auditor), entry)
	}
	attributes("the attributes an auditor signed", provider, map[string]string{"region": "localnet", "aura-guard/aura": "10.0.0.1:26657"}, "",
		&auditv1.AuditedAttributesStore{Attributes: attributesv1.Attributes{
			{Key: "aura-guard/aura", Value: "10.0.0.1:26657"}, {Key: "region", Value: "localnet"},
		}})
	attributes("no attributes of the auditor", silent, nil, "", nil)
	attributes("one key twice", owner, nil, "undecodable", &auditv1.AuditedAttributesStore{Attributes: attributesv1.Attributes{
		{Key: "region", Value: "a"}, {Key: "region", Value: "b"},
	}})

	der := bytes.Repeat([]byte{0x30, 0x82, 0x01, 0xfb}, 40)
	armored := pem.EncodeToMemory(&pem.Block{Type: certv1.PemBlkTypeCertificate, Bytes: der})
	certificate := func(name string, serial byte, want any, refused string, entry proto.Message) {
		// Numer jak u Akasha: czas w nanosekundach, tu z innym ostatnim bajtem.
		number := []byte{0x18, 0xfa, 0xe2, 0x73, 0x00, 0x00, 0x00, serial}
		put(MarketCase{Name: name, Kind: "certificate", Provider: provider.String(), Serial: hex.EncodeToString(number), Want: want, Error: refused},
			certv1.StoreKey, certificateKey(provider, number), entry)
	}
	certificate("a certificate of a provider", 1, hex.EncodeToString(der), "", &certv1.Certificate{State: certv1.CertificateValid, Cert: armored})
	certificate("no certificate of this number", 2, nil, "", nil)
	certificate("a revoked certificate under the key of a valid one", 3, nil, "another_entry", &certv1.Certificate{State: certv1.CertificateRevoked, Cert: armored})
	certificate("a certificate that is not PEM", 4, nil, "undecodable", &certv1.Certificate{State: certv1.CertificateValid, Cert: der})
	certificate("an empty certificate", 5, nil, "undecodable", &certv1.Certificate{
		State: certv1.CertificateValid, Cert: pem.EncodeToMemory(&pem.Block{Type: certv1.PemBlkTypeCertificate}),
	})
	certificate("two certificates", 6, nil, "undecodable", &certv1.Certificate{State: certv1.CertificateValid, Cert: append(append([]byte{}, armored...), armored...)})

	grants(t, put, owner, account)

	put(MarketCase{Name: "the least deposits", Kind: "least_deposits", Want: map[string]string{"uact": "500000", "uakt": "500000"}},
		deploymentv1.StoreKey, []byte{0x14, 0x00}, &deploymentv1beta4.Params{MinDeposits: sdk.NewCoins(
			sdk.NewInt64Coin("uakt", 500_000), sdk.NewInt64Coin("uact", 500_000),
		)})

	bid := func(name string, dseq uint64, state marketv1beta5.Bid_State, want any, refused string, change func(*marketv1beta5.Bid)) {
		id := marketv1.LeaseID{Owner: owner.String(), DSeq: dseq, GSeq: 1, OSeq: 1, Provider: provider.String()}
		c := MarketCase{Name: name, Kind: "bid", Lease: id.String(), Want: want, Error: refused}
		key := orderKey(t, []byte{0x12, 0x02}, id)
		if change == nil {
			put(c, marketv1.StoreKey, key, nil)

			return
		}
		entry := marketv1beta5.Bid{ID: id.BidID(), State: state, Price: price, CreatedAt: 6}
		change(&entry)
		put(c, marketv1.StoreKey, key, &entry)
	}
	unchanged := func(*marketv1beta5.Bid) {}
	offered := func(open bool) any {
		return map[string]any{"open": open, "denom": "uact", "amount": "5096250000000000000000"}
	}
	bid("an open bid", 7, marketv1beta5.BidOpen, offered(true), "", unchanged)
	bid("a bid that became a lease", 8, marketv1beta5.BidActive, offered(false), "", unchanged)
	bid("a bid that lost", 14, marketv1beta5.BidLost, offered(false), "", unchanged)
	bid("a closed bid", 15, marketv1beta5.BidClosed, offered(false), "", unchanged)
	bid("no bid", 9, marketv1beta5.BidStateInvalid, nil, "", nil)
	bid("a bid without a state", 10, marketv1beta5.BidStateInvalid, nil, "undecodable", unchanged)
	bid("another bid", 12, marketv1beta5.BidOpen, nil, "another_entry", func(b *marketv1beta5.Bid) { b.ID.DSeq = 13 })

	held := func(name string, of sdk.AccAddress, denom string, want any, refused, value string) {
		ask(MarketCase{Name: name, Kind: "balance", Owner: of.String(), Denom: denom, Want: want, Error: refused},
			banktypes.StoreKey, balanceKey(t, of, denom), []byte(value))
	}
	whole, err := sdkmath.NewInt(1_000_000_007).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	held("a balance", owner, "uact", "1000000007", "", string(whole))
	held("a balance of nothing", owner, "uakt", "0", "", "")
	held("a balance that is no number", provider, "uact", nil, "undecodable", "-1")

	commit := store.Commit()
	vectors := MarketVectors{
		Description: "Entries of the market of aura under one root, each with its proof as an ABCI query with prove=true " +
			"gives it: deployments, the groups of a deployment, leases, open escrow accounts, hosts and certificates of providers, the attributes an auditor signed, " +
			"the least deposits, the grants an account pays its deposits and fees from, bids and balances. " +
			"want is the entry read, null when it is proven absent; amounts are times 10^18; a debt is 0; " +
			"error is why x refuses an entry. Generated by go test ./aura/market -update from the " +
			"types of Akash; the node of aura reads the same entries with its keepers.",
		Root: hex.EncodeToString(commit.Hash),
	}
	for _, c := range cases {
		c.Proof = prove(t, store, c.Proof.Store, c.key, commit.Version)
		// Brak salda to saldo zero.
		absent := (c.Want == nil && c.Error == "") || (c.Kind == "balance" && c.Want == "0")
		if (c.Proof.Value == nil) != absent {
			t.Fatalf("%s: the entry is %v", c.Name, c.Proof.Value)
		}
		vectors.Entries = append(vectors.Entries, c.MarketCase)
	}

	return vectors
}

// grants dopisuje przydziały depozytu i granty opłat, które płatnicy dali kontu owner: każdy
// przypadek ma swojego płatnika.
func grants(t *testing.T, put func(MarketCase, string, []byte, proto.Message), owner sdk.AccAddress, account func(byte) sdk.AccAddress) {
	t.Helper()

	expires := time.Unix(1_800_000_000, 0).UTC()
	deposit := func(name string, payer byte, want any, refused string, authorization authz.Authorization, expiration *time.Time) {
		c := MarketCase{Name: name, Kind: "deposit_grant", Owner: owner.String(), Payer: account(payer).String(), Want: want, Error: refused}
		key := depositGrantKey(account(payer), owner)
		if authorization == nil {
			put(c, authzkeeper.StoreKey, key, nil)

			return
		}
		grant, err := authz.NewGrant(time.Unix(1, 0), authorization, expiration)
		if err != nil {
			t.Fatal(err)
		}
		put(c, authzkeeper.StoreKey, key, &grant)
	}
	deployments := depositgrant.DepositAuthorizationScopes{depositgrant.DepositScopeDeployment}
	uact := func(amount int64) sdk.Coins { return sdk.NewCoins(sdk.NewInt64Coin("uact", amount)) }
	deposit("a deposit grant", 20, map[string]any{"deployments": true, "limits": map[string]string{"uact": "20000000"}, "expires_at": 1_800_000_000}, "",
		depositgrant.NewDepositAuthorization(deployments, uact(20_000_000)), &expires)
	deposit("a deposit grant without an end", 21, map[string]any{"deployments": true, "limits": map[string]string{"uact": "1"}, "expires_at": nil}, "",
		depositgrant.NewDepositAuthorization(deployments, uact(1)), nil)
	deposit("a deposit grant for bids", 22, map[string]any{"deployments": false, "limits": map[string]string{"uact": "5"}, "expires_at": 1_800_000_000}, "",
		depositgrant.NewDepositAuthorization(depositgrant.DepositAuthorizationScopes{depositgrant.DepositScopeBid}, uact(5)), &expires)
	// Stare pole limitu łańcuch dolicza do limitów przy pierwszej wpłacie.
	deposit("a deposit grant with the old limit", 23, map[string]any{"deployments": true, "limits": map[string]string{"uact": "7", "uakt": "3"}, "expires_at": 1_800_000_000}, "",
		&depositgrant.DepositAuthorization{Scopes: deployments, SpendLimit: sdk.NewInt64Coin("uact", 2), SpendLimits: sdk.NewCoins(
			sdk.NewInt64Coin("uact", 5), sdk.NewInt64Coin("uakt", 3),
		)}, &expires)
	deposit("no deposit grant", 24, nil, "", nil, nil)
	deposit("another authorization", 25, nil, "undecodable", authz.NewGenericAuthorization("/cosmos.bank.v1beta1.MsgSend"), &expires)
	deposit("one limit twice", 26, nil, "undecodable", &depositgrant.DepositAuthorization{
		Scopes: deployments, SpendLimit: sdk.NewInt64Coin("uakt", 0), SpendLimits: append(uact(1), uact(2)...),
	}, &expires)

	fees := func(name string, payer byte, want any, refused string, allowance feegrant.FeeAllowanceI, change func(*feegrant.Grant)) {
		granter := account(payer)
		c := MarketCase{Name: name, Kind: "fee_grant", Owner: owner.String(), Payer: granter.String(), Want: want, Error: refused}
		if allowance == nil {
			put(c, feegrant.StoreKey, feegrant.FeeAllowanceKey(granter, owner), nil)

			return
		}
		grant, err := feegrant.NewGrant(granter, owner, allowance)
		if err != nil {
			t.Fatal(err)
		}
		if change != nil {
			change(&grant)
		}
		put(c, feegrant.StoreKey, feegrant.FeeAllowanceKey(granter, owner), &grant)
	}
	uakt := func(amount int64) sdk.Coins { return sdk.NewCoins(sdk.NewInt64Coin("uakt", amount)) }
	of := func(messages []string, periodic *feegrant.PeriodicAllowance) feegrant.FeeAllowanceI {
		allowed, err := feegrant.NewAllowedMsgAllowance(periodic, messages)
		if err != nil {
			t.Fatal(err)
		}

		return allowed
	}
	fresh := func() *feegrant.PeriodicAllowance {
		return &feegrant.PeriodicAllowance{
			Basic: feegrant.BasicAllowance{SpendLimit: uakt(30_000_000)}, Period: 24 * time.Hour, PeriodSpendLimit: uakt(1_000_000),
		}
	}
	fees("a fee grant nobody used", 20, map[string]any{
		"denom": "uakt", "left": "30000000", "period_limit": "1000000", "period_left": "0", "period_ends_at": -62_135_596_800,
	}, "", of(messages, fresh()), nil)
	used := fresh()
	ctx := sdk.Context{}.WithBlockTime(time.Unix(1_700_000_000, 5).UTC())
	if _, err := used.Accept(ctx, uakt(400_000), nil); err != nil {
		t.Fatal(err)
	}
	fees("a fee grant after a payment", 21, map[string]any{
		"denom": "uakt", "left": "29600000", "period_limit": "1000000", "period_left": "600000", "period_ends_at": 1_700_086_401,
	}, "", of(messages, used), nil)
	fees("a fee grant for older messages", 22, "another", "", of(messages[:5], fresh()), nil)
	expiring := fresh()
	expiring.Basic.Expiration = &expires
	fees("a fee grant with an end", 23, "another", "", of(messages, expiring), nil)
	fees("a fee grant for every message", 24, "another", "", &feegrant.BasicAllowance{SpendLimit: uakt(5)}, nil)
	// Kwoty w różnych monetach nie mówią, ile grant zapłaci.
	other := fresh()
	other.PeriodSpendLimit = uact(1_000_000)
	fees("a fee grant with a period in another coin", 27, "another", "", of(messages, other), nil)
	left := fresh()
	left.PeriodCanSpend = uact(1_000_000)
	fees("a fee grant with the rest of a period in another coin", 28, "another", "", of(messages, left), nil)
	fees("no fee grant", 25, nil, "", nil, nil)
	fees("the fee grant of another payer", 26, nil, "another_entry", of(messages, fresh()), func(g *feegrant.Grant) { g.Granter = account(20).String() })
}

// messages to lista wiadomości grantu opłat (aura_chain_sdk::grant::MESSAGES).
var messages = []string{
	"/aura.catalog.v1.MsgPinPolicyRequest",
	"/aura.policy.v1.MsgCreatePolicyRequest",
	"/aura.policy.v1.MsgWritePolicyRequest",
	"/aura.policy.v1.MsgOfferPolicyAdminRequest",
	"/aura.policy.v1.MsgAcceptPolicyAdminRequest",
	"/aura.catalog.v1.MsgBindServiceRequest",
	"/aura.resource.v1.MsgWriteRequest",
	"/akash.deployment.v1beta4.MsgCreateDeployment",
	"/akash.deployment.v1beta4.MsgUpdateDeployment",
	"/akash.deployment.v1beta4.MsgCloseDeployment",
	"/akash.escrow.v1.MsgAccountDeposit",
	"/akash.market.v1beta5.MsgCreateLease",
}

// prove pyta magazyn in o key z dowodem na wysokości height, jak zapytanie ABCI /store/<in>/key.
func prove(t *testing.T, store *rootmulti.Store, in string, key []byte, height int64) Proof {
	t.Helper()

	response, err := store.Query(&storetypes.RequestQuery{Path: fmt.Sprintf("/%s/key", in), Data: key, Height: height, Prove: true})
	if err != nil {
		t.Fatal(err)
	}

	proof := Proof{Store: in, Key: hex.EncodeToString(key)}
	for _, op := range response.ProofOps.Ops {
		proof.Ops = append(proof.Ops, ProofOp{Type: op.Type, Key: hex.EncodeToString(op.Key), Data: hex.EncodeToString(op.Data)})
	}
	if len(response.Value) != 0 {
		value := hex.EncodeToString(response.Value)
		proof.Value = &value
	}

	return proof
}

func TestMarketVectors(t *testing.T) {
	data, err := json.MarshalIndent(marketVectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if *update {
		if err := os.WriteFile(vectorsPath, data, 0o644); err != nil { //nolint:gosec
			t.Fatal(err)
		}
	}

	stored, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, data) {
		t.Errorf("%s is not what the types of Akash give; run go test -update", vectorsPath)
	}
}
