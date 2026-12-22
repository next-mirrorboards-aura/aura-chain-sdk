// Package deployment_test zapisuje wektory wiadomości wdrożenia na rynku Akasha.
package deployment_test

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"
	"time"

	"github.com/cosmos/cosmos-sdk/codec"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/x/authz"

	dv1 "pkg.akt.dev/go/node/deployment/v1"
	dtypes "pkg.akt.dev/go/node/deployment/v1beta4"
	ev1 "pkg.akt.dev/go/node/escrow/v1"
	mv1 "pkg.akt.dev/go/node/market/v1"
	mtypes "pkg.akt.dev/go/node/market/v1beta5"
	deposit "pkg.akt.dev/go/node/types/deposit/v1"
)

var update = flag.Bool("update", false, "zapisz testdata/deployment/vectors.json od nowa")

const (
	vectorsPath  = "../../testdata/deployment/vectors.json"
	manifestPath = "../../testdata/manifest/vectors.json"

	tenant   = "akash1qypqxpq9qcrsszg2pvxq6rs0zqg3yyc5jepelx"
	payer    = "akash1365yvmc4s7awdyj3n2sav7xfx76adc6dnmlx63"
	provider = "akash1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3vx69t4"

	description = "The messages x sends for a deployment on the market of Akash, and the grant a payer gives for its " +
		"deposits: every message as a google.protobuf.Any in hex. Go writes the file from the types of Akash and " +
		"cosmos-sdk (go test ./aura/deployment -update) and checks the messages of Akash and the grant with ValidateBasic; Rust composes the same " +
		"bytes. group is the encoded GroupSpec of the first case of testdata/manifest/vectors.json, in hex; " +
		"expires_at is in Unix seconds."
)

type vectors struct {
	Description string            `json:"description"`
	Tenant      string            `json:"tenant"`
	Payer       string            `json:"payer"`
	Lease       string            `json:"lease"`
	DSeq        uint64            `json:"dseq"`
	Group       string            `json:"group"`
	Hash        string            `json:"hash"`
	Deposit     int64             `json:"deposit"`
	Limit       int64             `json:"limit"`
	ExpiresAt   int64             `json:"expires_at"`
	Messages    map[string]string `json:"messages"`
}

// The messages are what Akash and the Cosmos SDK encode, and both take them.
func TestTheMessagesOfADeployment(t *testing.T) {
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var orders struct {
		Cases []struct {
			Hash  string `json:"hash"`
			Group string `json:"group"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &orders); err != nil {
		t.Fatal(err)
	}
	order := orders.Cases[0]
	decode := func(text string) []byte {
		decoded, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}

		return decoded
	}
	var group dtypes.GroupSpec
	if err := group.Unmarshal(decode(order.Group)); err != nil {
		t.Fatal(err)
	}

	want := vectors{
		Description: description, Tenant: tenant, Payer: payer, DSeq: 1_234_567, Group: order.Group, Hash: order.Hash,
		Deposit: 5_000_000, Limit: 100_000_000, ExpiresAt: 1_800_000_000, Messages: map[string]string{},
	}
	id := dv1.DeploymentID{Owner: tenant, DSeq: want.DSeq}
	lease := mv1.LeaseID{Owner: tenant, DSeq: want.DSeq, GSeq: 1, OSeq: 2, Provider: provider}
	want.Lease = lease.String()
	paid := deposit.Deposit{Amount: sdk.NewInt64Coin("uact", want.Deposit), Sources: deposit.Sources{deposit.SourceGrant}}
	granter, grantee := sdk.MustAccAddressFromBech32(payer), sdk.MustAccAddressFromBech32(tenant)
	expires := time.Unix(want.ExpiresAt, 0).UTC()
	authorization := ev1.NewDepositAuthorization(
		ev1.DepositAuthorizationScopes{ev1.DepositScopeDeployment}, sdk.NewCoins(sdk.NewInt64Coin("uact", want.Limit)),
	)
	grant, err := authz.NewMsgGrant(granter, grantee, authorization, &expires)
	if err != nil {
		t.Fatal(err)
	}
	if err := grant.Grant.ValidateBasic(); err != nil {
		t.Fatal(err)
	}
	revoke := authz.NewMsgRevoke(granter, grantee, authorization.MsgTypeURL())

	for name, message := range map[string]sdk.Msg{
		"create":  &dtypes.MsgCreateDeployment{ID: id, Groups: dtypes.GroupSpecs{group}, Hash: decode(order.Hash), Deposit: paid},
		"update":  &dtypes.MsgUpdateDeployment{ID: id, Hash: decode(order.Hash)},
		"close":   &dtypes.MsgCloseDeployment{ID: id},
		"deposit": &ev1.MsgAccountDeposit{Signer: tenant, ID: id.ToEscrowAccountID(), Deposit: paid},
		"lease":   &mtypes.MsgCreateLease{BidID: lease.BidID()},
		"grant":   grant,
		"revoke":  &revoke,
	} {
		// Wiadomości authz tej wersji Cosmosa nie mają ValidateBasic: przydział sprawdza się niżej
		// sam, a odwołanie nie ma czego.
		if checked, ok := message.(sdk.HasValidateBasic); ok {
			if err := checked.ValidateBasic(); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		} else if name != "grant" && name != "revoke" {
			t.Errorf("%s has no ValidateBasic", name)
		}
		packed, err := codectypes.NewAnyWithValue(message)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := codec.NewProtoCodec(codectypes.NewInterfaceRegistry()).Marshal(packed)
		if err != nil {
			t.Fatal(err)
		}
		want.Messages[name] = hex.EncodeToString(encoded)
	}

	encoded, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, '\n')
	if *update {
		if err := os.WriteFile(vectorsPath, encoded, 0o644); err != nil { //nolint:gosec
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(encoded) {
		t.Errorf("%s is not what the types of Akash give; run go test -update", vectorsPath)
	}
}
