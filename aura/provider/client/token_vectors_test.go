package rest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"testing"
	"time"

	"github.com/cosmos/cosmos-sdk/crypto/keyring"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	"github.com/golang-jwt/jwt/v5"

	deploymentv1 "pkg.akt.dev/go/node/deployment/v1"
	marketv1 "pkg.akt.dev/go/node/market/v1"
	ajwt "pkg.akt.dev/go/util/jwt"
)

var update = flag.Bool("update", false, "zapisz testdata/provider/token.json od nowa")

const tokenVectorsPath = "../../../testdata/provider/token.json"

const tokenDescription = "The token of a tenant for a provider (FW-317). Go writes the file from the types of Akash " +
	"(go test ./aura/provider/client -update) and checks what the token allows with the functions of the provider; " +
	"Rust signs the same bytes. private_key is hex and now is in seconds of Unix."

type tokenVectors struct {
	Description string      `json:"description"`
	Cases       []tokenCase `json:"cases"`
}

type tokenCase struct {
	Name       string `json:"name"`
	PrivateKey string `json:"private_key"`
	Provider   string `json:"provider"`
	Deployment uint64 `json:"deployment"`
	Now        uint64 `json:"now"`
	Token      string `json:"token"`
}

// tokenSigner podpisuje kluczem prywatnym bez portfela; z interfejsu portfela token używa tylko
// SignByAddress.
type tokenSigner struct {
	keyring.Signer
	key *secp256k1.PrivKey
}

func (s tokenSigner) SignByAddress(_ sdk.Address, msg []byte, _ signing.SignMode) ([]byte, cryptotypes.PubKey, error) {
	signature, err := s.key.Sign(msg)

	return signature, s.key.PubKey(), err
}

func (s tokenSigner) GetAddress() sdk.Address { return sdk.AccAddress(s.key.PubKey().Address()) }

// tokenOf to token przypadku z typów Akasha.
func tokenOf(t *testing.T, c tokenCase) string {
	t.Helper()

	provider, err := sdk.AccAddressFromBech32(c.Provider)
	if err != nil {
		t.Fatal(err)
	}
	signer := tokenSigner{key: tokenKey(t, c)}
	now := time.Unix(int64(c.Now), 0)
	starts := now.Add(-time.Minute)

	token, err := jwt.NewWithClaims(ajwt.SigningMethodES256K, &ajwt.Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    signer.GetAddress().String(),
			Audience:  jwt.ClaimStrings{c.Provider},
			ExpiresAt: jwt.NewNumericDate(starts.Add(time.Hour)),
			NotBefore: jwt.NewNumericDate(starts),
			IssuedAt:  jwt.NewNumericDate(now),
		},
		Version: "v1",
		Leases: ajwt.Leases{
			Access: ajwt.AccessTypeGranular,
			Permissions: ajwt.Permissions{{
				Provider: provider,
				Access:   ajwt.AccessTypeGranular,
				Deployments: []ajwt.PermissionDeployment{{
					Scope:    ajwt.PermissionScopes{ajwt.PermissionScopeSendManifest, ajwt.PermissionScopeStatus},
					DSeq:     c.Deployment,
					Services: []string{"service"},
				}},
			}},
		},
	}).SignedString(signer)
	if err != nil {
		t.Fatal(err)
	}

	return token
}

func tokenKey(t *testing.T, c tokenCase) *secp256k1.PrivKey {
	t.Helper()

	key, err := hex.DecodeString(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}

	return &secp256k1.PrivKey{Key: key}
}

var tokenProvider = sdk.AccAddress(bytes.Repeat([]byte{0x22}, 20))

var tokenCases = []tokenCase{
	{Name: "a deployment", PrivateKey: hex.EncodeToString(bytes.Repeat([]byte{0x07}, 32)), Provider: tokenProvider.String(), Deployment: 1234, Now: 1_800_000_000},
	{Name: "the highest number of a deployment", PrivateKey: hex.EncodeToString(bytes.Repeat([]byte{0x51}, 32)), Provider: sdk.AccAddress(bytes.Repeat([]byte{0xfe}, 20)).String(), Deployment: 1<<64 - 1, Now: 60},
}

// Token wektorów to ten, który robi Akash.
func TestTokenVectors(t *testing.T) {
	want := tokenVectors{Description: tokenDescription}
	for _, c := range tokenCases {
		c.Token = tokenOf(t, c)
		want.Cases = append(want.Cases, c)
	}
	data, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')

	if *update {
		if err := os.WriteFile(tokenVectorsPath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(tokenVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Error("testdata/provider/token.json is not what Akash makes, run with -update")
	}
}

// A provider takes the token for its own deployment, for a manifest and a status, and for an hour.
func TestATokenAllowsOneDeploymentOfOneProvider(t *testing.T) {
	for _, c := range tokenCases {
		t.Run(c.Name, func(t *testing.T) {
			key := tokenKey(t, c)
			owner := sdk.AccAddress(key.PubKey().Address())
			token := tokenOf(t, c)

			// Te same opcje, z którymi token sprawdza provider (gateway/utils, AuthProcess).
			parse := func(at uint64, audience string) (*ajwt.Claims, error) {
				claims := &ajwt.Claims{}
				_, err := jwt.ParseWithClaims(token, claims,
					func(*jwt.Token) (any, error) { return ajwt.NewVerifier(key.PubKey(), owner), nil },
					jwt.WithValidMethods([]string{"ES256K", "ES256KADR36"}),
					jwt.WithAudience(audience),
					jwt.WithTimeFunc(func() time.Time { return time.Unix(int64(at), 0) }))

				return claims, err
			}

			for _, at := range []uint64{c.Now - 60, c.Now, c.Now + 59*60 - 1} {
				if _, err := parse(at, c.Provider); err != nil {
					t.Errorf("at %d, signed at %d: %v", at, c.Now, err)
				}
			}
			if _, err := parse(c.Now+59*60, c.Provider); !errors.Is(err, jwt.ErrTokenExpired) {
				t.Errorf("an hour after its start: %v", err)
			}
			other := sdk.AccAddress(bytes.Repeat([]byte{0x33}, 20))
			if _, err := parse(c.Now, other.String()); !errors.Is(err, jwt.ErrTokenInvalidAudience) {
				t.Errorf("at another provider: %v", err)
			}

			claims, err := parse(c.Now, c.Provider)
			if err != nil {
				t.Fatal(err)
			}
			provider := sdk.MustAccAddressFromBech32(c.Provider)
			lease := func(owner, provider sdk.AccAddress, dseq uint64) marketv1.LeaseID {
				return marketv1.LeaseID{Owner: owner.String(), DSeq: dseq, GSeq: 1, OSeq: 1, Provider: provider.String()}
			}
			for _, scope := range ajwt.GetSupportedScopes() {
				allowed := scope == ajwt.PermissionScopeSendManifest || scope == ajwt.PermissionScopeStatus
				for _, asked := range []struct {
					lease marketv1.LeaseID
					want  bool
				}{
					{lease(owner, provider, c.Deployment), allowed},
					{lease(owner, provider, c.Deployment-1), false},
					{lease(owner, other, c.Deployment), false},
					{lease(other, provider, c.Deployment), false},
				} {
					if got := claims.AuthorizeLeaseIDForPermissionScope(asked.lease, scope); got != asked.want {
						t.Errorf("%s of the lease %v: %v", scope, asked.lease, got)
					}
					did := deploymentv1.DeploymentID{Owner: asked.lease.Owner, DSeq: asked.lease.DSeq}
					at := sdk.MustAccAddressFromBech32(asked.lease.Provider)
					if got := claims.AuthorizeDeploymentIDForPermissionScope(did, at, scope); got != asked.want {
						t.Errorf("%s of the deployment %v: %v", scope, asked.lease, got)
					}
				}
			}
		})
	}
}
