package address_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/address"
)

type vectors struct {
	Addresses []struct {
		Address string  `json:"address"`
		Dial    *string `json:"dial"`
	} `json:"addresses"`
	Hosts []struct {
		Host     string `json:"host"`
		Localnet bool   `json:"localnet"`
		Public   bool   `json:"public"`
	} `json:"hosts"`
	Dials []struct {
		Host     string   `json:"host"`
		Reach    string   `json:"reach"`
		Resolved []string `json:"resolved"`
		Refused  *string  `json:"refused"`
		Dial     *string  `json:"dial"`
	} `json:"dials"`
	Endpoints []struct {
		Endpoint string `json:"endpoint"`
		Accepted bool   `json:"accepted"`
	} `json:"endpoints"`
}

func load(t *testing.T) vectors {
	t.Helper()
	data, err := os.ReadFile("../../testdata/address/vectors.json")
	require.NoError(t, err)
	var v vectors
	require.NoError(t, json.Unmarshal(data, &v))
	require.NotEmpty(t, v.Addresses)
	require.NotEmpty(t, v.Hosts)
	require.NotEmpty(t, v.Dials)
	require.NotEmpty(t, v.Endpoints)

	return v
}

func reach(t *testing.T, name string) address.Reach {
	t.Helper()
	switch name {
	case "localnet":
		return address.Localnet
	case "public":
		return address.Public
	}
	t.Fatalf("reach %q", name)

	return 0
}

// Each address of the vectors is public, in its form to dial, or not, as the generator says.
func TestTheAddressesOfTheVectors(t *testing.T) {
	for _, tc := range load(t).Addresses {
		addr := netip.MustParseAddr(tc.Address)
		dial, ok := address.PublicAddr(addr)
		if tc.Dial == nil {
			require.False(t, ok, tc.Address)
			continue
		}
		require.True(t, ok, tc.Address)
		require.Equal(t, *tc.Dial, dial.String(), tc.Address)
	}
}

// Each host of the vectors is a host of the localnet, of every other aura, or of neither.
func TestTheHostsOfTheVectors(t *testing.T) {
	for _, tc := range load(t).Hosts {
		for _, c := range []struct {
			reach address.Reach
			want  bool
		}{{address.Localnet, tc.Localnet}, {address.Public, tc.Public}} {
			err := address.CheckHost(tc.Host, c.reach)
			if c.want {
				require.NoError(t, err, "%q", tc.Host)
			} else {
				require.ErrorIs(t, err, address.ErrHost, "%q", tc.Host)
			}
		}
	}
}

// Dial gives the one address of the vectors, or refuses with the error they name, and the same
// for the answer of DNS in every order it is turned to.
func TestTheDialsOfTheVectors(t *testing.T) {
	refusals := map[string]error{
		"host": address.ErrHost, "no_address": address.ErrNoAddress, "resolved": address.ErrResolved,
		"address": address.ErrAddress, "too_many": address.ErrTooManyAddresses,
	}
	for _, tc := range load(t).Dials {
		var resolved []netip.Addr
		for _, text := range tc.Resolved {
			resolved = append(resolved, netip.MustParseAddr(text))
		}
		dial, err := address.Dial(tc.Host, reach(t, tc.Reach), resolved)
		if tc.Refused != nil {
			require.ErrorIs(t, err, refusals[*tc.Refused], "%v", tc)
			require.False(t, dial.IsValid(), "%v", tc)
			continue
		}
		require.NoError(t, err, "%v", tc)
		require.NotNil(t, tc.Dial, "%v", tc)
		require.Equal(t, *tc.Dial, dial.String(), "%v", tc)

		for turn := range resolved {
			turned := append(slices.Clone(resolved[turn:]), resolved[:turn]...)
			backward := slices.Clone(turned)
			slices.Reverse(backward)
			for _, order := range [][]netip.Addr{turned, backward} {
				again, err := address.Dial(tc.Host, reach(t, tc.Reach), order)
				require.NoError(t, err, "%v", order)
				require.Equal(t, dial, again, "%v", order)
			}
		}
	}
}

// A refusal of an address names the first one that is not public, and no answer of DNS passes
// with more than MostAddresses distinct addresses.
func TestTheFirstAddressRefusedAndTheMostAddresses(t *testing.T) {
	resolved := []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("127.0.0.1")}
	_, err := address.Dial("provider.example", address.Public, resolved)
	require.ErrorIs(t, err, address.ErrAddress)
	require.Contains(t, err.Error(), "10.0.0.1")
	require.NotContains(t, err.Error(), "127.0.0.1")

	var many []netip.Addr
	for n := range address.MostAddresses + 1 {
		many = append(many, netip.AddrFrom4([4]byte{8, 8, byte(n + 1), 8}))
	}
	_, err = address.Dial("provider.example", address.Public, many[:address.MostAddresses])
	require.NoError(t, err)
	_, err = address.Dial("provider.example", address.Public, many)
	require.ErrorIs(t, err, address.ErrTooManyAddresses)
}

// Only the localnet keeps DNS out, and an address with a zone or none at all is never public.
func TestTheReachAndTheAddressesNoVectorCarries(t *testing.T) {
	require.True(t, address.Public.Resolves())
	require.False(t, address.Localnet.Resolves())
	require.Equal(t, address.Localnet, address.Of("aura-localnet"))
	for _, chain := range []string{"", "akashnet-2", "aura-localnet-2", "Aura-localnet"} {
		require.Equal(t, address.Public, address.Of(chain), "%q", chain)
	}
	for _, addr := range []netip.Addr{{}, netip.MustParseAddr("2606:4700:4700::1111%eth0"), netip.MustParseAddr("fe80::1%eth0"), netip.MustParseAddr("::ffff:8.8.8.8%eth0"), netip.MustParseAddr("64:ff9b::808:808%eth0")} {
		_, ok := address.PublicAddr(addr)
		require.False(t, ok, "%v", addr)
	}
}

// An endpoint of the vectors is host:port in its one form, which its String gives again.
func TestTheEndpointsOfTheVectors(t *testing.T) {
	for _, tc := range load(t).Endpoints {
		endpoint, err := address.ParseEndpoint(tc.Endpoint)
		if !tc.Accepted {
			require.ErrorIs(t, err, address.ErrEndpoint, "%q", tc.Endpoint)
			continue
		}
		require.NoError(t, err, "%q", tc.Endpoint)
		require.Equal(t, tc.Endpoint, endpoint.String())
	}
}
