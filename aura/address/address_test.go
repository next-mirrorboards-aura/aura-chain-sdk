package address_test

import (
	"encoding/json"
	"net/netip"
	"os"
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
		Dial     []string `json:"dial"`
	} `json:"dials"`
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

// Dial gives the addresses of the vectors, or refuses with the error they name.
func TestTheDialsOfTheVectors(t *testing.T) {
	refusals := map[string]error{
		"host": address.ErrHost, "no_address": address.ErrNoAddress,
		"resolved": address.ErrResolved, "address": address.ErrAddress,
	}
	for _, tc := range load(t).Dials {
		var resolved []netip.Addr
		for _, text := range tc.Resolved {
			resolved = append(resolved, netip.MustParseAddr(text))
		}
		dial, err := address.Dial(tc.Host, reach(t, tc.Reach), resolved)
		if tc.Refused != nil {
			require.ErrorIs(t, err, refusals[*tc.Refused], "%v", tc)
			require.Nil(t, dial)
			continue
		}
		require.NoError(t, err, "%v", tc)
		texts := make([]string, len(dial))
		for i, addr := range dial {
			texts[i] = addr.String()
		}
		require.Equal(t, tc.Dial, texts)
	}
}

// Only the localnet keeps DNS out, and an address with a zone or none at all is never public.
func TestTheReachAndTheAddressesNoVectorCarries(t *testing.T) {
	require.True(t, address.Public.Resolves())
	require.False(t, address.Localnet.Resolves())
	for _, addr := range []netip.Addr{{}, netip.MustParseAddr("2606:4700:4700::1111%eth0"), netip.MustParseAddr("fe80::1%eth0"), netip.MustParseAddr("::ffff:8.8.8.8%eth0"), netip.MustParseAddr("64:ff9b::808:808%eth0")} {
		_, ok := address.PublicAddr(addr)
		require.False(t, ok, "%v", addr)
	}
}
