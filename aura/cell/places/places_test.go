package places_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/address"
	catalogv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/catalog/v1"
	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/connections"
	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/places"
	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/v1alpha1"
)

// vector is a list and its places, or why it is refused.
type vector struct {
	Name, List, Why string
	Places          []struct{ Name, Address string }
}

// The lists of the vectors, on aura-localnet and on every other aura of the file, each refused by
// the rule the file names.
func TestTheListsOfTheVectors(t *testing.T) {
	var vectors struct {
		MostPlaces   int `json:"most_places"`
		MostBytes    int `json:"most_bytes"`
		Localnet     string
		Elsewhere    []string
		Accepted     []vector
		LocalnetOnly []vector `json:"localnet_only"`
		Refused      []vector
		Header       string                    `json:"refusal_header"`
		Refusals     []v1alpha1.GatewayRefusal `json:"refusals"`
	}
	data, err := os.ReadFile("../../../testdata/cell/places.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &vectors))
	require.Equal(t, places.MostPlaces, vectors.MostPlaces)
	require.Equal(t, places.MostBytes, vectors.MostBytes)
	require.Equal(t, address.LocalnetChainID, vectors.Localnet)
	require.Equal(t, v1alpha1.HeaderGateway, vectors.Header)
	require.Equal(t, []v1alpha1.GatewayRefusal{v1alpha1.GatewayPlacesNone, v1alpha1.GatewayPlacesUnlisted}, vectors.Refusals)
	require.NotEmpty(t, vectors.Elsewhere)
	require.NotEmpty(t, vectors.Accepted)
	require.NotEmpty(t, vectors.LocalnetOnly)
	require.NotEmpty(t, vectors.Refused)

	taken := func(v vector, aura string) {
		t.Helper()
		list, err := places.Decode(v.List, aura)
		require.NoError(t, err, "%s on %q", v.Name, aura)
		require.Len(t, list, len(v.Places), v.Name)
		for i, place := range list {
			require.Equal(t, v.Places[i].Name, place.Name, v.Name)
			require.Equal(t, v.Places[i].Address, place.Address.String(), v.Name)
			require.Equal(t, v.Places[i].Name+"="+v.Places[i].Address, place.String(), v.Name)
		}
	}
	for _, v := range vectors.Accepted {
		for _, aura := range append([]string{vectors.Localnet}, vectors.Elsewhere...) {
			taken(v, aura)
		}
	}
	for _, v := range vectors.LocalnetOnly {
		taken(v, vectors.Localnet)
		for _, aura := range vectors.Elsewhere {
			_, err := places.Decode(v.List, aura)
			require.ErrorIs(t, err, places.ErrAddress, "%s on %q", v.Name, aura)
		}
	}

	why := map[string]error{
		"form": places.ErrForm, "address": places.ErrAddress,
		"empty": places.ErrRules, "long": places.ErrRules, "many": places.ErrRules, "order": places.ErrRules,
	}
	// ErrRules is four rules: the text says which.
	rule := map[string]string{"empty": "it is empty", "long": "bytes, more than", "many": "places, more than", "order": "stands after"}
	for _, v := range vectors.Refused {
		require.Contains(t, why, v.Why, v.Name)
		for _, aura := range append([]string{vectors.Localnet}, vectors.Elsewhere...) {
			_, err := places.Decode(v.List, aura)
			require.ErrorIs(t, err, why[v.Why], "%s on %q", v.Name, aura)
			require.ErrorContains(t, err, rule[v.Why], "%s on %q", v.Name, aura)
		}
	}
}

// A name of the list is the name of a place of the catalog: the two rules, each in its package, take
// the same names. The most places are the most connections, so the places of all targets fit.
func TestANameIsTheNameOfAPlaceOfTheCatalog(t *testing.T) {
	require.Equal(t, connections.MostConnections, places.MostPlaces)

	const provider = "akash1qyqszqgpqyqszqgpqyqszqgpqyqszqgplgve5x"
	_, err := catalogv1.ParsePlace(provider + "/a")
	require.NoError(t, err)
	for _, name := range []string{
		"a", "a-1--b2", "z9", "", "-a", "a-", "1a", "A", "a_b", "a.b", "a b", "a\n", "ó",
		strings.Repeat("a", catalogv1.MaxPlaceNameBytes), strings.Repeat("a", catalogv1.MaxPlaceNameBytes+1),
	} {
		_, ofCatalog := catalogv1.ParsePlace(provider + "/" + name)
		_, ofList := places.Decode(name+"=1.2.3.4:443", address.LocalnetChainID)
		require.Equal(t, ofCatalog == nil, ofList == nil, "%q: %v, %v", name, ofCatalog, ofList)
	}
}
