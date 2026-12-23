package connections_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/cell/connections"
)

func TestTheListsOfTheVectors(t *testing.T) {
	var vectors struct {
		Accepted []struct {
			Name, List string
			Services   []uint64
		}
		Refused []struct{ Name, List string }
	}
	data, err := os.ReadFile("../../../testdata/cell/connections.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &vectors))
	require.NotEmpty(t, vectors.Accepted)
	require.NotEmpty(t, vectors.Refused)

	for _, vector := range vectors.Accepted {
		list, err := connections.Decode(vector.List)
		require.NoError(t, err, vector.Name)
		require.Equal(t, vector.Services, connections.Services(list), vector.Name)
	}
	for _, vector := range vectors.Refused {
		_, err := connections.Decode(vector.List)
		require.Error(t, err, vector.Name)
	}
}

func TestAConnectionHasTheFieldsOfTheList(t *testing.T) {
	list, err := connections.Decode(`[{"methods":["/aura.xs3.v1.Bucket/GetObject"],"name":"data","resource":17,"service":12,"target":"mania/xs3"},{"methods":["/p.S/M"],"name":"whole","service":7,"target":"xs3"}]`)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, uint64(17), *list[0].Resource)
	require.Nil(t, list[1].Resource)
	list[0].Resource = nil
	require.Equal(t, connections.Connection{
		Methods: []string{"/aura.xs3.v1.Bucket/GetObject"}, Name: "data", Service: 12, Target: "mania/xs3",
	}, list[0])
}
