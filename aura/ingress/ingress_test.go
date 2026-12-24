package ingress_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/attestation"
	catalogv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/catalog/v1"
	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/ingress"
)

func TestTheHostsOfThePlacesOfTheVectors(t *testing.T) {
	var vectors struct {
		Places []struct {
			Place, Domain, Host string
		} `json:"places"`
		RefusedPlaces []struct {
			Name, Place string
		} `json:"refused_places"`
	}
	data, err := os.ReadFile("../../testdata/ingress/vectors.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &vectors))
	require.NotEmpty(t, vectors.Places)
	require.NotEmpty(t, vectors.RefusedPlaces)

	longest := 0
	for _, vector := range vectors.Places {
		place, err := catalogv1.ParsePlace(vector.Place)
		require.NoError(t, err, vector.Place)
		domain, err := ingress.ParseDomain(vector.Domain)
		require.NoError(t, err)
		host := domain.PlaceHost(place)
		require.Equal(t, vector.Host, host)
		require.Empty(t, validation.IsDNS1123Subdomain(host))
		label, _, _ := strings.Cut(host, ".")
		require.Less(t, len(label), 52, "the host of a lease")
		longest = max(longest, len(host))
	}
	require.Equal(t, validation.DNS1123SubdomainMaxLength-1, longest, "the longest name under the longest domain")

	for _, vector := range vectors.RefusedPlaces {
		_, err := catalogv1.ParsePlace(vector.Place)
		require.ErrorIs(t, err, catalogv1.ErrPlace, vector.Name)
	}
}

func TestTheHostsDomainsAndPortsOfTheVectors(t *testing.T) {
	var vectors struct {
		Hosts []struct {
			Lease, Service, Domain, Host string
		} `json:"hosts"`
		RefusedDomains []struct {
			Name, Domain string
		} `json:"refused_domains"`
		Ports []struct {
			Text string
			Port uint16
		}
		RefusedPorts []string `json:"refused_ports"`
	}
	data, err := os.ReadFile("../../testdata/ingress/vectors.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &vectors))
	require.NotEmpty(t, vectors.Hosts)
	require.NotEmpty(t, vectors.RefusedDomains)
	require.NotEmpty(t, vectors.Ports)
	require.NotEmpty(t, vectors.RefusedPorts)

	longest := 0
	for _, vector := range vectors.Hosts {
		lease, err := attestation.ParseLease(vector.Lease)
		require.NoError(t, err)
		domain, err := ingress.ParseDomain(vector.Domain)
		require.NoError(t, err, vector.Domain)
		require.Equal(t, vector.Domain, domain.String())
		host := domain.Host(lease, vector.Service)
		require.Equal(t, vector.Host, host)
		require.Empty(t, validation.IsDNS1123Subdomain(host))
		label, _, _ := strings.Cut(host, ".")
		require.Len(t, label, 52)
		if len(vector.Service) == catalogv1.MaxManifestServiceBytes {
			longest = max(longest, len(host))
		}
	}
	require.Equal(t, validation.DNS1123SubdomainMaxLength, longest, "the longest service under the longest domain")

	for _, vector := range vectors.RefusedDomains {
		_, err := ingress.ParseDomain(vector.Domain)
		require.ErrorIs(t, err, ingress.ErrDomain, vector.Name)
	}

	for _, vector := range vectors.Ports {
		port, err := ingress.ParsePort(vector.Text)
		require.NoError(t, err)
		require.Equal(t, vector.Port, port)
	}
	for _, text := range vectors.RefusedPorts {
		_, err := ingress.ParsePort(text)
		require.ErrorIs(t, err, ingress.ErrPort, "%q", text)
	}
}
