// Package ingress names the host under which a provider serves a service: of a lease through its
// ingress, or of a place beside it.
// The host follows from the lease and the service, so a provider and a caller that reads the
// binding of the service (FW-316) reach the same one without asking each other. aura-provider
// takes it from here, x from cell::ingress of the Rust SDK; both read testdata/ingress.
package ingress

import (
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
	mtypes "pkg.akt.dev/go/node/market/v1"

	catalogv1 "github.com/next-mirrorboards-aura/aura-chain-sdk/aura/catalog/v1"
)

const (
	// DomainAttribute is the attribute of a provider with the domain of its ingress.
	DomainAttribute = "aura-ingress/domain"
	// PortAttribute is the attribute of a provider with the port of its ingress, in decimal.
	PortAttribute = "aura-ingress/port"
)

const (
	hostDomain = "aura/ingress/host/v1/"
	// labelLen is the length of the first label of a host: a whole digest in base32, under the 63
	// characters of a label of DNS.
	labelLen = 52
)

// ErrDomain is a domain that cannot be the domain of an ingress.
var ErrDomain = errors.New("ingress: not the domain of an ingress")

// ErrPort is a port that cannot be the port of an ingress.
var ErrPort = errors.New("ingress: not the port of an ingress")

// ParsePort takes a port from 1 in its one form: decimal, without a sign and leading zeros.
func ParsePort(text string) (uint16, error) {
	port, err := strconv.ParseUint(text, 10, 16)
	if err != nil || port == 0 || strconv.FormatUint(port, 10) != text {
		return 0, fmt.Errorf("%w: %q", ErrPort, text)
	}

	return uint16(port), nil
}

// Domain is the domain of the ingress of a provider, in its one form.
type Domain struct{ name string }

// ParseDomain takes a DNS name in lower case, short enough for a host in front of it. Its last
// label starts with a letter: clients read a name that ends in a number as an address of IPv4.
func ParseDomain(text string) (Domain, error) {
	if len(validation.IsDNS1123Subdomain(text)) != 0 || labelLen+1+len(text) > validation.DNS1123SubdomainMaxLength {
		return Domain{}, fmt.Errorf("%w: %q", ErrDomain, text)
	}

	labels := strings.Split(text, ".")
	for _, label := range labels {
		if len(label) > validation.DNS1123LabelMaxLength {
			return Domain{}, fmt.Errorf("%w: %q", ErrDomain, text)
		}
	}
	if first := labels[len(labels)-1][0]; first < 'a' || first > 'z' {
		return Domain{}, fmt.Errorf("%w: %q", ErrDomain, text)
	}

	return Domain{name: text}, nil
}

// String is the text of the domain.
func (domain Domain) String() string { return domain.name }

// Host is the host of the service of the manifest of lease under the domain:
//
//	lower(base32hex(SHA-256("aura/ingress/host/v1/" || lease || "/" || service))) || "." || domain
//
// with the lease in its text owner/dseq/gseq/oseq/provider. These five fields have no slash, so the
// bytes name one lease and one service.
func (domain Domain) Host(lease mtypes.LeaseID, service string) string {
	digest := sha256.Sum256([]byte(hostDomain + lease.String() + "/" + service))
	label := base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:])

	return strings.ToLower(label) + "." + domain.name
}

// PlaceHost is the host of a shared service at a place of the provider (FW-316): the name of the
// place under the domain. A tenant of the provider has a host under the same domain, so a caller
// takes a binding to a place only with exactly this host. The name is shorter than the label of
// [Domain.Host] ([catalogv1.MaxPlaceNameBytes]), so no lease has the host of a place. The place is
// one that [catalogv1.ParsePlace] took.
func (domain Domain) PlaceHost(place catalogv1.Place) string { return place.Name + "." + domain.name }
