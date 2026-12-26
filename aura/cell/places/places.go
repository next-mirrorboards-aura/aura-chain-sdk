// Package places holds the list of places the connector of a cell calls: at which address stands a
// place of a shared service of the same provider (catalogv1.Place). The provider announces its places
// as Attribute, which its auditor signs, and x writes the places of the targets of a service into the
// envelope of its cell as Variable, so the hash of the configuration that binds the service covers
// them. The provider opens the network of a cell only to places of its own Attribute.
//
// An address says only where to connect, never who answers: the provider gave it.
//
// The list has one form, the same in the attribute and in the variable: entries name=IP:port with a
// comma between, no space, strictly in the order of their names. Another form of the same list is
// refused, and there is no empty one: without places there is no Variable. The same rules are
// aura_chain_sdk::cell::places in Rust; both read testdata/cell/places.json from an independent
// generator.
package places

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/next-mirrorboards-aura/aura-chain-sdk/aura/address"
)

const (
	// Variable is the variable of the envelope with the list; it stands only beside
	// connections.Variable.
	Variable = "AURA_CONNECTOR_PLACES"
	// Attribute is the attribute of a provider with the addresses of its places.
	Attribute = "aura/places"
)

const (
	// MostPlaces bounds the places: as many as a service has connections (connections.MostConnections).
	MostPlaces = 32
	// MostBytes bounds the list.
	MostBytes = 4096

	// mostNameBytes is catalogv1.MaxPlaceNameBytes, which the operator, without the chain, does not
	// import; a test holds the two and their rules together.
	mostNameBytes = 51
)

// Place is a place and its address.
type Place struct {
	// Name is the name of the place at its provider (catalogv1.Place.Name).
	Name string
	// Address is where the guard of the place listens.
	Address netip.AddrPort
}

// String is the entry of the list, name=IP:port.
func (p Place) String() string { return p.Name + "=" + p.Address.String() }

var (
	// ErrForm is a list with an entry that is not name=IP:port in its one form.
	ErrForm = errors.New("not name=IP:port in its one form")
	// ErrRules is a list that is empty, too long or not in the order of its names.
	ErrRules = errors.New("the list of places breaks a rule")
	// ErrAddress is a list with an address where no place of this aura stands.
	ErrAddress = errors.New("no place of this aura stands at this address")
)

var name = regexp.MustCompile(`^[a-z]([-a-z0-9]*[a-z0-9])?$`)

// metadata are the addresses of the metadata of clouds in the ranges aura-localnet takes.
var metadata = map[netip.Addr]bool{
	netip.MustParseAddr("100.100.100.200"): true,
	netip.MustParseAddr("fd00:ec2::254"):   true,
	netip.MustParseAddr("fd20:ce::254"):    true,
}

// private are the ranges where a place stands on aura-localnet alone.
var private = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// Decode returns the places of the value of Variable or Attribute on the aura chain auraChainID; it
// takes only the one form of the list.
func Decode(text, auraChainID string) ([]Place, error) {
	if text == "" {
		return nil, fmt.Errorf("%w: it is empty, and without places there is none", ErrRules)
	}
	if len(text) > MostBytes {
		return nil, fmt.Errorf("%w: it has %d bytes, more than %d", ErrRules, len(text), MostBytes)
	}

	entries := strings.Split(text, ",")
	list := make([]Place, 0, len(entries))
	for _, entry := range entries {
		label, at, _ := strings.Cut(entry, "=")
		socket, ok := address.Socket(at)
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrForm, entry)
		}
		list = append(list, Place{Name: label, Address: socket})
	}
	if len(list) > MostPlaces {
		return nil, fmt.Errorf("%w: it has %d places, more than %d", ErrRules, len(list), MostPlaces)
	}

	reach := address.Of(auraChainID)
	for index, place := range list {
		if len(place.Name) > mostNameBytes || !name.MatchString(place.Name) {
			return nil, fmt.Errorf("%w: %q", ErrForm, place)
		}
		if index > 0 && list[index-1].Name >= place.Name {
			return nil, fmt.Errorf("%w: the place %q stands after its own name or a later one", ErrRules, place.Name)
		}
		if !stands(place.Address.Addr(), reach) {
			return nil, fmt.Errorf("%w: %q", ErrAddress, place)
		}
	}

	return list, nil
}

// stands says whether a place of a provider may stand at addr on an aura of reach: at any public
// address (address.PublicAddr) and on aura-localnet at a private one too, never at the metadata of a
// cloud or at an IPv4 address written in IPv6.
func stands(addr netip.Addr, reach address.Reach) bool {
	if address.NAT64(addr) || metadata[addr] {
		return false
	}
	if _, public := address.PublicAddr(addr); public {
		return true
	}
	if reach != address.Localnet {
		return false
	}
	for _, block := range private {
		if block.Contains(addr) {
			return true
		}
	}

	return false
}
