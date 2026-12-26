// Package address holds the rules of the address of a provider a caller connects to: the name of its
// host, the one address of the answer of DNS, and the form of host:port. The functions here and
// aura_chain_sdk::address in Rust give the same results; both read testdata/address from an
// independent generator.
//
// Asking DNS and connecting stay with the caller. In both languages it:
//   - takes Reach only from the configuration of the aura it works with, never from a host, a
//     lease or a node;
//   - checks the host of the URI as it is written on the chain and takes it only in its one form
//     (no percent-encoding, no user, path or query);
//   - asks DNS only when Reach.Resolves, for the host with a dot at its end (no search domain), for
//     addresses of both families, and connects to the one address Dial gives, never to the name and
//     never to another address of the answer: that address depends only on the set of addresses in
//     the answer, not on their order, which the resolver of the caller sorts by its own routes;
//   - sends no byte of data before it checks the certificate of the provider in the handshake: TLS
//     only outside aura-localnet, no resumption of a session, no 0-RTT;
//   - takes no proxy of the environment and follows no redirect.
//
// The caller in Go is the SenderGateway of aura/provider/client. It differs from the gateway of Rust
// (aura_chain_sdk::gateway) in four things:
//   - the certificate comes from the chain in the handshake, by the number of the one the gateway
//     shows, whose signature it checks, and counts at the clock of the caller; Rust takes only the
//     bytes of a certificate the caller read before, which counts at the time of the header over
//     its proof;
//   - the name of TLS is the host itself; Rust puts mtls. before it;
//   - DNS is asked once a connection; Rust asks once a read of the address from the chain;
//   - every failure of a connection comes at one moment, a fixed time after the connection starts,
//     with one class of error, so it tells the provider and the person nothing of the network of the
//     caller; a context of the caller that ends first ends the connection with that context. In Rust
//     a connection fails at once, and only a search that found nothing ends at a fixed time.
//
// No table tells an internal target with a public address from a public one; the conditions above
// leave of such a target a blind connection and a ClientHello.
package address

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Reach is where the provider is: the caller names it from the aura it works with, never guesses it
// from a host.
type Reach int

const (
	// Public is every aura but aura-localnet: a DNS name whose addresses are all public.
	Public Reach = iota
	// Localnet is aura-localnet: localhost or a name under it, at 127.0.0.1, with no DNS.
	Localnet
)

// LocalnetChainID is the chain id of the aura that runs on one computer.
const LocalnetChainID = "aura-localnet"

// Of is where the hosts of the aura chain auraChainID are: it follows from the chain alone, never from
// a host.
func Of(auraChainID string) Reach {
	if auraChainID == LocalnetChainID {
		return Localnet
	}

	return Public
}

// Resolves says whether the caller asks DNS for the addresses of a host: never on aura-localnet.
func (reach Reach) Resolves() bool { return reach == Public }

var (
	// ErrHost is a host that is not a DNS name in its one form, or not one of its reach.
	ErrHost = errors.New("the host is not a name a caller connects to")
	// ErrEndpoint is a text that is not host:port in its one form.
	ErrEndpoint = errors.New("not host:port in its one form")
	// ErrNoAddress is a host DNS gave no address for.
	ErrNoAddress = errors.New("the host has no address")
	// ErrResolved is an address given for a host on aura-localnet, where no DNS is asked.
	ErrResolved = errors.New("an address of a host on aura-localnet, where the caller asks no DNS")
	// ErrAddress is an address of a host that is not public.
	ErrAddress = errors.New("an address of the host is not public")
	// ErrTooManyAddresses is a host DNS gave more than MostAddresses distinct addresses for.
	ErrTooManyAddresses = errors.New("the host has more addresses than a caller takes")
)

// MostAddresses bounds the distinct addresses of a host, each in its form to dial: an answer of DNS
// with more is refused whole.
const MostAddresses = 16

// loopback is the address of every host on aura-localnet.
var loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// mostNameBytes and mostLabelBytes bound a DNS name and its label.
const (
	mostNameBytes  = 253
	mostLabelBytes = 63
)

// notPublic4 are the blocks of IPv4 no caller connects to: this network, private, shared (CGNAT),
// loopback, link-local, IETF protocol assignments, documentation, the 6to4 relay, benchmarking,
// multicast, reserved and broadcast.
var notPublic4 = prefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)

// notPublic6 are the blocks of 2000::/3 no caller connects to: IETF protocol assignments (Teredo
// among them), documentation, 6to4 and the second documentation block.
var notPublic6 = prefixes("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")

var (
	global6 = netip.MustParsePrefix("2000::/3")
	nat64   = netip.MustParsePrefix("64:ff9b::/96")
)

func prefixes(texts ...string) []netip.Prefix {
	blocks := make([]netip.Prefix, len(texts))
	for i, text := range texts {
		blocks[i] = netip.MustParsePrefix(text)
	}

	return blocks
}

// CheckHost says whether host is a DNS name in small letters a caller connects to at reach: labels
// of letters, digits and hyphens, no hyphen at an edge, at most 63 bytes each and 253 in all, no dot
// at the end, a last label that begins with a letter (so never an address in any form); localhost
// or a name under it on aura-localnet, any other name of at least two labels elsewhere.
func CheckHost(host string, reach Reach) error {
	if err := checkName(host); err != nil {
		return err
	}
	local := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if local != (reach == Localnet) {
		return fmt.Errorf("%w: %q is not a host of this aura", ErrHost, host)
	}
	if reach == Public && !strings.Contains(host, ".") {
		return fmt.Errorf("%w: %q has one label, after which a resolver puts its search domain", ErrHost, host)
	}

	return nil
}

// checkName says whether host is a DNS name in its one form, whatever its reach.
func checkName(host string) error {
	if len(host) == 0 || len(host) > mostNameBytes {
		return fmt.Errorf("%w: %q", ErrHost, host)
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !isLabel(label) {
			return fmt.Errorf("%w: %q", ErrHost, host)
		}
	}
	if last := labels[len(labels)-1]; last[0] < 'a' || last[0] > 'z' {
		return fmt.Errorf("%w: %q is an address, not a name", ErrHost, host)
	}

	return nil
}

// Endpoint is the host and the port of the guard of a shared service, as its binding names them.
type Endpoint struct {
	Host string
	Port uint16
}

// ParseEndpoint takes host:port in its one form: a DNS name by the rules of CheckHost without its
// reach, a colon and a port from 1 to 65535 in decimal without a leading zero; no scheme, no path
// and never an address. The reach stays with the caller: it takes the host only through Dial.
func ParseEndpoint(text string) (Endpoint, error) {
	host, port, found := strings.Cut(text, ":")
	if !found {
		return Endpoint{}, fmt.Errorf("%w: %q", ErrEndpoint, text)
	}
	if err := checkName(host); err != nil {
		return Endpoint{}, fmt.Errorf("%w: %w", ErrEndpoint, err)
	}
	// A first digit from 1 refuses a sign and a leading zero; ParseUint every other character.
	if port == "" || port[0] < '1' || port[0] > '9' {
		return Endpoint{}, fmt.Errorf("%w: the port of %q", ErrEndpoint, text)
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return Endpoint{}, fmt.Errorf("%w: the port of %q", ErrEndpoint, text)
	}

	return Endpoint{Host: host, Port: uint16(number)}, nil
}

// String is the one form ParseEndpoint takes.
func (e Endpoint) String() string { return fmt.Sprintf("%s:%d", e.Host, e.Port) }

func isLabel(label string) bool {
	if len(label) == 0 || len(label) > mostLabelBytes || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := range len(label) {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}

	return true
}

// Dial gives the one address a caller connects to for host at reach, resolved being what DNS gave
// for it: 127.0.0.1 on aura-localnet, where resolved must be empty, and elsewhere the least address
// of resolved in its form to dial (an IPv4 address mapped into IPv6 as IPv4), when each one is public
// and there are at most MostAddresses distinct ones. One address that is not public refuses them
// all, and so do too many; a refusal names the host first, then an empty answer, then the first
// address that is not public, then too many addresses.
//
// The least address is by netip.Addr.Compare: every IPv4 address before every IPv6 address, and
// within a family by the bytes of the address, the same order as Ord of IpAddr in Rust. It depends
// only on the set of addresses of resolved, never on their order.
func Dial(host string, reach Reach, resolved []netip.Addr) (netip.Addr, error) {
	if err := CheckHost(host, reach); err != nil {
		return netip.Addr{}, err
	}
	if reach == Localnet {
		if len(resolved) != 0 {
			return netip.Addr{}, ErrResolved
		}

		return loopback, nil
	}
	if len(resolved) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: %q", ErrNoAddress, host)
	}
	distinct := make(map[netip.Addr]struct{}, len(resolved))
	var least netip.Addr
	for _, addr := range resolved {
		public, ok := PublicAddr(addr)
		if !ok {
			return netip.Addr{}, fmt.Errorf("%w: %s of %q", ErrAddress, addr, host)
		}
		distinct[public] = struct{}{}
		if !least.IsValid() || public.Compare(least) < 0 {
			least = public
		}
	}
	if len(distinct) > MostAddresses {
		return netip.Addr{}, fmt.Errorf("%w: %d of %q", ErrTooManyAddresses, len(distinct), host)
	}

	return least, nil
}

// Socket gives the address IP:port of text in its one form, the one netip and SocketAddr of Rust write:
// a port from 1, no name, no zone and no IPv4 address mapped into IPv6.
func Socket(text string) (netip.AddrPort, bool) {
	socket, err := netip.ParseAddrPort(text)
	if err != nil || socket.String() != text || socket.Port() == 0 || socket.Addr().Zone() != "" || socket.Addr().Is4In6() {
		return netip.AddrPort{}, false
	}

	return socket, true
}

// NAT64 says whether addr carries an IPv4 address under the NAT64 prefix 64:ff9b::/96.
func NAT64(addr netip.Addr) bool { return nat64.Contains(addr) }

// PublicAddr gives addr in the form to dial when it is public: an IPv4 address outside notPublic4, an
// IPv6 address in 2000::/3 outside notPublic6, or an IPv4 address written in IPv6, mapped (dialled
// as IPv4) or under the NAT64 prefix 64:ff9b::/96 (dialled as it is), whose IPv4 address is public.
// An address with a zone is never public.
func PublicAddr(addr netip.Addr) (netip.Addr, bool) {
	if !addr.IsValid() || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.Is4() {
		for _, block := range notPublic4 {
			if block.Contains(addr) {
				return netip.Addr{}, false
			}
		}

		return addr, true
	}
	if NAT64(addr) {
		inside := addr.As16()
		if _, ok := PublicAddr(netip.AddrFrom4([4]byte(inside[12:]))); !ok {
			return netip.Addr{}, false
		}

		return addr, true
	}
	if !global6.Contains(addr) {
		return netip.Addr{}, false
	}
	for _, block := range notPublic6 {
		if block.Contains(addr) {
			return netip.Addr{}, false
		}
	}

	return addr, true
}
