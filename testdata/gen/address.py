"""Vectors of the address of a provider a caller connects to: testdata/address/vectors.json.

x calls a service at the ingress host of its lease and the sender of the secrets calls the gateway
of a provider; both take the host and its address only by these rules. Go
(package aura/address) and Rust (aura_chain_sdk::address) take exactly the cases with no refusal.
Run from the repository root:

    python3 -B testdata/gen/address.py           # writes the vectors
    python3 -B testdata/gen/address.py --check   # fails when the file differs

A host is a DNS name in small letters, never an address: labels of letters, digits and hyphens, no
hyphen at an edge, at most 63 bytes each and 253 in all, no dot at the end, and a last label that
begins with a letter; outside aura-localnet it has at least two labels, since a resolver would put a
search domain after one label alone (the caller asks DNS for the host with a dot at its end). On
aura-localnet, a reach the caller names, never one it guesses from a name,
the host is localhost or under it, the caller asks no DNS and connects to 127.0.0.1. On every other
aura the caller connects to one address of the host from DNS, and only when every address of the
answer is public: an IPv4 address outside the blocks below, an IPv6 address in 2000::/3 outside the
blocks below, or an IPv4 address written in IPv6 (mapped ::ffff:0:0/96, which the caller dials as
IPv4, or the NAT64 prefix 64:ff9b::/96) whose IPv4 address is public, and when the answer has at
most 16 distinct addresses in their form to dial. The one address is the least of them: every IPv4
address before every IPv6 address, and within a family by the bytes of the address, whatever the
order of the answer. A refusal names host, no_address (DNS gave none), resolved (an address given on
aura-localnet), address (the first address that is not public) or too_many (more than 16 distinct
addresses), the first of them that holds in this order. An endpoint, the address of the guard of a
shared service in its binding, is host:port: a host by the rule of the name, whatever its reach, and
a port from 1 to 65535 in decimal without a leading zero. A gateway, the host URI of a provider on the
chain, is https:// in small letters, a host at its reach and, after a colon, such a port, or 443 with
no colon. The chain takes more forms of it; a refusal names shape (not https:// with only a host and a
port after it), port or host, the first of them that holds in this order.
"""

import ipaddress
import json
import pathlib
import re
import sys

# Blocks of IPv4 no caller connects to: this network, private, shared (CGNAT), loopback,
# link-local, IETF protocol assignments, documentation, the 6to4 relay, benchmarking, multicast,
# reserved and broadcast.
NOT_PUBLIC_V4 = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
]

# Blocks of 2000::/3 no caller connects to: IETF protocol assignments (Teredo among them),
# documentation, 6to4 and the second documentation block.
NOT_PUBLIC_V6 = ["2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"]

LOCALNET, PUBLIC = "localnet", "public"

# The most distinct addresses of a host a caller takes.
MOST_ADDRESSES = 16


def public(text):
    """The address to dial for text when it is public, else None: the rule of the docstring,
    written apart from the code it checks."""
    address = ipaddress.ip_address(text)
    if address.version == 6 and address.ipv4_mapped is not None:
        return public(str(address.ipv4_mapped))
    if address.version == 4:
        if any(address in ipaddress.ip_network(block) for block in NOT_PUBLIC_V4):
            return None
        return str(address)
    if address in ipaddress.ip_network("64:ff9b::/96"):
        embedded = ipaddress.ip_address(int(address) & 0xFFFFFFFF)
        return str(address) if public(str(embedded)) else None
    if address not in ipaddress.ip_network("2000::/3"):
        return None
    if any(address in ipaddress.ip_network(block) for block in NOT_PUBLIC_V6):
        return None
    return str(address)


# Each address with its expected verdict, written by hand: the generator checks them against
# public() so that the table above and these lines must agree.
ADDRESSES = [
    # IPv4, public
    ("1.1.1.1", True), ("8.8.8.8", True), ("93.184.216.34", True), ("100.63.255.255", True),
    ("100.128.0.0", True), ("172.15.255.255", True), ("172.32.0.0", True), ("192.0.1.255", True),
    ("192.0.3.0", True), ("192.88.98.255", True), ("192.88.100.0", True), ("192.167.255.255", True),
    ("192.169.0.0", True), ("198.17.255.255", True), ("198.20.0.0", True), ("198.51.99.255", True),
    ("198.51.101.0", True), ("203.0.112.255", True), ("203.0.114.0", True), ("223.255.255.255", True),
    ("1.0.0.0", True), ("9.255.255.255", True), ("11.0.0.0", True), ("126.255.255.255", True),
    ("128.0.0.0", True), ("169.253.255.255", True), ("169.255.0.0", True),
    # IPv4, not public: each block at both its ends
    ("0.0.0.0", False), ("0.255.255.255", False), ("10.0.0.0", False), ("10.255.255.255", False),
    ("100.64.0.0", False), ("100.127.255.255", False), ("127.0.0.1", False), ("127.255.255.255", False),
    ("169.254.0.0", False), ("169.254.169.254", False), ("169.254.255.255", False),
    ("172.16.0.0", False), ("172.31.255.255", False), ("192.0.0.0", False), ("192.0.0.9", False),
    ("192.0.0.255", False), ("192.0.2.0", False), ("192.0.2.255", False), ("192.88.99.0", False),
    ("192.88.99.255", False), ("192.168.0.0", False), ("192.168.255.255", False),
    ("198.18.0.0", False), ("198.19.255.255", False), ("198.51.100.0", False),
    ("198.51.100.255", False), ("203.0.113.0", False), ("203.0.113.255", False),
    ("224.0.0.0", False), ("239.255.255.255", False), ("240.0.0.0", False),
    ("255.255.255.254", False), ("255.255.255.255", False),
    # IPv6, public
    ("2606:4700:4700::1111", True), ("2a00:1450:4001:80b::200e", True), ("2000::", True),
    ("2001:200::", True), ("2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", False),
    ("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", True), ("2001:db9::", True),
    ("2001:4860:4860::8888", True), ("2003::", True), ("2001:ffff::", True),
    ("3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", True), ("3fff:1000::", True),
    ("3fff:fff::", False), ("3fff::", False), ("3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff", False),
    ("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", True),
    # IPv6, not public
    ("::", False), ("::1", False), ("::2", False), ("::7f00:1", False), ("::808:808", False),
    ("::ffff:0:808:808", False), ("64:ff9b:1::808:808", False), ("100::", False), ("100::1", False),
    ("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", False), ("2001::", False), ("2001::1", False),
    ("2001:0:4136:e378:8000:63bf:3fff:fdd2", False), ("2001:2::", False), ("2001:10::", False),
    ("2001:20::", False), ("2001:db8::", False), ("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", False),
    ("2002::", False), ("2002:c000:204::1", False), ("2002:808:808::1", False),
    ("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", False), ("4000::", False), ("5f00::1", False),
    ("fc00::", False), ("fd00::1", False), ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", False),
    ("fe80::", False), ("fe80::1", False), ("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", False),
    ("fec0::", False), ("fec0::1", False), ("feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", False),
    ("ff00::", False), ("ff02::1", False), ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", False),
    # IPv4 written in IPv6
    ("::ffff:8.8.8.8", True), ("::ffff:1.1.1.1", True), ("::ffff:127.0.0.1", False),
    ("::ffff:10.0.0.1", False), ("::ffff:192.168.1.1", False), ("::ffff:169.254.169.254", False),
    ("::ffff:100.64.0.1", False), ("::ffff:0.0.0.0", False), ("::ffff:255.255.255.255", False),
    ("64:ff9b::808:808", True), ("64:ff9b::101:101", True), ("64:ff9b::7f00:1", False),
    ("64:ff9b::a00:1", False), ("64:ff9b::c0a8:101", False), ("64:ff9b::a9fe:a9fe", False),
    ("64:ff9b::6440:1", False), ("64:ff9b::", False), ("64:ff9b::ffff:ffff", False),
    ("64:ff9b::1:808:808", False),
]


def is_host(text, reach):
    """The rule of a host in the docstring."""
    if not 0 < len(text) <= 253:
        return False
    labels = text.split(".")
    for label in labels:
        if not 0 < len(label) <= 63 or label[0] == "-" or label[-1] == "-":
            return False
        if any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789-" for ch in label):
            return False
    if not "a" <= labels[-1][0] <= "z":
        return False
    local = text == "localhost" or text.endswith(".localhost")
    return local if reach == LOCALNET else not local and len(labels) > 1


def is_endpoint(text):
    """Whether text is host:port in its one form, by a pattern apart from the code it checks."""
    host, colon, port = text.partition(":")
    if not colon or not re.fullmatch(r"[1-9][0-9]{0,4}", port, re.ASCII) or int(port) > 65535:
        return False
    # A name is a host of the localnet or of every other aura, or one label alone.
    return is_host(host, LOCALNET) or is_host(host, PUBLIC) or is_host(host + ".example", PUBLIC) and re.fullmatch(r"[a-z][a-z0-9-]*", host) is not None


def gateway(uri, reach):
    """The rule of the docstring for a gateway: (refusal, None) or (None, host:port), by a pattern
    apart from the code it checks."""
    found = re.fullmatch(r"https://(\[[^\]]*\]|[^:/?#@]*)(:[^/?#@]*)?", uri)
    if not found:
        return "shape", None
    host, port = found[1], ":443" if found[2] is None else found[2]
    if not re.fullmatch(r":[1-9][0-9]{0,4}", port, re.ASCII) or int(port[1:]) > 65535:
        return "port", None
    return (None, host + port) if is_host(host, reach) else ("host", None)


def one_address(host, reach, resolved):
    """The rule of the docstring for a dial: (refusal, None) or (None, the one address)."""
    if not is_host(host, reach):
        return "host", None
    if reach == LOCALNET:
        return ("resolved", None) if resolved else (None, "127.0.0.1")
    if not resolved:
        return "no_address", None
    dials = [public(text) for text in resolved]
    if None in dials:
        return "address", None
    distinct = {ipaddress.ip_address(text) for text in dials}
    if len(distinct) > MOST_ADDRESSES:
        return "too_many", None
    least = min(distinct, key=lambda address: (address.version, address.packed))
    return None, str(least)


LABEL63 = "a" * 63
INGRESS = "dtbcvh3b0ubccmda3r4q32bbi6vn6epif2qnlueamd9fv1ghh4h0"

HOSTS = [
    # (host, accepted on localnet, accepted elsewhere)
    ("localhost", True, False),
    (INGRESS + ".localhost", True, False),
    ("a.b.localhost", True, False),
    ("provider.example", False, True),
    (INGRESS + ".provider.example", False, True),
    ("xn--bcher-kva.example", False, True),
    ("a-b.example", False, True),
    ("example", False, False),
    ("internal", False, False),
    ("0a.example", False, True),
    ("a.b0", False, True),
    (".".join([LABEL63] * 3 + ["a" * 61]), False, True),
    (".".join([LABEL63] * 3 + ["a" * 62]), False, False),
    ("a" * 64 + ".example", False, False),
    (LABEL63 + ".example", False, True),
    ("", False, False),
    (".", False, False),
    ("example.", False, False),
    ("localhost.", False, False),
    (".example", False, False),
    ("a..example", False, False),
    ("-a.example", False, False),
    ("a-.example", False, False),
    ("Provider.example", False, False),
    ("LOCALHOST", False, False),
    ("a_b.example", False, False),
    ("a b.example", False, False),
    ("provider.example:443", False, False),
    ("user@provider.example", False, False),
    ("provider.example/", False, False),
    ("127.0.0.1", False, False),
    ("1.2.3.4", False, False),
    ("127.1", False, False),
    ("2130706433", False, False),
    ("0x7f000001", False, False),
    ("0x7f.0.0.1", False, False),
    ("a.0x7f", False, False),
    ("a.1", False, False),
    ("a.1a", False, False),
    ("::1", False, False),
    ("[::1]", False, False),
    ("localhost.example", False, True),
    ("localhostx", False, False),
    ("localhostx.example", False, True),
    ("xlocalhost", False, False),
    ("xlocalhost.example", False, True),
    ("a.xlocalhost", False, True),
    ("b\u00fccher.example", False, False),
    ("provider.example\u0000", False, False),
    ("provider\u3002example", False, False),
    ("provider.example\r\n", False, False),
    ("provider\t.example", False, False),
    ("provider.exa\nmple", False, False),
]


# Sixteen and seventeen distinct public addresses, in an order that is not theirs.
SIXTEEN = [f"8.8.{n}.8" for n in range(16, 0, -1)]
SEVENTEEN = SIXTEEN + ["2606:4700:4700::1111"]

DIALS = [
    # (host, reach, resolved, refusal, the one address), written by hand: the generator checks them
    # against one_address() so that the rule and these lines must agree.
    ("localhost", LOCALNET, [], None, "127.0.0.1"),
    (INGRESS + ".localhost", LOCALNET, [], None, "127.0.0.1"),
    ("localhost", LOCALNET, ["127.0.0.1"], "resolved", None),
    ("localhost", PUBLIC, ["127.0.0.1"], "host", None),
    ("provider.example", LOCALNET, [], "host", None),
    ("provider.example", PUBLIC, [], "no_address", None),
    ("provider.example", PUBLIC, ["8.8.8.8"], None, "8.8.8.8"),
    ("provider.example", PUBLIC, ["::ffff:8.8.8.8"], None, "8.8.8.8"),
    ("provider.example", PUBLIC, ["2606:4700:4700::1111"], None, "2606:4700:4700::1111"),
    # The least address, whatever the order and the families of the answer.
    ("provider.example", PUBLIC, ["8.8.8.8", "2606:4700:4700::1111", "::ffff:1.1.1.1", "64:ff9b::808:808"], None, "1.1.1.1"),
    ("provider.example", PUBLIC, ["64:ff9b::808:808", "::ffff:1.1.1.1", "2606:4700:4700::1111", "8.8.8.8"], None, "1.1.1.1"),
    ("provider.example", PUBLIC, ["2606:4700:4700::1111", "8.8.8.8"], None, "8.8.8.8"),
    ("provider.example", PUBLIC, ["2606:4700:4700::1111", "223.255.255.255"], None, "223.255.255.255"),
    ("provider.example", PUBLIC, ["2606:4700:4700::1111", "64:ff9b::808:808"], None, "64:ff9b::808:808"),
    ("provider.example", PUBLIC, ["2a00:1450:4001:80b::200e", "2606:4700:4700::1111"], None, "2606:4700:4700::1111"),
    # By the value of the address, not its text: 9 before 11, db9 before 1000.
    ("provider.example", PUBLIC, ["11.0.0.1", "9.9.9.9"], None, "9.9.9.9"),
    ("provider.example", PUBLIC, ["2001:1000::", "2001:db9::"], None, "2001:db9::"),
    ("provider.example", PUBLIC, ["::ffff:9.9.9.9", "::ffff:11.0.0.1"], None, "9.9.9.9"),
    # One address that is not public refuses them all, the first of them named.
    ("provider.example", PUBLIC, ["8.8.8.8", "10.0.0.1"], "address", None),
    ("provider.example", PUBLIC, ["::ffff:10.0.0.1", "8.8.8.8"], "address", None),
    ("provider.example", PUBLIC, ["8.8.8.8", "64:ff9b::a00:1"], "address", None),
    ("provider.example", PUBLIC, ["2606:4700:4700::1111", "fe80::1"], "address", None),
    # At most sixteen distinct addresses, each counted once in its form to dial.
    ("provider.example", PUBLIC, SIXTEEN, None, "8.8.1.8"),
    ("provider.example", PUBLIC, SEVENTEEN, "too_many", None),
    ("provider.example", PUBLIC, SEVENTEEN[::-1], "too_many", None),
    ("provider.example", PUBLIC, SIXTEEN + SIXTEEN[::-1] + ["::ffff:" + text for text in SIXTEEN], None, "8.8.1.8"),
    # A refusal of an address comes before too many.
    ("provider.example", PUBLIC, SEVENTEEN + ["10.0.0.1"], "address", None),
    ("provider.example", PUBLIC, ["10.0.0.1"] + SEVENTEEN, "address", None),
    ("Provider.example", PUBLIC, ["8.8.8.8"], "host", None),
    ("8.8.8.8", PUBLIC, ["8.8.8.8"], "host", None),
]


ENDPOINTS = [
    # (host:port, accepted), written by hand like the hosts.
    ("xs3.provider.example:8443", True), ("localhost:1", True), ("xs3.localhost:65535", True),
    ("xs3:8443", True), ("a.b0:80", True), (LABEL63 + ".example:443", True),
    ("", False), (":", False), (":443", False), ("provider.example", False), ("provider.example:", False),
    ("provider.example:0", False), ("provider.example:65536", False), ("provider.example:99999", False),
    ("provider.example:18446744073709551617", False), ("provider.example:080", False),
    ("provider.example:+80", False), ("provider.example:-1", False), ("provider.example:80 ", False),
    (" provider.example:80", False), ("provider.example:80\n", False), ("provider.example:8_0", False),
    ("provider.example:0x50", False), ("provider.example:https", False), ("provider.example:80:80", False),
    ("provider.example:\u0661", False), ("Provider.example:443", False), ("provider.example.:443", False),
    ("https://provider.example:443", False), ("user@provider.example:443", False),
    ("provider.example:443/", False), ("127.0.0.1:443", False), ("[::1]:443", False), ("::1:443", False),
    ("1:443", False), ("a.1:443", False), ("a" * 64 + ".example:443", False), ("a_b.example:443", False),
]


GATEWAYS = [
    # (host URI, reach, refusal, host:port), written by hand like the dials.
    ("https://provider.example", PUBLIC, None, "provider.example:443"),
    ("https://provider.example:443", PUBLIC, None, "provider.example:443"),
    ("https://provider.example:1", PUBLIC, None, "provider.example:1"),
    ("https://gw-1.provider.example:65535", PUBLIC, None, "gw-1.provider.example:65535"),
    ("https://localhost:8443", LOCALNET, None, "localhost:8443"),
    ("https://provider.localhost", LOCALNET, None, "provider.localhost:443"),
    ("", PUBLIC, "shape", None),
    ("provider.example:8443", PUBLIC, "shape", None),
    ("http://provider.example:8443", PUBLIC, "shape", None),
    ("https:/provider.example", PUBLIC, "shape", None),
    (" https://provider.example", PUBLIC, "shape", None),
    ("HTTPS://provider.example", PUBLIC, "shape", None),
    ("https://user@provider.example", PUBLIC, "shape", None),
    ("https://provider.example/", PUBLIC, "shape", None),
    ("https://provider.example:8443/", PUBLIC, "shape", None),
    ("https://provider.example:8443/status", PUBLIC, "shape", None),
    ("https://provider.example?q=1", PUBLIC, "shape", None),
    ("https://provider.example?", PUBLIC, "shape", None),
    ("https://provider.example#f", PUBLIC, "shape", None),
    ("https://provider.example#", PUBLIC, "shape", None),
    # Three faults: the shape comes first.
    ("https://user@Provider.example:0", PUBLIC, "shape", None),
    ("https://provider.example:", PUBLIC, "port", None),
    ("https://provider.example:0", PUBLIC, "port", None),
    ("https://provider.example:08443", PUBLIC, "port", None),
    ("https://provider.example:65536", PUBLIC, "port", None),
    ("https://provider.example:99999", PUBLIC, "port", None),
    ("https://provider.example:+80", PUBLIC, "port", None),
    ("https://provider.example:80:80", PUBLIC, "port", None),
    ("https://provider.example:https", PUBLIC, "port", None),
    # Two faults: the port comes before the host.
    ("https://Provider.example:0", PUBLIC, "port", None),
    ("https://", PUBLIC, "host", None),
    ("https://:8443", PUBLIC, "host", None),
    ("https://Provider.example", PUBLIC, "host", None),
    ("https://provider.example.", PUBLIC, "host", None),
    ("https://provider:8443", PUBLIC, "host", None),
    ("https://under score:8443", PUBLIC, "host", None),
    ("https://provid%65r.example", PUBLIC, "host", None),
    ("https://provider.example\n", PUBLIC, "host", None),
    ("https://1.2.3.4", PUBLIC, "host", None),
    ("https://127.0.0.1:8443", PUBLIC, "host", None),
    ("https://[::1]", PUBLIC, "host", None),
    ("https://[::1]:8443", PUBLIC, "host", None),
    ("https://localhost:8443", PUBLIC, "host", None),
    ("https://provider.example:8443", LOCALNET, "host", None),
    ("https://127.0.0.1:8443", LOCALNET, "host", None),
]


def cases():
    addresses = []
    for text, expected in ADDRESSES:
        dial = public(text)
        if (dial is not None) != expected:
            sys.exit(f"{text}: the table says {dial is not None}, the line says {expected}")
        # An independent check of the table: Python's own reading of the registries of IANA
        # (is_global) never calls an address the table takes not global.
        address = ipaddress.ip_address(text)
        inside = address.ipv4_mapped if address.version == 6 else None
        if address in ipaddress.ip_network("64:ff9b::/96"):
            inside = ipaddress.ip_address(int(address) & 0xFFFFFFFF)
        if dial is not None and not (inside or address).is_global:
            sys.exit(f"{text}: the table takes an address Python does not call global")
        addresses.append({"address": text, "dial": dial})
    hosts = []
    for host, localnet, elsewhere in HOSTS:
        for reach, expected in ((LOCALNET, localnet), (PUBLIC, elsewhere)):
            if is_host(host, reach) != expected:
                sys.exit(f"{host!r} on {reach}: the rule says {not expected}, the line says {expected}")
        hosts.append({"host": host, "localnet": localnet, "public": elsewhere})
    texts = [text for text, _ in ADDRESSES]
    if len(set(texts)) != len(texts) or len({h for h, _, _ in HOSTS}) != len(HOSTS):
        sys.exit("a case is twice")
    dials = []
    for host, reach, resolved, refused, expected in DIALS:
        if one_address(host, reach, resolved) != (refused, expected):
            sys.exit(f"{host!r} on {reach} {resolved}: the rule says {one_address(host, reach, resolved)}, the line says {(refused, expected)}")
        dials.append({"host": host, "reach": reach, "resolved": resolved, "refused": refused, "dial": expected})
    for text, expected in ENDPOINTS:
        if is_endpoint(text) != expected:
            sys.exit(f"{text!r}: the rule says {not expected}, the line says {expected}")
    if len({text for text, _ in ENDPOINTS}) != len(ENDPOINTS):
        sys.exit("an endpoint is twice")
    endpoints = [{"endpoint": text, "accepted": accepted} for text, accepted in ENDPOINTS]
    gateways = []
    for uri, reach, refused, authority in GATEWAYS:
        if gateway(uri, reach) != (refused, authority):
            sys.exit(f"{uri!r} on {reach}: the rule says {gateway(uri, reach)}, the line says {(refused, authority)}")
        gateways.append({"uri": uri, "reach": reach, "refused": refused, "authority": authority})
    if len({(uri, reach) for uri, reach, _, _ in GATEWAYS}) != len(GATEWAYS):
        sys.exit("a gateway is twice")
    return addresses, hosts, dials, endpoints, gateways


def vectors():
    addresses, hosts, dials, endpoints, gateways = cases()
    parts = __doc__.split("\n\n")
    return {
        "description": " ".join((parts[1] + " " + parts[3]).split()),
        "addresses": addresses,
        "hosts": hosts,
        "dials": dials,
        "endpoints": endpoints,
        "gateways": gateways,
    }


def main():
    path = pathlib.Path(__file__).resolve().parent.parent / "address" / "vectors.json"
    text = json.dumps(vectors(), indent=2, ensure_ascii=True) + "\n"
    if sys.argv[1:] == ["--check"]:
        if not path.exists() or path.read_text() != text:
            sys.exit(f"{path} differs from the generator; run python3 -B testdata/gen/address.py")
        return
    if sys.argv[1:]:
        sys.exit("usage: address.py [--check]")
    path.write_text(text)


if __name__ == "__main__":
    main()
