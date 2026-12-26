"""Vectors of the list of the places the connector of a cell calls: testdata/cell/places.json.

An implementation independent of the Go code (aura/cell/places) and the Rust code (cell::places) in
this repository, from the Python standard library. Run from the repository root:

    python3 -B testdata/gen/places.py           # writes the vectors
    python3 -B testdata/gen/places.py --check   # fails when the file differs

accepted are taken on every aura, localnet_only on the aura of localnet and on none of elsewhere,
where why is address, and refused on no aura. why is the first rule a list breaks: empty, long (more
than most_bytes), many (more than most_places), and then, entry by entry, form, order and address.
A form that is no name=IP:port at all comes before many.
"""

import ipaddress
import json
import pathlib
import re
import sys

PATH = pathlib.Path("testdata/cell/places.json")
MOST_PLACES = 32
MOST_BYTES = 4096
LOCALNET = "aura-localnet"
# How a provider refuses a manifest for its list of places: the header of its answer and its values.
REFUSAL_HEADER = "Aura-Gateway"
REFUSALS = ["places_none", "places_unlisted"]
ELSEWHERE = ["akashnet-2", "aura-localnet-2", "aura-localne", "Aura-localnet", " aura-localnet", ""]

NAME = re.compile(r"[a-z](?:[a-z0-9-]{0,49}[a-z0-9])?")
PORT = re.compile(r"[1-9][0-9]{0,4}")
PRIVATE = [ipaddress.ip_network(block) for block in
           ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]
NEVER = [ipaddress.ip_address(address) for address in ("100.100.100.200", "fd00:ec2::254", "fd20:ce::254")]
PUBLIC = [ipaddress.ip_address(address) for address in ("1.2.3.4", "2606:4700:4700::1111")]


def socket(text):
    """The address and the port of IP:port in its one form, or None."""
    if text.startswith("["):
        host, _, port = text[1:].partition("]:")
        kind = ipaddress.IPv6Address
    else:
        host, _, port = text.partition(":")
        kind = ipaddress.IPv4Address
    try:
        address = kind(host)
    except ValueError:
        return None
    if str(address) != host or "%" in host or getattr(address, "ipv4_mapped", None) is not None:
        return None
    return address if PORT.fullmatch(port) and int(port) <= 65535 else None


def why(text, localnet):
    if not text:
        return "empty"
    if len(text.encode()) > MOST_BYTES:
        return "long"
    entries = [entry.partition("=") for entry in text.split(",")]
    addresses = [socket(address) if equals else None for _, equals, address in entries]
    if None in addresses:
        return "form"
    if len(entries) > MOST_PLACES:
        return "many"
    before = ""
    for (name, _, _), address in zip(entries, addresses):
        if not NAME.fullmatch(name):
            return "form"
        if name <= before:
            return "order"
        before = name
        private = any(address in block for block in PRIVATE if block.version == address.version)
        if address in NEVER or not (address in PUBLIC or localnet and private):
            return "address"
    return None


def many(count, name="p{:02}", address="10.0.0.7:{}"):
    return ",".join(name.format(index) + "=" + address.format(7001 + index) for index in range(count))


def padded(size):
    """A list of more than most_places places, of exactly size bytes."""
    text = many(MOST_PLACES + 1) + ",z=10.0.0.7:7001"
    return text.replace(",z=", ",z" + "x" * (size - len(text)) + "=")


ONE = "schowek=10.0.0.7:7001"
LONGEST = ",".join(
    "n" + "x" * 48 + f"{index:02}=[fd12:3456:789a:bcde:f012:3456:789a:{0xb000 + index:x}]:65535" for index in range(32)
)

ACCEPTED = {
    "a public address": "schowek=1.2.3.4:443",
    "a public address of IPv6": "schowek=[2606:4700:4700::1111]:443",
    "two places": "echo=1.2.3.4:7001,schowek=[2606:4700:4700::1111]:7002",
    "two places at one address": "a=1.2.3.4:7001,b=1.2.3.4:7001",
    "the least port and the most": "a=1.2.3.4:1,b=1.2.3.4:65535",
    "a name of one letter": "a=1.2.3.4:443",
    "a name of 51 bytes": "a" * 51 + "=1.2.3.4:443",
    "a name with digits and hyphens": "a-1--b2=1.2.3.4:443",
    "names in the order of their bytes": "a=1.2.3.4:1,a-b=1.2.3.4:2,a1=1.2.3.4:3,aa=1.2.3.4:4,b=1.2.3.4:5",
}

LOCALNET_ONLY = {
    "one place": ONE,
    "the start of 10.0.0.0/8": "a=10.0.0.0:1",
    "the end of 10.0.0.0/8": "a=10.255.255.255:1",
    "the start of 172.16.0.0/12": "a=172.16.0.0:1",
    "the end of 172.16.0.0/12": "a=172.31.255.255:1",
    "the start of 192.168.0.0/16": "a=192.168.0.0:1",
    "the end of 192.168.0.0/16": "a=192.168.255.255:1",
    "the start of 100.64.0.0/10": "a=100.64.0.0:1",
    "the end of 100.64.0.0/10": "a=100.127.255.255:1",
    "the addresses beside the metadata": "a=100.100.100.199:1,b=100.100.100.201:1,c=[fd00:ec2::253]:1,d=[fd20:ce::255]:1",
    "the start of fc00::/7": "a=[fc00::]:1",
    "the end of fc00::/7": "a=[fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:1",
    "the longer of two runs of zeros shortened": "a=[fd12:0:0:1::1]:443",
    "the first of two equal runs of zeros shortened": "a=[fd12::1:0:0:1:1]:443",
    "one zero left as it is": "a=[fd12:1:2:3:4:5:0:7]:443",
    "a private address after a public one": "a=1.2.3.4:443,b=192.168.64.5:8443",
    "32 places": many(32),
    "the longest 32 places": LONGEST,
}

REFUSED = {
    "nothing": ("", "empty"),
    "4096 bytes": (padded(4096), "many"),
    "4097 bytes": (padded(4097), "long"),
    "33 places": (many(33), "many"),
    "33 places, the last without a port": (many(33).rpartition(":")[0], "form"),
    "a comma alone": (",", "form"),
    "a comma at the end": (ONE + ",", "form"),
    "a comma at the start": ("," + ONE, "form"),
    "two commas": ("a=1.2.3.4:1,,b=1.2.3.4:2", "form"),
    "a space after a comma": ("a=1.2.3.4:1, b=1.2.3.4:2", "form"),
    "a space at the start": (" " + ONE, "form"),
    "a space at the end": (ONE + " ", "form"),
    "a new line at the end": (ONE + "\n", "form"),
    "another separator": ("a=1.2.3.4:1;b=1.2.3.4:2", "form"),
    "names out of order": ("schowek=1.2.3.4:1,echo=1.2.3.4:2", "order"),
    "a name out of order with a capital letter": ("b=1.2.3.4:1,A=1.2.3.4:2", "form"),
    "a name twice": ("a=1.2.3.4:1,a=1.2.3.4:2", "order"),
    "an entry twice": ("a=1.2.3.4:1,a=1.2.3.4:1", "order"),
    "no name": ("1.2.3.4:443", "form"),
    "an empty name": ("=1.2.3.4:443", "form"),
    "a name with a capital letter": ("Schowek=1.2.3.4:443", "form"),
    "a name that starts with a digit": ("1a=1.2.3.4:443", "form"),
    "a name that starts with a hyphen": ("-a=1.2.3.4:443", "form"),
    "a name that ends with a hyphen": ("a-=1.2.3.4:443", "form"),
    "a name with a dot": ("a.b=1.2.3.4:443", "form"),
    "a name with an underscore": ("a_b=1.2.3.4:443", "form"),
    "a name beyond ASCII": ("schówek=1.2.3.4:443", "form"),
    "a place with its provider": ("aura1x/a=1.2.3.4:443", "form"),
    "a name of 52 bytes": ("a" * 52 + "=1.2.3.4:443", "form"),
    "a second equals sign": ("a==1.2.3.4:443", "form"),
    "no address": ("a=", "form"),
    "no port": ("a=1.2.3.4", "form"),
    "an empty port": ("a=1.2.3.4:", "form"),
    "port 0": ("a=1.2.3.4:0", "form"),
    "a port with a leading zero": ("a=1.2.3.4:080", "form"),
    "a port with a sign": ("a=1.2.3.4:+80", "form"),
    "port 65536": ("a=1.2.3.4:65536", "form"),
    "a name of DNS": ("a=xs3.example:443", "form"),
    "a part with a leading zero": ("a=1.2.3.04:443", "form"),
    "three parts": ("a=1.2.3:443", "form"),
    "an address in hex": ("a=0x01020304:443", "form"),
    "a scheme": ("a=http://1.2.3.4:443", "form"),
    "a path": ("a=1.2.3.4:443/x", "form"),
    "IPv6 without brackets": ("a=2606:4700:4700::1111:443", "form"),
    "IPv4 in brackets": ("a=[1.2.3.4]:443", "form"),
    "IPv6 in capitals": ("a=[FD12::7]:443", "form"),
    "IPv6 with a zero it leaves out": ("a=[fd12:0::7]:443", "form"),
    "IPv6 with a part of four digits it shortens": ("a=[fd12::0007]:443", "form"),
    "IPv6 with the shorter of two runs of zeros shortened": ("a=[fd12::1:0:0:0:1]:443", "form"),
    "IPv6 with the second of two equal runs of zeros shortened": ("a=[fd12:0:0:1::1:1]:443", "form"),
    "IPv6 with one zero shortened": ("a=[fd12:1:2:3:4:5::7]:443", "form"),
    "IPv6 with its last parts as IPv4": ("a=[fd12::1.2.3.4]:443", "form"),
    "IPv6 with the zone 0": ("a=[fd12::7%0]:443", "form"),
    "IPv6 with a zone": ("a=[fd12::7%1]:443", "form"),
    "IPv6 with a zone by name": ("a=[fd12::7%eth0]:443", "form"),
    "a public IPv4 mapped in IPv6": ("a=[::ffff:1.2.3.4]:443", "form"),
    "a private IPv4 mapped in IPv6": ("a=[::ffff:10.0.0.7]:443", "form"),
    "a private IPv4 mapped in IPv6 in hex": ("a=[::ffff:a00:7]:443", "form"),
    "a public IPv4 under NAT64": ("a=[64:ff9b::102:304]:443", "address"),
    "a private IPv4 under NAT64": ("a=[64:ff9b::a00:7]:443", "address"),
    "an IPv4 under the local prefix of NAT64": ("a=[64:ff9b:1::102:304]:443", "address"),
    "an IPv4 under 6to4": ("a=[2002:102:304::1]:443", "address"),
    "an address below 10.0.0.0/8": ("a=0.255.255.255:1", "address"),
    "the metadata of Alibaba": ("a=100.100.100.200:80", "address"),
    "the metadata of Amazon over IPv6": ("a=[fd00:ec2::254]:80", "address"),
    "the metadata of Google over IPv6": ("a=[fd20:ce::254]:80", "address"),
    "the metadata of a link": ("a=169.254.169.254:80", "address"),
    "a loopback address": ("a=127.0.0.1:443", "address"),
    "a loopback address of IPv6": ("a=[::1]:443", "address"),
    "the unspecified address": ("a=0.0.0.0:443", "address"),
    "the unspecified address of IPv6": ("a=[::]:443", "address"),
    "a link-local address of IPv6": ("a=[fe80::1]:443", "address"),
    "a site-local address of IPv6": ("a=[fec0::1]:443", "address"),
    "a multicast address": ("a=224.0.0.1:443", "address"),
    "a multicast address of IPv6": ("a=[ff02::1]:443", "address"),
    "the broadcast address": ("a=255.255.255.255:443", "address"),
    "an address of documentation": ("a=192.0.2.7:443", "address"),
    "an address of documentation of IPv6": ("a=[2001:db8::7]:443", "address"),
    "a wrong address after a right one": ("a=1.2.3.4:1,b=127.0.0.1:2", "address"),
}


def vectors():
    for name, text in ACCEPTED.items():
        assert why(text, True) is None and why(text, False) is None, name
    for name, text in LOCALNET_ONLY.items():
        assert why(text, True) is None and why(text, False) == "address", name
    for name, (text, reason) in REFUSED.items():
        assert why(text, True) == why(text, False) == reason, (name, why(text, True), why(text, False))
    assert len(REFUSED["4096 bytes"][0]) == 4096 and len(REFUSED["4097 bytes"][0]) == 4097
    assert len(LONGEST) == 3199

    def listed(lists):
        return [
            {
                "name": name,
                "list": text,
                "places": [dict(zip(("name", "address"), entry.split("="))) for entry in text.split(",")],
            }
            for name, text in lists.items()
        ]

    return {
        "most_places": MOST_PLACES,
        "most_bytes": MOST_BYTES,
        "localnet": LOCALNET,
        "elsewhere": ELSEWHERE,
        "accepted": listed(ACCEPTED),
        "localnet_only": listed(LOCALNET_ONLY),
        "refusal_header": REFUSAL_HEADER,
        "refusals": REFUSALS,
        "refused": [{"name": name, "list": text, "why": reason} for name, (text, reason) in REFUSED.items()],
    }


def main():
    text = json.dumps(vectors(), indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv[1:]:
        if PATH.read_text() != text:
            sys.exit(f"{PATH} differs from its generator")
        return
    PATH.write_text(text)


main()
