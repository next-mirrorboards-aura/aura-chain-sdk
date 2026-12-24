"""Vectors of the host of a service on a lease and at a place (FW-316): testdata/ingress/vectors.json.

An implementation independent of the Go code (aura/ingress) and the Rust code (cell::ingress) in
this repository, from the Python standard library. Run from the repository root:

    python3 -B testdata/gen/ingress.py           # writes the vectors
    python3 -B testdata/gen/ingress.py --check   # fails when the file differs
"""

import base64
import hashlib
import json
import pathlib
import sys

PATH = pathlib.Path("testdata/ingress/vectors.json")

LEASES = json.loads(pathlib.Path("aura/attestation/testdata/report-data.json").read_text())["vectors"]

LONGEST = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 8])

REFUSED = {
    "an empty domain": "",
    "a capital letter": "Provider.example",
    "a trailing dot": "provider.example.",
    "a leading dot": ".provider.example",
    "an empty label": "provider..example",
    "a wildcard": "*.provider.example",
    "a label that starts with a hyphen": "-provider.example",
    "a label that ends with a hyphen": "provider-.example",
    "an underscore": "provider_1.example",
    "a letter outside ASCII": "próba.example",
    "a port": "provider.example:80",
    "a path": "provider.example/x",
    "a space": "provider.example ",
    "a new line": "provider.example\n",
    "an address of IPv4": "192.0.2.7",
    "an address of IPv6": "2001:db8::7",
    "a last label that is a number": "provider.7",
    "a last label that is a hexadecimal number": "provider.0x7f",
    "a label of 64 characters": "a" * 64 + ".example",
    "a domain too long for a host": LONGEST + "d",
}

PROVIDER = LEASES[0]["lease"]["provider"]

PLACES = [
    ("xs3", "localhost"),
    ("xs3", "provider.example"),
    ("xs3-1", "localhost"),
    ("a", "a-1.0b.c"),
    ("xn--prba-6qa", "provider.example"),
    ("a" * 51, LONGEST),
]

REFUSED_PLACES = {
    "an empty name": "",
    "a name with a dot": "xs3.a",
    "a name that is a dot": ".",
    "a name with a dot at its end": "xs3.",
    "a capital letter": "Xs3",
    "a letter outside ASCII": "próba",
    "a capital letter in punycode": "XN--prba-6qa",
    "a name that starts with a digit": "3xs",
    "a name that starts with a hyphen": "-xs3",
    "a name that ends with a hyphen": "xs3-",
    "a wildcard": "*",
    "an underscore": "xs_3",
    "a port": "xs3:80",
    "a space": "xs3 ",
    "a new line": "xs3\n",
    "a name as long as the label of a lease": "a" * 52,
    "the label of a lease": "dtbcvh3b0ubccmda3r4q32bbi6vn6epif2qnlueamd9fv1ghh4h0",
}

PORTS = {"1": 1, "80": 80, "8443": 8443, "65535": 65535}

REFUSED_PORTS = ["", "0", "0443", "+80", "-1", "65536", "18446744073709551617", " 80", "80 ", "80\n", "8_0", "0x50", "٨٠", "http"]


def host(lease, service, domain):
    data = "aura/ingress/host/v1/" + lease + "/" + service
    digest = hashlib.sha256(data.encode()).digest()
    return base64.b32hexencode(digest).decode().rstrip("=").lower() + "." + domain


def text(lease):
    return "/".join(str(lease[field]) for field in ("owner", "dseq", "gseq", "oseq", "provider"))


def vectors():
    leases = sorted({text(vector["lease"]) for vector in LEASES}, key=len)
    first, last = leases[0], leases[-1]
    assert first != last
    hosts = [
        (first, "service", "localhost"),
        (first, "service", "provider.example"),
        (first, "service-2", "localhost"),
        (last, "service", "localhost"),
        (last, "a" * 63, LONGEST),
        (last, "s", "a-1.0b.c"),
    ]
    return {
        "host": 'lower(base32hex(SHA-256("aura/ingress/host/v1/" || lease || "/" || service))) || "." || domain',
        "hosts": [
            {"lease": lease, "service": service, "domain": domain, "host": host(lease, service, domain)}
            for lease, service, domain in hosts
        ],
        "place_host": 'name || "." || domain',
        "places": [
            {"place": PROVIDER + "/" + name, "domain": domain, "host": name + "." + domain}
            for name, domain in PLACES
        ],
        "refused_places": [
            {"name": name, "place": PROVIDER + "/" + place} for name, place in REFUSED_PLACES.items()
        ],
        "refused_domains": [{"name": name, "domain": domain} for name, domain in REFUSED.items()],
        "ports": [{"text": text, "port": port} for text, port in PORTS.items()],
        "refused_ports": REFUSED_PORTS,
    }


def main():
    out = json.dumps(vectors(), indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv[1:]:
        if PATH.read_text() != out:
            sys.exit(f"{PATH} differs from its generator")
        return
    PATH.write_text(out)


main()
