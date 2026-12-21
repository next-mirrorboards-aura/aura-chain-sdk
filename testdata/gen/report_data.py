"""Vectors of report_data (FW-279, FW-304): aura/attestation/testdata/report-data.json.

An implementation independent of the Go code in this repository and of the Rust code in
aura-chain-sdk and aura-cell: SHA-512 and the lease encoding from the Python standard library.
The inputs of every vector stay in the file; the generator computes lease_bytes and report_data
from them and adds the vectors of the secrets domain. Run from the repository root:

    python3 -B testdata/gen/report_data.py           # writes the vectors
    python3 -B testdata/gen/report_data.py --check   # fails when the file differs

aura-cell keeps a copy of the file (tests/report-data.json); the Go test checks that both are the
same, byte for byte.
"""

import hashlib
import json
import pathlib
import sys

PATH = pathlib.Path("aura/attestation/testdata/report-data.json")

DOMAINS = {
    "nonce": "SHA-512(\"aura-cell/v1/nonce\" || lease || nonce)",
    "tls": "SHA-512(\"aura-cell/v1/tls\" || lease || SPKI || nonce)",
    "secrets": "SHA-512(\"aura-cell/v1/secrets\" || lease || u8 len(service) || service || u64be suite || HPKE public key || nonce),"
    " the HPKE public key an X25519 key of 32 bytes",
}

NONCE = bytes(range(64))
KEY = bytes(range(0x40, 0x60))

# Inputs of the secrets vectors: the lease of the first and of the last vector of the other kinds.
SECRETS = [
    {"from": 0, "service": "mania/echo", "suite": 1, "hpke_key": KEY, "nonce": NONCE},
    {"from": -1, "service": "mania/echo", "suite": 1, "hpke_key": KEY, "nonce": NONCE},
    {"from": 0, "service": "acme/billing-api", "suite": 1, "hpke_key": bytes(32), "nonce": bytes([0xff]) * 64},
]


def lease_bytes(lease):
    owner, provider = lease["owner"].encode(), lease["provider"].encode()
    return (
        bytes([len(owner)]) + owner
        + int(lease["dseq"]).to_bytes(8, "big")
        + int(lease["gseq"]).to_bytes(4, "big")
        + int(lease["oseq"]).to_bytes(4, "big")
        + bytes([len(provider)]) + provider
    )


def report_data(vector):
    lease = lease_bytes(vector["lease"])
    nonce = bytes.fromhex(vector["nonce"])
    kind = vector["kind"]
    if kind == "nonce":
        data = b"aura-cell/v1/nonce" + lease + nonce
    elif kind == "tls":
        data = b"aura-cell/v1/tls" + lease + bytes.fromhex(vector["spki"]) + nonce
    elif kind == "secrets":
        service = vector["service"].encode()
        key = bytes.fromhex(vector["hpke_key"])
        assert len(key) == 32
        data = b"aura-cell/v1/secrets" + lease + bytes([len(service)]) + service + vector["suite"].to_bytes(8, "big") + key + nonce
    else:
        raise ValueError(kind)
    return hashlib.sha512(data).hexdigest()


def vectors(current):
    others = [v for v in current["vectors"] if v["kind"] != "secrets"]
    out = []
    for vector in others:
        vector = dict(vector)
        vector["lease_bytes"] = lease_bytes(vector["lease"]).hex()
        vector["report_data"] = report_data(vector)
        out.append(vector)
    for spec in SECRETS:
        base = others[spec["from"]]
        vector = {
            "kind": "secrets",
            "lease": base["lease"],
            "lease_text": base["lease_text"],
            "lease_bytes": lease_bytes(base["lease"]).hex(),
            "service": spec["service"],
            "suite": spec["suite"],
            "hpke_key": spec["hpke_key"].hex(),
            "nonce": spec["nonce"].hex(),
        }
        vector["report_data"] = report_data(vector)
        out.append(vector)

    result = {"rule": "FW-279, FW-304", "lease": current["lease"]}
    result.update(DOMAINS)
    result["vectors"] = out
    result["rejected"] = current["rejected"]
    return result


def main():
    current = json.loads(PATH.read_text())
    text = json.dumps(vectors(current), indent=2, ensure_ascii=False) + "\n"
    if sys.argv[1:] == ["--check"]:
        sys.exit(0 if PATH.read_text() == text else 1)
    PATH.write_text(text)


if __name__ == "__main__":
    main()
