"""Vectors of the bytes the sender of secrets signs for a request to the gateway of a provider:
testdata/cell/sender-request.json.

An implementation independent of the Go code (aura/cell/v1alpha1, SenderRequest) of aura-chain-sdk:
its own deterministic CBOR (RFC 8949, 4.2.1) from the Python standard library. Run from the
repository root:

    python3 -B testdata/gen/sender_request.py           # writes the vectors
    python3 -B testdata/gen/sender_request.py --check   # fails when the file differs

The signed bytes are TAG and the CBOR array [chain id, lease, service, route, pod, run, SHA-256 of
the body, Unix seconds the request expires at]: six text strings, a byte string and an unsigned
integer, each with the shortest head. The file also has the method and the target of each request,
every tag the key of the sender signs, the names and limits both sides of the gateway share, and
messages of the stream of cells with whether the sender then asks for a report.
"""

import hashlib
import json
import pathlib
import struct
import sys

TAG = "aura-cell/v1/sender-request"
TAGS = ["aura-cell/v1/secrets-package", TAG]


def head(major, argument):
    major <<= 5
    if argument < 24:
        return bytes([major | argument])
    if argument <= 0xFF:
        return bytes([major | 24, argument])
    if argument <= 0xFFFF:
        return bytes([major | 25]) + struct.pack(">H", argument)
    if argument <= 0xFFFFFFFF:
        return bytes([major | 26]) + struct.pack(">I", argument)
    return bytes([major | 27]) + struct.pack(">Q", argument)


def text(value):
    data = value.encode()
    return head(3, len(data)) + data


def signed(request):
    fields = [request[name] for name in ("chain_id", "lease", "service", "route", "pod", "run")]
    body = hashlib.sha256(request["body"].encode()).digest()
    items = [text(field) for field in fields] + [head(2, len(body)) + body, head(0, request["expires"])]
    return TAG.encode() + head(4, len(items)) + b"".join(items)


LEASE = "akash1owner/7/1/1/akash1provider"
RUN = "00112233445566778899aabbccddeeff"


def request(route, pod="", run="", body="", expires=1766416000, chain_id="aura-localnet", service="cell", lease=LEASE):
    return {"chain_id": chain_id, "lease": lease, "service": service, "route": route, "pod": pod, "run": run,
            "body": body, "expires": expires}


CASES = [
    ("the envelope of the guard", request("guard")),
    ("the stream of the cells", request("cells")),
    ("a quote of one run", request("quote", "cell-0", RUN, '{"nonce":"AAAA"}')),
    ("a package for one run", request("secrets", "cell-0", RUN, "a package")),
    ("a time beyond 32 bits", request("guard", expires=1 << 32)),
    ("a pod of 253 bytes and a service of 63", request("quote", "p" * 253, RUN, "{}", service="s" * 63)),
]


def event(guard, connector=None, started=True, gone=False):
    out = {"service": "cell", "pod": "cell-0", "uid": "uid-0", "run": RUN, "started": started, "ready": False, "guard": guard}
    return out | ({"connector": connector} if connector else {}) | {"gone": gone}


ISSUED, EXPIRES = 1766416000, 1766416000 + 7 * 24 * 3600

# Whether the sender asks for a report: the cell runs and lacks the state key, or the keys of its
# connector while its guard serves or starts.
EVENTS = [
    ("without a connector, the guard serves", event("serving"), False),
    ("without a connector, the guard awaits its key", event("awaiting_secrets"), True),
    ("the connector is not read yet", event("unknown", {"state": "unknown"}), False),
    ("both await", event("awaiting_secrets", {"state": "awaiting"}), True),
    ("the connector alone awaits", event("serving", {"state": "awaiting"}), True),
    ("the connector awaits and the guard starts", event("starting", {"state": "awaiting"}), True),
    ("the binding names another lease", event("unbound", {"state": "awaiting"}), False),
    ("the guard refuses", event("refusing", {"state": "awaiting"}), False),
    ("the cell has the keys and the connector does not yet", event("serving", {"state": "held", "expires_at": EXPIRES}), False),
    ("the connector has the keys", event("serving", {"state": "held", "issued_at": ISSUED, "expires_at": EXPIRES}), False),
    ("the keys of the connector expired", event("serving", {"state": "expired"}), True),
    ("the cell has not started", event("serving", {"state": "expired"}, started=False), False),
    ("the pod is gone", event("serving", {"state": "expired"}, gone=True), False),
]


def target(request):
    path = "/sender/lease/" + request["lease"].rpartition("/")[0] + "/" + request["service"] + "/" + request["route"]
    return path + (f"?pod={request['pod']}&run={request['run']}" if request["pod"] else "")


def vectors():
    return {
        "about": "The bytes the sender signs for a request to the gateway of a provider (FW-316). Written by testdata/gen/sender_request.py; Go (v1alpha1.SenderRequest) checks them and the events of the stream of cells, and Rust (secrets::PACKAGE_TAG) the tags.",
        "tags": TAGS,
        "refusals": ["sender", "expired", "rate"],
        "ends": {"code": 1000, "reasons": ["renew", "guard_changed"]},
        "limits": {"ahead_seconds": 60, "skew_seconds": 30, "guard_answer_bytes": 32768, "cells_message_bytes": 4096, "cells_seconds": 300},
        "cases": [
            {
                "name": name,
                "request": case,
                "method": "POST" if case["pod"] else "GET",
                "target": target(case),
                "signed": signed(case).hex(),
            }
            for name, case in CASES
        ],
        "events": [{"name": name, "message": {"cell": cell}, "awaits_key": awaits} for name, cell, awaits in EVENTS],
    }


def main():
    path = pathlib.Path(__file__).resolve().parent.parent / "cell" / "sender-request.json"
    text_ = json.dumps(vectors(), indent=2, ensure_ascii=False) + "\n"
    if sys.argv[1:] == ["--check"]:
        if not path.exists() or path.read_text() != text_:
            sys.exit(f"{path} differs from the generator; run python3 -B testdata/gen/sender_request.py")
        return
    if sys.argv[1:]:
        sys.exit("usage: sender_request.py [--check]")
    path.write_text(text_)


if __name__ == "__main__":
    main()
