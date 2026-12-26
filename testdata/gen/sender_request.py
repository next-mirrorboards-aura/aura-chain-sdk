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
every tag the key of the sender signs, the names and limits both sides of the gateway share,
messages of the stream of cells with whether the sender then asks for a report, and texts of the
stream that are no message to the sender. The gateway writes none of those texts, so only Rust, the
sender, reads them.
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


UID = "6f1d3c52-0b7e-4a86-9c1f-2e5d8a90b734"


def event(guard, connector=None, started=True, gone=False, run=RUN):
    out = {"service": "cell", "pod": "cell-0", "uid": UID, "run": run, "started": started, "ready": False, "guard": guard}
    return {"cell": out | ({"connector": connector} if connector else {}) | {"gone": gone}}


ISSUED, EXPIRES = 1766416000, 1766416000 + 7 * 24 * 3600

# Whether the sender asks for a report: the cell runs and lacks the state key, or the keys of its
# connector while its guard serves or starts.
EVENTS = [
    ("without a connector, the guard serves", event("serving"), False),
    ("without a connector, the guard awaits its key", event("awaiting_secrets"), True),
    ("the connector is not read yet", event("unknown", {"state": "unknown"}), False),
    ("the guard is not read yet and the connector awaits", event("unknown", {"state": "awaiting"}), False),
    ("both await", event("awaiting_secrets", {"state": "awaiting"}), True),
    ("the connector alone awaits", event("serving", {"state": "awaiting"}), True),
    ("the connector awaits and the guard starts", event("starting", {"state": "awaiting"}), True),
    ("the binding names another lease", event("unbound", {"state": "awaiting"}), False),
    ("the guard refuses", event("refusing", {"state": "awaiting"}), False),
    ("the cell has the keys and the connector does not yet", event("serving", {"state": "held", "expires_at": EXPIRES}), False),
    ("the connector has the keys", event("serving", {"state": "held", "issued_at": ISSUED, "expires_at": EXPIRES}), False),
    ("the keys of the connector expired", event("serving", {"state": "expired"}), True),
    ("the keys of the connector expired and the guard starts", event("starting", {"state": "expired"}), True),
    ("the keys of the connector expired and the binding names another lease", event("unbound", {"state": "expired"}), False),
    ("the keys of the connector expired and the guard refuses", event("refusing", {"state": "expired"}), False),
    ("the cell has not started", event("serving", {"state": "expired"}, started=False), False),
    ("the cell has not started and its guard awaits its key", event("awaiting_secrets", started=False), False),
    ("the container of the cell has no run yet", event("unknown", started=False, run=""), False),
    ("the pod is gone", event("serving", {"state": "expired"}, gone=True), False),
    ("the pod is gone and its guard awaited its key", event("awaiting_secrets", gone=True), False),
    ("every pod of the opening is told", {"synced": True}, False),
]


def changed(message=None, **fields):
    """The text of a message whose cell has fields in place of its own; None drops one."""
    cell = {name: value for name, value in (event("serving")["cell"] | fields).items() if value is not None}
    return json.dumps({"cell": cell} | (message or {}), separators=(",", ":"))


def connector(**fields):
    return changed(connector=fields)


def replaced(old, new):
    plain = changed()
    assert plain.count(old) == 1
    return plain.replace(old, new)


# Texts that are no message to the sender, each with the reason: a field or a state the sender does
# not know, with its name when the name has the shape of ours (1 to 32 of a-z, 0-9 and _), or the
# shape. An unknown field comes before an unknown state, and both before the shape.
REFUSED_EVENTS = [
    ("an unknown field of the message", "field", "version", changed({"version": 2})),
    ("an unknown field of the cell", "field", "phase", changed(phase="x")),
    ("an unknown field of the connector", "field", "since", connector(state="held", since=1)),
    ("a field under another name", "field", "is_gone", replaced('"gone"', '"is_gone"')),
    ("two unknown fields", "field", "aa", changed({"ab": 1}, aa=1)),
    ("an unknown field and an unknown state", "field", "phase", changed(phase="x", guard="paused")),
    ("an unknown field whose value is an object", "field", "phase", changed(phase={"secret": "x"})),
    ("an unknown field of 32 bytes", "field", "a" * 32, changed(**{"a" * 32: 1})),
    ("an unknown field of 33 bytes", "field", None, changed(**{"a" * 33: 1})),
    ("an unknown field with a line", "field", None, changed(**{"a\nb": 1})),
    ("an unknown field with a capital", "field", None, changed(**{"Phase": 1})),
    ("an unknown field with no name", "field", None, changed(**{"": 1})),
    ("a name of ours beside one that is not", "field", "phase", changed(**{"Phase": 1, "phase": 1})),
    ("an unknown state of the guard", "state", "paused", changed(guard="paused")),
    ("an unknown state of the connector", "state", "renewing", connector(state="renewing")),
    ("two unknown states", "state", "paused", changed(guard="paused", connector={"state": "renewing"})),
    ("an unknown state and a missing field", "state", "paused", changed(guard="paused", gone=None)),
    ("an unknown state with a space", "state", None, changed(guard="on hold")),
    ("a state of no text", "state", None, changed(guard="")),
    ("no text", "shape", None, ""),
    ("no JSON", "shape", None, changed()[:-1]),
    ("a text after the message", "shape", None, changed() + "{}"),
    ("a list", "shape", None, "[" + changed() + "]"),
    ("no field", "shape", None, "{}"),
    ("both fields", "shape", None, changed({"synced": True})),
    ("synced that is false", "shape", None, '{"synced":false}'),
    ("synced that is a number", "shape", None, '{"synced":1}'),
    ("synced twice", "shape", None, '{"synced":true,"synced":true}'),
    ("two cells", "shape", None, changed()[:-1] + "," + changed()[1:]),
    ("no cell", "shape", None, '{"cell":null}'),
    ("a cell with a field twice", "shape", None, replaced('"gone":false', '"gone":false,"gone":true')),
    ("no service", "shape", None, changed(service=None)),
    ("no pod", "shape", None, changed(pod=None)),
    ("no UID", "shape", None, changed(uid=None)),
    ("no run", "shape", None, changed(run=None)),
    ("no started", "shape", None, changed(started=None)),
    ("no ready", "shape", None, changed(ready=None)),
    ("no guard", "shape", None, changed(guard=None)),
    ("no gone", "shape", None, changed(gone=None)),
    ("a guard that is a number", "shape", None, changed(guard=1)),
    ("started that is a text", "shape", None, changed(started="true")),
    ("a run that is null", "shape", None, replaced(json.dumps(RUN), "null")),
    ("a cell that started without a run", "shape", None, changed(run="")),
    ("a run of 31", "shape", None, changed(run=RUN[:31])),
    ("a run with capitals", "shape", None, changed(run=RUN.upper())),
    ("a service of 64", "shape", None, changed(service="s" * 64)),
    ("a service with a dot", "shape", None, changed(service="ce.ll")),
    ("a pod of 254 bytes", "shape", None, changed(pod="p" * 254)),
    ("a pod up a path", "shape", None, changed(pod="../p")),
    ("a UID that is not one", "shape", None, changed(uid="uid-0")),
    ("a UID with capitals", "shape", None, changed(uid=UID.upper())),
    ("a UID without its dashes", "shape", None, changed(uid=UID.replace("-", "") + "0000")),
    ("a connector that is null", "shape", None, replaced('"gone"', '"connector":null,"gone"')),
    ("a connector without its state", "shape", None, connector(expires_at=EXPIRES)),
    ("a connector twice", "shape", None, replaced('"gone"', '"connector":{"state":"held"},"connector":{"state":"held"},"gone"')),
    ("a time of 0", "shape", None, connector(state="held", issued_at=0)),
    ("a time below 0", "shape", None, connector(state="held", expires_at=-1)),
    ("a time with a fraction", "shape", None, connector(state="held", expires_at=1.5)),
    ("a time that is a text", "shape", None, connector(state="held", issued_at=str(ISSUED))),
    ("a time twice", "shape", None, replaced('"gone"', '"connector":{"state":"held","issued_at":1,"issued_at":1},"gone"')),
    ("a message of 4097 bytes", "shape", None, changed().ljust(4097)),
]


# Requests neither side signs nor takes, each with the field that makes it so: chain, lease, service,
# route (a route that is not one, or a target or body where the route takes none), pod, run or body.
REFUSED = [
    ("no chain", "chain", request("guard", chain_id="")),
    ("no lease", "lease", request("guard", lease="")),
    ("a lease of four", "lease", request("guard", lease="akash1owner/7/1/1")),
    ("a lease of six", "lease", request("guard", lease=LEASE + "/1")),
    ("a lease with a zero", "lease", request("guard", lease="akash1owner/07/1/1/akash1provider")),
    ("a lease with a dseq of 21 digits", "lease", request("guard", lease="akash1owner/" + "1" * 21 + "/1/1/akash1provider")),
    ("a lease with a gseq of 11 digits", "lease", request("guard", lease="akash1owner/7/" + "1" * 11 + "/1/akash1provider")),
    ("a lease with capitals", "lease", request("guard", lease="Akash1owner/7/1/1/akash1provider")),
    ("a lease with a line", "lease", request("guard", lease=LEASE + "\n")),
    ("no service", "service", request("guard", service="")),
    ("a service up a path", "service", request("guard", service="../s")),
    ("a service of 64", "service", request("guard", service="s" * 64)),
    ("a service with a capital", "service", request("guard", service="Cell")),
    ("a service ending with a dash", "service", request("guard", service="cell-")),
    ("a service of one dash", "service", request("guard", service="-")),
    ("a service with a dot", "service", request("guard", service="ce.ll")),
    ("an unknown route", "route", request("logs")),
    ("an envelope of a pod", "route", request("guard", pod="cell-0")),
    ("a stream of a run", "route", request("cells", run=RUN)),
    ("a stream with a body", "route", request("cells", body="b")),
    ("a quote of no pod", "pod", request("quote", "", RUN, "b")),
    ("a pod up a path", "pod", request("quote", "../p", RUN, "b")),
    ("a pod with a line", "pod", request("quote", "p\n", RUN, "b")),
    ("a pod of 254 bytes", "pod", request("quote", "p" * 254, RUN, "b")),
    ("a pod with an empty label", "pod", request("quote", "p..q", RUN, "b")),
    ("a pod with a label of one dash", "pod", request("quote", "p.-", RUN, "b")),
    ("a quote of no run", "run", request("quote", "cell-0", "", "b")),
    ("a run of 31", "run", request("quote", "cell-0", RUN[:31], "b")),
    ("a run of 33", "run", request("quote", "cell-0", RUN + "0", "b")),
    ("a run with capitals", "run", request("quote", "cell-0", RUN.upper(), "b")),
    ("no package", "body", request("secrets", "cell-0", RUN)),
]


def target(request):
    path = "/sender/lease/" + request["lease"].rpartition("/")[0] + "/" + request["service"] + "/" + request["route"]
    return path + (f"?pod={request['pod']}&run={request['run']}" if request["pod"] else "")


def vectors():
    return {
        "about": "The bytes the sender signs for a request to the gateway of a provider (FW-316). Written by testdata/gen/sender_request.py; Go (v1alpha1.SenderRequest) and Rust (sender::Request) check them and refuse the requests of refused, both check the events of the stream of cells, Rust (sender::cells::CellsMessage) refuses each text of refused_events, and Rust (secrets::PACKAGE_TAG) checks the tags.",
        "tags": TAGS,
        "refusals": ["sender", "expired", "rate"],
        "ends": {"code": 1000, "reasons": ["renew", "guard_changed"]},
        "limits": {"ahead_seconds": 60, "skew_seconds": 30, "guard_answer_bytes": 65536, "cells_message_bytes": 4096, "cell_answer_bytes": 65536, "cells_seconds": 300},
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
        "events": [{"name": name, "message": message, "awaits_key": awaits} for name, message, awaits in EVENTS],
        "refused_events": [{"name": name, "reason": reason, "named": named, "text": text} for name, reason, named, text in REFUSED_EVENTS],
        "refused": [{"name": name, "field": field, "request": case} for name, field, case in REFUSED],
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
