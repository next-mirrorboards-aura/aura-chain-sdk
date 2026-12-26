"""Vectors of the hash of the explicit configuration of the guard: testdata/cell/guard-config.json.

An implementation independent of the Rust code (cell::guard_config) and the Go code
(aura/cell/v1alpha1, GuardConfigHash) of aura-chain-sdk: its own deterministic CBOR (RFC 8949,
4.2.1) from the Python standard library. Run from the repository root:

    python3 -B testdata/gen/guard_config.py           # writes the vectors
    python3 -B testdata/gen/guard_config.py --check   # fails when the file differs

The hash is SHA-256 of TAG and the CBOR map name -> value of the variables with one of PREFIXES,
keys and values text strings with the shortest heads, keys in the order of their encoded bytes. The
first variable of FAMILIES that breaks a rule is refused, and a case names it instead of a hash:
"refused" is neither in the hash nor on the list OUTSIDE of its kind of guard, "repeated" is known
and stands a second time, whatever its value.
"""

import hashlib
import json
import pathlib
import struct
import sys

TAG = b"aura-cell/v1/guard-config"
PREFIXES = ("AURA_CONNECTOR_", "AURA_GUARD_", "KOREA_CALLER_", "KOREA_SERVER_")
# Every variable of these families is in the hash, on the list OUTSIDE with its reason, or refused.
FAMILIES = ("AURA_", "KOREA_")
# The guard of a cell and the guard of a shared service each have their own list.
OUTSIDE = {
    "cell": {
        "AURA_CELL_CONNECTOR_SOCKET": "read only by a build for tests",
        "AURA_CELL_CONNECTOR_USER": "read only by a build for tests",
        "AURA_CELL_DEV": "where the cell takes its report from: the sender reads it from the report",
        "AURA_CELL_GUARD_MEMORY": "the limit of memory the guard plans its own bounds from: a wrong one only stops the guard, which the provider can do anyway",
        "AURA_CELL_GUARD_PORT": "read only by a build for tests",
        "AURA_CELL_GUARD_USER": "read only by a build for tests",
        "AURA_CELL_KEYS_SOCKET": "read only by a build for tests",
        "AURA_CELL_LEASE": "the binding names the lease itself",
        "AURA_CELL_MANIFEST_SERVICE": "the binding names the service of the manifest itself",
        "AURA_CELL_MOUNT_CONFIGFS": "only whether the cell mounts the file system the kernel gives the report through: the report itself is signed by the hardware",
        "AURA_CELL_NODE": "only where the cell checks the network policy of its pod: the network belongs to the provider, who can change it anyway",
        "AURA_CELL_POD_PROBES": "read only by a build for tests",
        "AURA_CELL_PORT": "read only by a build for tests",
        "AURA_CELL_PROBE_PORT": "read only by a build for tests",
        "AURA_CELL_PROGRAM_USER": "read only by a build for tests",
        "AURA_CELL_RESOLVER": "read only by a build for tests",
        "AURA_CELL_SOCKET": "read only by a build for tests",
    },
    "shared": {
        "AURA_SHARED_ADDRESS": "the binding names the address itself",
        "AURA_SHARED_LEDGER_SOCKET": "a path on the machine of the provider",
        "AURA_SHARED_MEMORY": "the limit of memory the guard plans its own bounds from: a wrong one only stops the guard, which the provider can do anyway",
        "AURA_SHARED_PLACE": "the binding names the place itself",
        "AURA_SHARED_SEALING_KEY": "the binding names the sealing key itself",
        "AURA_SHARED_STATE_KEY_FILE": "a path on the machine of the provider",
    },
}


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


def config_hash(guard, variables):
    own = [(name, value) for name, value in variables if name.startswith(FAMILIES)]
    for at, (name, _) in enumerate(own):
        if not name.startswith(PREFIXES) and name not in OUTSIDE[guard]:
            return {"refused": name}
        if name in [before for before, _ in own[:at]]:
            return {"repeated": name}
    entries = sorted((text(name), text(value)) for name, value in own if name.startswith(PREFIXES))
    encoded = head(5, len(entries)) + b"".join(name + value for name, value in entries)
    return {"hash": hashlib.sha256(TAG + encoded).hexdigest()}


# The list of connections as the service names it (cell::connections), with a gap for one more.
LIST = '[{"methods":["/aura.xs3.v1.Bucket/GetObject"],"name":"files","resource":7,"service":12,"target":"aura/xs3"}%s]'
MORE = ',{"methods":["/aura.xs3.v1.Bucket/GetObject"],"name":"other","resource":8,"service":12,"target":"aura/xs3"}'

CASES = [
    ("nothing", []),
    ("one variable", [["AURA_GUARD_EPOCH", "1"]]),
    (
        "variables of every prefix and one that is not the guard's",
        [
            ["KOREA_SERVER_LISTEN", "[::]:791"],
            ["AURA_GUARD_UPSTREAM", "127.0.0.1:8091"],
            ["PATH", "/bin"],
            ["KOREA_CALLER_GUARD_TOKEN_FILE", "/run/aura-guard/guard/token"],
        ],
    ),
    (
        "a value of 300 bytes and one beyond ASCII",
        [["AURA_GUARD_INSTALLATION", "x" * 300], ["AURA_GUARD_CHAIN_ID", "zażółć"]],
    ),
    (
        "a name of 24 bytes sorts after a shorter one by its longer head",
        [["AURA_GUARD_ABCDEFGHIJKLM", "a"], ["AURA_GUARD_Z", "b"]],
    ),
    ("the same envelope with a second value in front", [["AURA_GUARD_EPOCH", "2"], ["AURA_GUARD_EPOCH", "1"], ["AURA_GUARD_SENDER", "s"]]),
    ("the same envelope with a second value at the end", [["AURA_GUARD_EPOCH", "1"], ["AURA_GUARD_SENDER", "s"], ["AURA_GUARD_EPOCH", "2"]]),
    ("the same envelope with the same value again", [["AURA_GUARD_EPOCH", "1"], ["AURA_GUARD_SENDER", "s"], ["AURA_GUARD_EPOCH", "1"]]),
    ("a variable outside the hash of a cell twice", [["AURA_CELL_LEASE", "1"], ["AURA_GUARD_EPOCH", "1"], ["AURA_CELL_LEASE", "1"]]),
    ("a variable outside the hash of a shared service twice", [["AURA_SHARED_PLACE", "1"], ["AURA_GUARD_EPOCH", "1"], ["AURA_SHARED_PLACE", "1"]]),
    ("a variable that is not the guard's twice", [["PATH", "/bin"], ["AURA_GUARD_EPOCH", "1"], ["PATH", "/usr/bin"]]),
    ("a variable twice before one outside every list", [["AURA_GUARD_EPOCH", "1"], ["AURA_GUARD_EPOCH", "1"], ["AURA_CELL_OTHER", "1"]]),
    ("a connection to one resource", [["AURA_GUARD_EPOCH", "1"], ["AURA_CONNECTOR_LIST", LIST % ""]]),
    ("the same connections and one more resource", [["AURA_GUARD_EPOCH", "1"], ["AURA_CONNECTOR_LIST", LIST % MORE]]),
    (
        "a connection and the address of its place",
        [["AURA_GUARD_EPOCH", "1"], ["AURA_CONNECTOR_LIST", LIST % ""], ["AURA_CONNECTOR_PLACES", "schowek=10.0.0.7:7001"]],
    ),
    (
        "the same connection at another address of its place",
        [["AURA_GUARD_EPOCH", "1"], ["AURA_CONNECTOR_LIST", LIST % ""], ["AURA_CONNECTOR_PLACES", "schowek=10.0.0.8:7001"]],
    ),
    ("the variables outside the hash of a cell", [["AURA_GUARD_EPOCH", "1"]] + [[name, "1"] for name in OUTSIDE["cell"]]),
    ("the variables outside the hash of a shared service", [["AURA_GUARD_EPOCH", "1"]] + [[name, "1"] for name in OUTSIDE["shared"]]),
    ("a variable of the family outside every list", [["AURA_GUARD_EPOCH", "1"], ["AURA_CELL_OTHER", "1"]]),
    ("a variable whose name only starts like one outside the hash", [["AURA_CELL_LEASE_TOO", "1"]]),
    ("a prefix without its last mark", [["AURA_CONNECTORLIST", "[]"]]),
    ("another variable of korea", [["KOREA_OTHER", "1"]]),
    ("a name in lower case is not of the family", [["aura_connector_list", "[]"]]),
]


def vectors():
    return {
        "about": "The hash of the explicit configuration of the guard (FW-306). Written by testdata/gen/guard_config.py; Rust (cell::guard_config::GuardConfig) and Go (v1alpha1.GuardConfigHash) check it.",
        "outside": {guard: [{"name": name, "why": why} for name, why in of.items()] for guard, of in OUTSIDE.items()},
        "cases": [
            {"name": name, "variables": variables, **{guard: config_hash(guard, variables) for guard in OUTSIDE}}
            for name, variables in CASES
        ],
    }


def main():
    path = pathlib.Path(__file__).resolve().parent.parent / "cell" / "guard-config.json"
    text_ = json.dumps(vectors(), indent=2, ensure_ascii=False) + "\n"
    if sys.argv[1:] == ["--check"]:
        if not path.exists() or path.read_text() != text_:
            sys.exit(f"{path} differs from the generator; run python3 -B testdata/gen/guard_config.py")
        return
    if sys.argv[1:]:
        sys.exit("usage: guard_config.py [--check]")
    path.write_text(text_)


if __name__ == "__main__":
    main()
