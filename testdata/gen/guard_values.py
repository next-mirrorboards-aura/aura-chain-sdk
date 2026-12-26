"""Vectors of the one form of the values of the guard envelope: testdata/cell/guard-values.json.

One value has one form in the envelope, so one hash of the configuration of the guard: a value
trimmed, signed, padded, in capitals or in a smaller unit of time is refused, never set right. A
time is at most a day, in the largest unit that divides it; a key of the sender or of the operator
is the one encoding of a point of edwards25519 outside its small subgroup. A variable left out and
the same variable written with its default are two configurations, each with its own hash. Go
(CheckGuard of aura/cell/v1alpha1, at the provider and the operator) and Rust
(cell::guard_envelope::check_values, in x before a transaction and in the guard at its start) take
exactly the cases with no refusal.

Run from the repository root:

    python3 -B testdata/gen/guard_values.py           # writes the vectors
    python3 -B testdata/gen/guard_values.py --check   # fails when the file differs

envelope is a whole envelope of a guard, endpoints included, in the one form of every value. A
case sets each variable of set to its value, or drops it for null, and names in refused the
variable the refusal names, or null when the envelope is taken; write, when a case has it, is the
one form of the same time, which the refusal gives to write instead.
"""

import json
import pathlib
import sys

U64 = 2**64 - 1
I64 = 2**63 - 1
MOST_CALLS = 8191

ENVELOPE = [
    ("AURA_GUARD_AURA", "192.0.2.7:9090"),
    ("AURA_GUARD_AURA_RPC", "192.0.2.7:26657"),
    ("AURA_GUARD_CATALOG_VERSION", "1"),
    ("AURA_GUARD_CHAIN", "192.0.2.8:9090"),
    ("AURA_GUARD_CHAIN_ID", "mirrorboards-localnet"),
    ("AURA_GUARD_CHECKPOINT_HASH", "ab" * 32),
    ("AURA_GUARD_CHECKPOINT_HEIGHT", "7"),
    ("AURA_GUARD_EPOCH", "1"),
    ("AURA_GUARD_INSTALLATION", "aura-localnet"),
    ("AURA_GUARD_SENDER", "cd" * 32),
    ("AURA_GUARD_SERVICE_IDENTITY", "mania/echo"),
    ("AURA_GUARD_SERVICE_TYPE", "xboards.echo.v1.Echo"),
    ("AURA_GUARD_UPSTREAM", "127.0.0.1:8091"),
    ("AURA_GUARD_WORKLOAD_DIGEST", "5e" * 32),
]

# White space of Unicode (White_Space) the guard would trim: at an end it is refused, within text
# it stays.
SPACES = [" ", "\t", "\n", "\r", "\x0b", "\x0c", "\x85", "\xa0", "\u1680", "\u2000", "\u200a",
          "\u2028", "\u2029", "\u202f", "\u205f", "\u3000"]

TEXTS = ["AURA_GUARD_CHAIN_ID", "AURA_GUARD_INSTALLATION", "AURA_GUARD_SERVICE_IDENTITY",
         "AURA_GUARD_SERVICE_TYPE"]
KEYS = ["AURA_GUARD_OPERATOR", "AURA_GUARD_SENDER"]
DIGESTS = ["AURA_GUARD_CHECKPOINT_HASH", *KEYS, "AURA_GUARD_WORKLOAD_DIGEST"]

# The point arithmetic of edwards25519 (RFC 8032), written apart from the code it checks: a sender
# key is the one encoding of a point outside the small subgroup.
P = 2**255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def decode(encoding):
    """The point of 32 bytes when they are the one encoding of a point, else None."""
    y = int.from_bytes(encoding, "little") & ((1 << 255) - 1)
    sign = encoding[31] >> 7
    if y >= P:
        return None
    u, v = (y * y - 1) % P, (D * y * y + 1) % P
    x = u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    if (v * x * x - u) % P:
        x = x * SQRT_M1 % P
        if (v * x * x - u) % P:
            return None
    if x == 0 and sign:
        return None
    return (P - x if x & 1 != sign else x, y)


def add(p, q):
    (x1, y1), (x2, y2) = p, q
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, P - 2, P) % P,
            (y1 * y2 + x1 * x2) * pow(1 - t, P - 2, P) % P)


def is_sender_key(text):
    point = decode(bytes.fromhex(text))
    if point is None:
        return False
    for _ in range(3):
        point = add(point, point)
    return point != (0, 1)


def encode(point):
    x, y = point
    return (y | (x & 1) << 255).to_bytes(32, "little").hex()


BASE = decode(bytes.fromhex("58" + "66" * 31))
# Keys of the vectors, each with whether it is a sender key and why: checked against the rule above.
SENDER_KEYS = [
    ("cd" * 32, True, "of a point"),
    ("58" + "66" * 31, True, "of the base point"),
    (encode(add(BASE, BASE)), True, "of twice the base point"),
    ("ab" * 32, False, "of no point"),
    ("01" + "00" * 31, False, "of the neutral point"),
    ("00" * 32, False, "of a point of order 4"),
    ("ec" + "ff" * 30 + "7f", False, "of the point of order 2"),
    ("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", False, "of a point of order 8"),
    ("ed" + "ff" * 30 + "7f", False, "with y = p"),
    ("ee" + "ff" * 30 + "7f", False, "with y = p + 1"),
    ("01" + "00" * 30 + "80", False, "of -0"),
    ("f0" + "ff" * 30 + "7f", False, "with y = p + 3, a point of a large order written a second way"),
    ("03" + "00" * 31, True, "of the point with y = 3, written its one way"),
    ("cd" * 31 + "4d", True, "of a point with x even"),
]
for key, taken, why in SENDER_KEYS:
    if is_sender_key(key) != taken:
        raise SystemExit(f"the sender key {key} {why}: the rule says {not taken}")

DAY_MS = 24 * 60 * 60 * 1000
DURATIONS = ["AURA_GUARD_BODY_TIMEOUT", "AURA_GUARD_CHAIN_TIMEOUT", "AURA_GUARD_LIGHT_TIMEOUT",
             "AURA_GUARD_ROOT_REFRESH", "AURA_GUARD_STREAM_TIMEOUT", "AURA_GUARD_UNARY_TIMEOUT"]
INTEGERS = {
    "AURA_GUARD_CATALOG_VERSION": (1, U64),
    "AURA_GUARD_EPOCH": (0, U64),
    "AURA_GUARD_CHECKPOINT_HEIGHT": (3, I64),
    "AURA_GUARD_MAX_CALLS": (1, MOST_CALLS),
    "AURA_GUARD_CALLS_PER_IDENTITY": (1, MOST_CALLS),
}


def cases():
    out = []

    def case(name, set_, refused, write=None):
        entry = {"name": name, "set": set_, "refused": refused}
        if write is not None:
            entry["write"] = write
        out.append(entry)

    def one(variable, value, taken, why, write=None):
        case(f"{variable} {why}", {variable: value}, None if taken else variable, write)

    case("the envelope as it is", {}, None)

    for variable in TEXTS:
        one(variable, "a b", True, "with a space within")
        one(variable, "x" * 512, True, "of 512 bytes")
        one(variable, "ż", True, "of a letter beyond ASCII")
        one(variable, "", False, "empty")
        one(variable, "x" * 513, False, "of 513 bytes")
        one(variable, "\u017c" * 256, True, "of 512 bytes in 256 letters")
        one(variable, "\u017c" * 256 + "x", False, "of 513 bytes in 257 letters")
        one(variable, "a$b", False, "with $")
        one(variable, "a\x00b", False, "with NUL")
    for space in SPACES:
        code = f"U+{ord(space):04X}"
        one("AURA_GUARD_CHAIN_ID", space + "mirrorboards", False, f"after {code}")
        one("AURA_GUARD_CHAIN_ID", "mirrorboards" + space, False, f"before {code}")
        one("AURA_GUARD_INSTALLATION", "aura" + space + "localnet", True, f"with {code} within")
    one("AURA_GUARD_SERVICE_TYPE", "aura.guard.v1.Guard", False, "the service of the guard itself")
    one("AURA_GUARD_SERVICE_TYPE", "aura.guard.v1.Guard2", True, "beside the service of the guard")

    for variable in DIGESTS:
        one(variable, "0123456789abcdef" * 4, True, "in lowercase hex")
        one(variable, "0123456789ABCDEF" * 4, False, "in capitals")
        one(variable, "ab" * 31, False, "of 31 bytes")
        one(variable, "ab" * 33, False, "of 33 bytes")
        one(variable, "0x" + "ab" * 31, False, "with 0x")
        one(variable, " " + "ab" * 32, False, "after a space")
        one(variable, "ag" * 32, False, "not hex")
    for variable in KEYS:
        for key, taken, why in SENDER_KEYS:
            one(variable, key, taken, why)

    for variable, (least, most) in INTEGERS.items():
        if variable == "AURA_GUARD_MAX_CALLS":
            # The calls of an identity are at most the calls: by default 32.
            case(f"{variable} at its least", {variable: "1", "AURA_GUARD_CALLS_PER_IDENTITY": "1"}, None)
        else:
            one(variable, str(least), True, "at its least")
        if variable == "AURA_GUARD_CALLS_PER_IDENTITY":
            case(f"{variable} at its most", {variable: str(most), "AURA_GUARD_MAX_CALLS": str(most)}, None)
        else:
            one(variable, str(most), True, "at its most")
        if least > 0:
            one(variable, str(least - 1), False, "below its least")
        one(variable, str(most + 1), False, "above its most")
        one(variable, "+" + str(max(least, 5)), False, "with a sign")
        one(variable, "0" + str(max(least, 5)), False, "with a leading zero")
        one(variable, "00", False, "of two zeros")
        one(variable, "-1", False, "negative")
        one(variable, " " + str(max(least, 5)), False, "after a space")
        one(variable, str(max(least, 5)) + "\xa0", False, "before U+00A0")
        one(variable, "1e3", False, "in exponent form")
        one(variable, "", False, "empty")
    one("AURA_GUARD_EPOCH", "0", True, "of 0")
    one("AURA_GUARD_EPOCH", "05", False, "of 05")
    one("AURA_GUARD_EPOCH", "+5", False, "of +5")

    for variable in DURATIONS:
        one(variable, "10s", True, "in seconds")
        one(variable, "500ms", True, "in milliseconds")
        one(variable, "5m", True, "in minutes")
        one(variable, "1ms", True, "of the least")
        one(variable, "1001ms", True, "of milliseconds no second divides")
        one(variable, "61s", True, "of seconds no minute divides")
        one(variable, f"{DAY_MS // 60000}m", True, "of a day")
        one(variable, f"{DAY_MS - 1}ms", True, "of a day less a millisecond")
        one(variable, f"{DAY_MS // 1000 - 1}s", True, "of a day less a second")
        one(variable, f"{DAY_MS // 60000 + 1}m", False, "of a day and a minute")
        one(variable, f"{DAY_MS // 1000 + 1}s", False, "of a day and a second")
        one(variable, f"{DAY_MS + 1}ms", False, "of a day and a millisecond")
        one(variable, f"{U64}s", False, "of the most seconds of 64 bits")
        one(variable, f"{U64 // 60 + 1}m", False, "of minutes beyond 64 bits of seconds")
        one(variable, f"{U64 + 1}s", False, "of seconds beyond 64 bits")
        one(variable, "1000ms", False, "of a second in milliseconds", "1s")
        one(variable, "60s", False, "of a minute in seconds", "1m")
        one(variable, "120000ms", False, "of two minutes in milliseconds", "2m")
        one(variable, "90000ms", False, "of 90 seconds in milliseconds", "90s")
        one(variable, f"{DAY_MS // 1000}s", False, "of a day in seconds", "1440m")
        one(variable, f"{DAY_MS}ms", False, "of a day in milliseconds", "1440m")
        one(variable, "0s", False, "of zero")
        one(variable, "0ms", False, "of zero milliseconds")
        one(variable, "010s", False, "with a leading zero")
        one(variable, "+10s", False, "with a sign")
        one(variable, "10", False, "without a unit")
        one(variable, "s", False, "without a number")
        one(variable, "10h", False, "in hours")
        one(variable, "10S", False, "with a capital unit")
        one(variable, "10 s", False, "with a space before the unit")
        one(variable, " 10s", False, "after a space")
        one(variable, "10s ", False, "before a space")
        one(variable, "1.5s", False, "with a fraction")
        one(variable, "10sm", False, "of two units")

    for variable in ["AURA_GUARD_AURA", "AURA_GUARD_UPSTREAM"]:
        one(variable, " 127.0.0.1:8091", False, "after a space")
        one(variable, "127.0.0.1:08091", False, "with a port with a leading zero")

    case("the most calls and calls of an identity", {"AURA_GUARD_MAX_CALLS": "8191", "AURA_GUARD_CALLS_PER_IDENTITY": "8191"}, None)
    case("calls of an identity above the calls", {"AURA_GUARD_MAX_CALLS": "16", "AURA_GUARD_CALLS_PER_IDENTITY": "17"}, "AURA_GUARD_CALLS_PER_IDENTITY")
    case("calls below the default calls of an identity", {"AURA_GUARD_MAX_CALLS": "16"}, "AURA_GUARD_CALLS_PER_IDENTITY")
    case("calls of an identity above the default calls", {"AURA_GUARD_CALLS_PER_IDENTITY": "129"}, "AURA_GUARD_CALLS_PER_IDENTITY")
    case("calls of an identity at the default calls", {"AURA_GUARD_CALLS_PER_IDENTITY": "128"}, None)
    list_ = '[{"methods":["/aura.xs3.v1.Bucket/GetObject"],"name":"files","service":12,"target":"aura/xs3"}]'
    one("AURA_CONNECTOR_LIST", list_, True, "of one connection")
    one("AURA_CONNECTOR_LIST", "[]", False, "of no connection")
    one("AURA_CONNECTOR_LIST", "", False, "of nothing")
    one("AURA_CONNECTOR_LIST", list_ + " ", False, "before a space")
    longer = list_.replace("GetObject", "G" * 230)
    many = "[" + ",".join(longer[1:-1].replace("files", f"files{index}") for index in range(3)) + "]"
    assert len(many) > 512
    one("AURA_CONNECTOR_LIST", many, True, "longer than any other value")

    def places(value, refused, why, **others):
        names = {f"AURA_GUARD_{name}": other for name, other in others.items()}
        case(f"AURA_CONNECTOR_PLACES {why}", {"AURA_CONNECTOR_LIST": list_, "AURA_CONNECTOR_PLACES": value, **names},
             "AURA_CONNECTOR_PLACES" if refused else None)

    # The rules of the list are in places.json; here are the ones of the envelope around it.
    longest = ",".join("n" + "x" * 48 + f"{index:02}=[fd12:3456:789a:bcde:f012:3456:789a:{0xb000 + index:x}]:65535"
                       for index in range(32))
    private, public = "schowek=10.0.0.7:7001", "schowek=1.2.3.4:443"
    places(private, False, "of one place")
    places(longest, False, "of 3199 bytes")
    places(private + ",z=10.0.0.7:" + "1" * 4080, True, "of more than 4096 bytes")
    places("", True, "of nothing")
    places(private + ",", True, "with a comma at the end")
    places("b=10.0.0.7:1,a=10.0.0.7:2", True, "out of order")
    places("schowek=127.0.0.1:7001", True, "at a loopback address")
    places(public, False, "at a public address on another aura", INSTALLATION="akashnet-2")
    places(private, True, "at a private address on another aura", INSTALLATION="akashnet-2")
    places(private, True, "at a private address on an aura named like localnet", INSTALLATION="aura-localnet-2")
    places(private, True, "at a private address on an aura without a name", INSTALLATION=None)
    places(private, True, "at a private address on another aura, before too many calls of an identity",
           INSTALLATION="akashnet-2", MAX_CALLS="16")
    one("AURA_CONNECTOR_PLACES", private, False, "without a list of connections")
    case("AURA_CONNECTOR_PLACES without a list of connections, before too many calls of an identity",
         {"AURA_CONNECTOR_PLACES": private, "AURA_GUARD_MAX_CALLS": "16"}, "AURA_CONNECTOR_PLACES")

    case("no optional variable", {name: None for name in DURATIONS + ["AURA_GUARD_MAX_CALLS", "AURA_GUARD_CALLS_PER_IDENTITY"]}, None)
    return out


def vectors():
    return {
        "description": " ".join((__doc__.split("\n\n")[1] + " " + __doc__.split("\n\n")[4]).split()),
        "most_calls": MOST_CALLS,
        "default_max_calls": 128,
        "default_calls_per_identity": 32,
        "calls_per_connection": 16,
        "envelope": [list(pair) for pair in ENVELOPE],
        "cases": cases(),
    }


def main():
    path = pathlib.Path(__file__).resolve().parent.parent / "cell" / "guard-values.json"
    text = json.dumps(vectors(), indent=2, ensure_ascii=True) + "\n"
    if sys.argv[1:] == ["--check"]:
        if not path.exists() or path.read_text() != text:
            sys.exit(f"{path} differs from the generator; run python3 -B testdata/gen/guard_values.py")
        return
    if sys.argv[1:]:
        sys.exit("usage: guard_values.py [--check]")
    path.write_text(text)


if __name__ == "__main__":
    main()
