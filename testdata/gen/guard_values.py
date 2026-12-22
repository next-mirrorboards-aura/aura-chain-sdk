"""Vectors of the one form of the values of the guard envelope: testdata/cell/guard-values.json.

One value has one form in the envelope, so one hash of the configuration of the guard: a value
trimmed, signed, padded or in capitals is refused, never set right. Go (CheckGuard of
aura/cell/v1alpha1, at the provider and the operator) and Rust (cell::guard_envelope::check_values,
in x before a transaction and in the guard at its start) take exactly the cases with no refusal.
Run from the repository root:

    python3 -B testdata/gen/guard_values.py           # writes the vectors
    python3 -B testdata/gen/guard_values.py --check   # fails when the file differs

envelope is a whole envelope of a guard, endpoints included, in the one form of every value. A
case sets each variable of set to its value, or drops it for null, and names in refused the
variable the refusal names, or null when the envelope is taken.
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
DIGESTS = ["AURA_GUARD_CHECKPOINT_HASH", "AURA_GUARD_SENDER", "AURA_GUARD_WORKLOAD_DIGEST"]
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

    def case(name, set_, refused):
        out.append({"name": name, "set": set_, "refused": refused})

    def one(variable, value, taken, why):
        case(f"{variable} {why}", {variable: value}, None if taken else variable)

    case("the envelope as it is", {}, None)

    for variable in TEXTS:
        one(variable, "a b", True, "with a space within")
        one(variable, "x" * 512, True, "of 512 bytes")
        one(variable, "ż", True, "of a letter beyond ASCII")
        one(variable, "", False, "empty")
        one(variable, "x" * 513, False, "of 513 bytes")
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
        one(variable, f"{U64}s", True, "of the most seconds")
        one(variable, f"{U64}ms", True, "of the most milliseconds")
        one(variable, f"{U64 // 60}m", True, "of the most minutes")
        one(variable, f"{U64 // 60 + 1}m", False, "of minutes beyond 64 bits of seconds")
        one(variable, f"{U64 + 1}s", False, "of seconds beyond 64 bits")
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
    case("no optional variable", {name: None for name in DURATIONS + ["AURA_GUARD_MAX_CALLS", "AURA_GUARD_CALLS_PER_IDENTITY"]}, None)
    return out


def vectors():
    return {
        "description": " ".join((__doc__.split("\n\n")[1] + " " + __doc__.split("\n\n")[3]).split()),
        "most_calls": MOST_CALLS,
        "default_max_calls": 128,
        "default_calls_per_identity": 32,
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
