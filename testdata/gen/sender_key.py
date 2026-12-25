"""Vectors of the text of the key of a sender of secrets: testdata/cell/sender-key.json.

An implementation independent of the Rust and Go code of aura-chain-sdk: its own Bech32 (BIP 173)
from the Python standard library. Run from the repository root:

    python3 -B testdata/gen/sender_key.py           # writes the vectors
    python3 -B testdata/gen/sender_key.py --check   # fails when the file differs

The text is Bech32, not Bech32m, of the 32 bytes of the Ed25519 public key under PREFIX, in small
letters: 69 characters. Its checksum shows a text copied wrong. The checksum alone does not show
every wrong length: a "q" put in or taken out right before a last "p" keeps it, so the number of
bytes is a rule of its own. Both languages write the texts of keys; Rust also reads them and refuses
each text of refused for the reason it names.
"""

import json
import pathlib
import sys

PREFIX = "aurasender"
ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32, BECH32M = 1, 0x2BC830A3

# The public keys of the first three tests of RFC 8032, 7.1.
KEYS = [
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
]


def polymod(values):
    check = 1
    for value in values:
        top = check >> 25
        check = (check & 0x1FFFFFF) << 5 ^ value
        for i, word in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            check ^= word if top >> i & 1 else 0
    return check


def groups(data, last=0):
    """data in groups of five bits; the bits that fill the last group are those of last."""
    fill = -len(data) * 8 % 5
    number = int.from_bytes(data, "big") << fill | last
    count = (len(data) * 8 + fill) // 5
    return [number >> 5 * i & 31 for i in reversed(range(count))]


def encode(values, prefix=PREFIX, variant=BECH32):
    head = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]
    check = polymod(head + values + [0] * 6) ^ variant
    values = values + [check >> 5 * i & 31 for i in reversed(range(6))]
    return prefix + "1" + "".join(ALPHABET[value] for value in values)


def ending(end):
    """The text of the first 32 bytes, counted from zero, that ends with end."""
    number = 0
    while not (text := encode(groups(number.to_bytes(32, "big")))).endswith(end):
        number += 1
    return text


def refused():
    key = bytes.fromhex(KEYS[0])
    text = encode(groups(key))
    small = bytes([1]) + bytes(31)
    no_point = bytes([2]) + bytes(31)
    put, taken = ending("p"), ending("qp")
    return [
        ("the digits of the key", "hexadecimal", KEYS[0]),
        ("the digits of the key in capitals", "hexadecimal", KEYS[0].upper()),
        ("nothing", "prefix", ""),
        ("one digit less", "prefix", KEYS[0][:-1]),
        ("an address of an account", "prefix", encode(groups(key[:20]), "akash")),
        ("the key under the prefix of an account", "prefix", encode(groups(key), "akash")),
        ("capitals", "prefix", text.upper()),
        ("a longer prefix with a checksum of its own", "prefix", encode(groups(key), "aurasender1x")),
        ("the prefix without its 1", "prefix", PREFIX),
        ("a space before it", "prefix", " " + text),
        ("the prefix alone", "checksum", PREFIX + "1"),
        ("a space after it", "checksum", text + " "),
        ("one capital", "checksum", text[:-1] + text[-1].upper()),
        ("two characters in the other order", "checksum", text[:20] + text[21] + text[20] + text[22:]),
        ("Bech32m", "checksum", encode(groups(key), variant=BECH32M)),
        ("another text of the same bytes", "checksum", encode(groups(key, last=1))),
        ("no bytes", "length 0", encode([])),
        ("31 bytes", "length 31", encode(groups(key[:31]))),
        ("33 bytes", "length 33", encode(groups(key + b"\0"))),
        ("a q put in before the last p", "length 33", put[:-1] + "qp"),
        ("the q before the last p taken out", "length 31", taken[:-2] + "p"),
        ("not a point of the curve", "not a point", encode(groups(no_point))),
        ("a point of small order", "small order", encode(groups(small))),
    ]


def vectors():
    keys = [bytes.fromhex(key) for key in KEYS]
    return {
        "about": "The text of the key of a sender of secrets (FW-205): Bech32 under aurasender. Written by testdata/gen/sender_key.py; Rust (sender_key::SenderKey) and Go (v1alpha1.SenderKey) write the text of each key, and Rust reads it and refuses each text of refused.",
        "keys": [{"key": key.hex(), "text": encode(groups(key))} for key in keys],
        "refused": [{"name": name, "reason": reason, "text": text} for name, reason, text in refused()],
    }


def main():
    path = pathlib.Path(__file__).resolve().parent.parent / "cell" / "sender-key.json"
    text = json.dumps(vectors(), indent=2) + "\n"
    if sys.argv[1:] == ["--check"]:
        if not path.exists() or path.read_text() != text:
            sys.exit(f"{path} differs from the generator; run python3 -B testdata/gen/sender_key.py")
        return
    if sys.argv[1:]:
        sys.exit("usage: sender_key.py [--check]")
    path.write_text(text)


if __name__ == "__main__":
    main()
