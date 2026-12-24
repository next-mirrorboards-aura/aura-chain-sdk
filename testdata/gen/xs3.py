"""Vectors of the XS3 write format: testdata/xs3/sign.json.

An implementation independent of the Rust module `xs3` of aura-chain-sdk, from the standard library
only: protobuf encoded by hand (varints, length-delimited fields, fields in the order of their
numbers, no default values), HKDF-SHA256 from RFC 5869 with hmac and Ed25519 from RFC 8032 with its
reference arithmetic. Run from the repository root:

    python3 -B testdata/gen/xs3.py           # writes the vectors
    python3 -B testdata/gen/xs3.py --check   # fails when the file differs

The write key w_e of epoch e is the Ed25519 seed HKDF(s_e, info "aura/xs3/write-key/v1" || 0x00 ||
aura chain-id), as in testdata/keys/derive.json; vk_e is its public key, and the key of the resource
lists vk_1 .. vk_16. The write key signs:
- a version: "aura/xs3/version/v1" || 0x00 || aura chain-id || 0x00 || canonical bytes of fields 1-13;
- a name entry: "aura/xs3/name-entry/v1" || 0x00 || aura chain-id || 0x00 || canonical bytes of
  fields 1-9.
The reference of a version is SHA-256("aura/xs3/version-ref/v1" || canonical bytes with the
signature); the digest of the parts is SHA-256("aura/xs3/parts/v1" || n u32 BE || digests).

Each refused case names the first refusal of a reader that decodes the bytes and then verifies them
with the key of the resource under its aura chain-id.
"""

import hashlib
import hmac
import json
import pathlib
import sys

CHAIN = "aura-localnet"
OTHER_CHAIN = "aura-1"
BUCKET = 7
PART = 983040
MAX_SIZE = 1 << 40
U64_MAX = 2**64 - 1

VERSION_DOMAIN = b"aura/xs3/version/v1\x00"
NAME_ENTRY_DOMAIN = b"aura/xs3/name-entry/v1\x00"
REF_DOMAIN = b"aura/xs3/version-ref/v1"
PARTS_DOMAIN = b"aura/xs3/parts/v1"
WRITE_DOMAIN = b"aura/xs3/write-key/v1\x00"


def hkdf(ikm, info, length=32):
    prk = hmac.new(b"\x00" * 32, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


# Ed25519 of RFC 8032, section 5.1, the reference arithmetic.
Q = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, Q - 2, Q) % Q
GY = 4 * pow(5, Q - 2, Q) % Q


def recover_x(y, sign):
    x2 = (y * y - 1) * pow(D * y * y + 1, Q - 2, Q) % Q
    x = pow(x2, (Q + 3) // 8, Q)
    if (x * x - x2) % Q != 0:
        x = x * pow(2, (Q - 1) // 4, Q) % Q
    if x % 2 != sign:
        x = Q - x
    return x


G = (recover_x(GY, 0), GY, 1, recover_x(GY, 0) * GY % Q)


def point_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % Q
    b = (p[1] + p[0]) * (q[1] + q[0]) % Q
    c = 2 * p[3] * q[3] * D % Q
    d = 2 * p[2] * q[2] % Q
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % Q, g * h % Q, f * g % Q, e * h % Q)


def point_mul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = point_add(q, p)
        p = point_add(p, p)
        s >>= 1
    return q


def point_compress(p):
    zinv = pow(p[2], Q - 2, Q)
    x, y = p[0] * zinv % Q, p[1] * zinv % Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed25519_expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def ed25519_public(seed):
    a, _ = ed25519_expand(seed)
    return point_compress(point_mul(a, G))


def ed25519_sign(seed, message):
    a, prefix = ed25519_expand(seed)
    public = point_compress(point_mul(a, G))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L
    big_r = point_compress(point_mul(r, G))
    k = int.from_bytes(hashlib.sha512(big_r + public + message).digest(), "little") % L
    return big_r + ((r + k * a) % L).to_bytes(32, "little")


# Protobuf by hand.


def varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def key(number, wire):
    return varint(number << 3 | wire)


def field_varint(number, value):
    return key(number, 0) + varint(value) if value else b""


def field_bytes(number, value):
    return key(number, 2) + varint(len(value)) + value if value else b""


VERSION_FIELDS = [
    (1, "format", "u"),
    (2, "suite", "u"),
    (3, "bucket", "u"),
    (4, "id", "b"),
    (5, "version", "u"),
    (6, "epoch", "u"),
    (7, "description_version", "u"),
    (8, "previous", "b"),
    (9, "salt", "b"),
    (10, "size", "u"),
    (11, "parts", "u"),
    (12, "parts_digest", "b"),
    (13, "manifest", "b"),
    (14, "signature", "b"),
]

NAME_ENTRY_FIELDS = [
    (1, "format", "u"),
    (2, "suite", "u"),
    (3, "bucket", "u"),
    (4, "id", "b"),
    (5, "epoch", "u"),
    (6, "tag", "b"),
    (7, "nonce", "b"),
    (8, "sealed", "b"),
    (9, "revision", "u"),
    (10, "signature", "b"),
]


def encode(fields, message):
    out = b""
    for number, name, kind in fields:
        value = message.get(name, 0 if kind == "u" else b"")
        out += field_varint(number, value) if kind == "u" else field_bytes(number, value)
    return out


def unsigned(message):
    return {name: value for name, value in message.items() if name != "signature"}


def epoch_seed(epoch):
    if epoch == 1:
        return bytes([1] * 32)
    return hashlib.sha256(b"aura xs3 vector epoch %d" % epoch).digest()


def write_key(epoch, chain=CHAIN):
    return hkdf(epoch_seed(epoch), WRITE_DOMAIN + chain.encode())


EPOCHS = 16


def filler(label, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(b"%s %d" % (label, counter)).digest()
        counter += 1
    return out[:length]


def parts_digest(digests):
    return hashlib.sha256(PARTS_DOMAIN + len(digests).to_bytes(4, "big") + b"".join(digests)).digest()


def parts_of(size):
    return max(1, -(-size // PART))


def part_digests(n, label):
    return [hashlib.sha256(b"%s part %d" % (label, index)).digest() for index in range(n)]


def sign(kind, message, chain=CHAIN, epoch=None):
    domain, fields = (VERSION_DOMAIN, VERSION_FIELDS) if kind == "version" else (NAME_ENTRY_DOMAIN, NAME_ENTRY_FIELDS)
    signed = domain + chain.encode() + b"\x00" + encode(fields, unsigned(message))
    signature = ed25519_sign(write_key(epoch or message["epoch"], chain), signed)
    return signed, dict(message, signature=signature)


def fields_json(fields, message):
    out = {}
    for _, name, kind in fields:
        if name == "signature":
            continue
        value = message.get(name, 0 if kind == "u" else b"")
        out[name] = value if kind == "u" else value.hex()
    return out


def version_1():
    return {
        "format": 1,
        "suite": 1,
        "bucket": BUCKET,
        "id": hashlib.sha256(b"aura xs3 vector file a").digest(),
        "version": 1,
        "epoch": 1,
        "description_version": 1,
        "salt": hashlib.sha256(b"aura xs3 vector salt 1").digest(),
        "size": 0,
        "parts": 1,
        "parts_digest": parts_digest(part_digests(1, b"v1")),
        "manifest": filler(b"aura xs3 vector manifest 1", 304),
    }


def version_2(previous):
    size = 2 * PART + 5
    return {
        "format": 1,
        "suite": 1,
        "bucket": BUCKET,
        "id": hashlib.sha256(b"aura xs3 vector file a").digest(),
        "version": 2,
        "epoch": 2,
        "description_version": 3,
        "previous": previous,
        "salt": hashlib.sha256(b"aura xs3 vector salt 2").digest(),
        "size": size,
        "parts": parts_of(size),
        "parts_digest": parts_digest(part_digests(3, b"v2")),
        "manifest": filler(b"aura xs3 vector manifest 2", 304),
    }


def version_edges():
    """Every number at the edge of its varint: the largest bucket, version and description version,
    the last epoch, the largest size and its number of parts."""
    return {
        "format": 1,
        "suite": 1,
        "bucket": U64_MAX,
        "id": hashlib.sha256(b"aura xs3 vector file edges").digest(),
        "version": U64_MAX,
        "epoch": EPOCHS,
        "description_version": U64_MAX,
        "previous": hashlib.sha256(b"aura xs3 vector previous edges").digest(),
        "salt": hashlib.sha256(b"aura xs3 vector salt edges").digest(),
        "size": MAX_SIZE,
        "parts": parts_of(MAX_SIZE),
        "parts_digest": hashlib.sha256(b"aura xs3 vector parts edges").digest(),
        "manifest": filler(b"aura xs3 vector manifest edges", 304),
    }


def name_entry():
    return {
        "format": 1,
        "suite": 1,
        "bucket": BUCKET,
        "id": hashlib.sha256(b"aura xs3 vector file a").digest(),
        "epoch": 2,
        "tag": hashlib.sha256(b"aura xs3 vector tag").digest(),
        "nonce": filler(b"aura xs3 vector nonce", 12),
        "sealed": filler(b"aura xs3 vector sealed", 336),
        "revision": 1,
    }


def name_entry_edges():
    """Every number at the edge of its varint: the largest bucket, the last epoch and the last number
    of an entry."""
    return {
        "format": 1,
        "suite": 1,
        "bucket": U64_MAX,
        "id": hashlib.sha256(b"aura xs3 vector file edges").digest(),
        "epoch": EPOCHS,
        "tag": hashlib.sha256(b"aura xs3 vector tag edges").digest(),
        "nonce": filler(b"aura xs3 vector nonce edges", 12),
        "sealed": filler(b"aura xs3 vector sealed edges", 336),
        "revision": U64_MAX,
    }


def signed_case(name, kind, message):
    fields = VERSION_FIELDS if kind == "version" else NAME_ENTRY_FIELDS
    signed, message = sign(kind, message)
    data = encode(fields, message)
    case = {
        "name": name,
        "fields": fields_json(fields, message),
        "signed": signed.hex(),
        "signature": message["signature"].hex(),
        "bytes": data.hex(),
    }
    if kind == "version":
        case["ref"] = hashlib.sha256(REF_DOMAIN + data).hexdigest()
    return case, message, data


def refused_cases(v1, v2, entry):
    v = lambda message: encode(VERSION_FIELDS, message)
    n = lambda message: encode(NAME_ENTRY_FIELDS, message)
    resign = lambda kind, message, **changes: sign(kind, dict(message, **changes))[1]
    unknown = key(15, 0) + varint(1)

    format_2 = dict(v1, format=2)
    yield "version", "a version of the format 2 with a new field", v(format_2) + unknown, "unknown_format"
    yield "version", "a version without the field format", v(dict(v1, format=0)), "unknown_format"
    yield "version", "a version that does not start with the field format", v(v1)[2:] + v(v1)[:2], "unknown_format"
    yield "version", "a version with the field format cut short", b"\x08\x81", "unknown_format"
    yield "version", "a version of the suite 2", v(resign("version", v1, suite=2)), "unknown_suite"
    yield "version", "a version with an unknown field", v(v1) + unknown, "unknown_field"
    bucket_as_bytes = v(v1).replace(key(3, 0) + varint(BUCKET), key(3, 2) + varint(1) + bytes([BUCKET]), 1)
    yield "version", "a version whose bucket has the wire type of bytes", bucket_as_bytes, "unknown_field"
    head = v({"format": 1, "suite": 1})
    swapped = head + field_bytes(4, v1["id"]) + field_varint(3, v1["bucket"]) + v(v1)[len(head) + 2 + 34:]
    assert len(swapped) == len(v(v1))
    yield "version", "a version with the fields bucket and id out of order", swapped, "non_canonical"
    with_zero = v(v1).replace(field_bytes(9, v1["salt"]), field_bytes(9, v1["salt"]) + key(10, 0) + varint(0), 1)
    yield "version", "a version with the default size on the wire", with_zero, "non_canonical"
    yield "version", "a version of 1025 bytes", (v(v1) + field_bytes(15, b"\x00" * 1024))[:1025], "too_large"
    yield "version", "a version without a signature", v(unsigned(v1)), "version_signature"
    yield "version", "a version signed under another aura chain-id", v(sign("version", v1, chain=OTHER_CHAIN)[1]), "version_signature"
    yield "version", "a version of another bucket than the one asked for", v(dict(v1, bucket=BUCKET + 1)), "version_place"
    yield "version", "a version whose bucket changed under the signature, asked for that bucket", v(dict(v1, bucket=BUCKET + 1)), "version_signature", BUCKET + 1
    yield "version", "a version whose epoch changed under the signature", v(dict(v2, epoch=1)), "version_signature"
    yield "version", "a version signed by the write key of another epoch", v(sign("version", v2, epoch=1)[1]), "version_signature"
    yield "version", "a version with a previous of 31 bytes", v(resign("version", v2, previous=v2["previous"][:31])), "version_shape"
    yield "version", "a version 2 without a previous", v(resign("version", v2, previous=b"")), "version_shape"
    yield "version", "a version 1 with a previous", v(resign("version", v1, previous=v2["previous"])), "version_shape"
    yield "version", "a version of the epoch 17", v(dict(v1, epoch=17)), "version_shape"
    yield "version", "a version with 2 parts of 2 P + 5 bytes", v(resign("version", v2, parts=2)), "version_parts"
    yield "version", "an empty version with no parts", v(resign("version", v1, parts=0)), "version_parts"
    yield "version", "a version of 2^40 + 1 bytes", v(resign("version", v1, size=MAX_SIZE + 1, parts=parts_of(MAX_SIZE + 1))), "version_shape"
    yield "name_entry", "a name entry of the format 2 with a new field", n(dict(entry, format=2)) + unknown, "unknown_format"
    yield "name_entry", "a name entry without the field format", n(dict(entry, format=0)), "unknown_format"
    yield "name_entry", "a name entry of the suite 2", n(resign("name_entry", entry, suite=2)), "unknown_suite"
    yield "name_entry", "a name entry with an unknown field", n(entry) + unknown, "unknown_field"
    head = n({"format": 1, "suite": 1})
    swapped = head + field_bytes(4, entry["id"]) + field_varint(3, entry["bucket"]) + n(entry)[len(head) + 2 + 34:]
    assert len(swapped) == len(n(entry))
    yield "name_entry", "a name entry with the fields bucket and id out of order", swapped, "non_canonical"
    yield "name_entry", "a name entry with a nonce of 11 bytes", n(resign("name_entry", entry, nonce=entry["nonce"][:11])), "name_entry"
    yield "name_entry", "a name entry sealed in 335 bytes", n(resign("name_entry", entry, sealed=entry["sealed"][:335])), "name_entry"
    yield "name_entry", "a name entry with the number 0", n(resign("name_entry", entry, revision=0)), "name_entry"
    without_number = n(dict(entry, revision=0, signature=b"")) + field_bytes(9, entry["signature"])
    yield "name_entry", "a name entry with the signature in the field of the number", without_number, "unknown_field"
    yield "name_entry", "a name entry whose number changed under the signature", n(dict(entry, revision=2)), "name_entry"
    yield "name_entry", "a name entry signed under another aura chain-id", n(sign("name_entry", entry, chain=OTHER_CHAIN)[1]), "name_entry"
    yield "name_entry", "a name entry of another bucket than the one asked for", n(dict(entry, bucket=BUCKET + 1)), "name_entry"
    yield "name_entry", "a name entry whose bucket changed under the signature, asked for that bucket", n(dict(entry, bucket=BUCKET + 1)), "name_entry", BUCKET + 1
    yield "name_entry", "a name entry whose epoch changed under the signature", n(dict(entry, epoch=1)), "name_entry"


def vectors():
    epochs = []
    for epoch in range(1, EPOCHS + 1):
        write = write_key(epoch)
        epochs.append({"epoch": epoch, "seed": epoch_seed(epoch).hex(), "write_key": write.hex(), "write_public": ed25519_public(write).hex()})
    first, v1, v1_bytes = signed_case("the first version of a file, empty, epoch 1", "version", version_1())
    v1_ref = hashlib.sha256(REF_DOMAIN + v1_bytes).digest()
    second, v2, _ = signed_case("the second version of the file, 2 P + 5 bytes in 3 parts, epoch 2", "version", version_2(v1_ref))
    edges, _, _ = signed_case("a version with every number at the edge of its varint, epoch 16", "version", version_edges())
    named, entry, _ = signed_case("a name entry of epoch 2, the first of its file", "name_entry", name_entry())
    named_edges, _, _ = signed_case("a name entry with every number at the edge of its varint, epoch 16", "name_entry", name_entry_edges())
    refused = []
    for kind, name, data, code, *asked in refused_cases(v1, v2, entry):
        case = {"name": name, "kind": kind, "bytes": data.hex(), "code": code}
        if asked:
            case["bucket"] = asked[0]
        refused.append(case)
    parts = []
    for count, label in [(1, b"v1"), (3, b"v2")]:
        digests = part_digests(count, label)
        parts.append({"digests": [digest.hex() for digest in digests], "digest": parts_digest(digests).hex()})
    return {
        "description": "The XS3 write format 1 of suite 1: versions and name entries with their signed bytes "
        "(domain || aura chain-id || 0x00 || canonical bytes without the signature), Ed25519 signatures of the write key "
        "w_e of their epoch (HKDF of the seed of the epoch with aura/xs3/write-key/v1 || 0x00 || chain-id), canonical "
        "bytes and references; digests of the parts; and refused bytes with the first refusal of a reader that asks for the bucket of the field bucket, "
        "or for the bucket of the case where the case has one. "
        "Written by testdata/gen/xs3.py from the standard library of Python only.",
        "aura_chain_id": CHAIN,
        "bucket": BUCKET,
        "epochs": epochs,
        "versions": [first, second, edges],
        "name_entries": [named, named_edges],
        "parts": parts,
        "refused": refused,
    }


def main():
    path = pathlib.Path("testdata/xs3/sign.json")
    text = json.dumps(vectors(), indent=2) + "\n"
    if sys.argv[1:] == ["--check"]:
        sys.exit(0 if path.exists() and path.read_text() == text else 1)
    if sys.argv[1:]:
        print("usage: python3 -B testdata/gen/xs3.py [--check]", file=sys.stderr)
        sys.exit(2)
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)


if __name__ == "__main__":
    main()
