"""Vectors of the keys of a resource: testdata/keys/derive.json.

An implementation independent of the Rust module `keys` of aura-chain-sdk, from the standard library
only: HKDF-SHA256 from RFC 5869 with hmac, X25519 from RFC 7748 with its Montgomery ladder, Ed25519
from RFC 8032 with its reference arithmetic. Run from
the repository root:

    python3 -B testdata/gen/keys.py           # writes the vectors
    python3 -B testdata/gen/keys.py --check   # fails when the file differs

The seed s_e of one epoch gives, by HKDF-SHA256 with no salt and ikm s_e:
- sk_e = HKDF(info "aura/resource/open-key/v1" || 0x00 || aura chain-id), pk_e = X25519(sk_e, 9);
- K_n = HKDF(info "aura/xs3/names-key/v1" || 0x00 || aura chain-id || bucket u64 BE);
- w_e = HKDF(info "aura/xs3/write-key/v1" || 0x00 || aura chain-id), the seed of an Ed25519 key,
  without the bucket, so a description of a new resource carries vk_1 before its number exists;
  vk_e is its public key, and the vector signs WRITE_MESSAGE with it.

A public X25519 key from outside is taken when it has 32 bytes, its u is below p (so the top bit is
clear), it is a point of the curve and not of its twist (u^3 + A u^2 + u is a nonzero square) and 8
times it is not the neutral point. u = p - 1 is a point of the twist, so the square test refuses it;
the reader checks it apart as well.
"""

import hashlib
import hmac
import json
import pathlib
import sys

P = 2**255 - 19
A24 = 121665
A = 486662


def hkdf(ikm, info, length=32):
    prk = hmac.new(b"\x00" * 32, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def ladder(k, u):
    """X25519 Montgomery ladder of RFC 7748 on the integer scalar k and the integer u."""
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + A24 * e) % P
    if swap:
        x2, z2 = x3, z3
    return x2 * pow(z2, P - 2, P) % P


def clamp(k):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return int.from_bytes(k, "little")


def public(private):
    return ladder(clamp(private), 9).to_bytes(32, "little")


def accepted(key):
    if len(key) != 32:
        return False
    u = int.from_bytes(key, "little")
    if u >= P:
        return False
    if u == P - 1:
        return False
    rhs = (u * u * u + A * u * u + u) % P
    if rhs == 0 or pow(rhs, (P - 1) // 2, P) != 1:
        return False
    return ladder(8, u) != 0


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


WRITE_MESSAGE = b"aura xs3 write key vector"

SEEDS = [bytes([1] * 32), bytes(range(32)), hashlib.sha256(b"aura keys vector").digest()]
CHAINS = ["aura-localnet", "aura-1"]
BUCKETS = [1, 2**40 + 7]

ORDER_8 = 325606250916557431795983626356110631294008115727848805560023387167927233504


def bucket_case(seed, chain, bucket):
    place = chain.encode() + bucket.to_bytes(8, "big")
    return {
        "bucket": bucket,
        "names_key": hkdf(seed, b"aura/xs3/names-key/v1\x00" + place).hex(),
    }


def derive_cases():
    for seed in SEEDS:
        for chain in CHAINS:
            sk = hkdf(seed, b"aura/resource/open-key/v1\x00" + chain.encode())
            write = hkdf(seed, b"aura/xs3/write-key/v1\x00" + chain.encode())
            yield {
                "seed": seed.hex(),
                "aura_chain_id": chain,
                "open_key": sk.hex(),
                "public_key": public(sk).hex(),
                "write_key": write.hex(),
                "write_public": ed25519_public(write).hex(),
                "write_signature": ed25519_sign(write, WRITE_MESSAGE).hex(),
                "buckets": [bucket_case(seed, chain, bucket) for bucket in BUCKETS],
            }


def twist_point():
    u = 2
    while True:
        rhs = (u * u * u + A * u * u + u) % P
        if pow(rhs, (P - 1) // 2, P) == P - 1:
            return u
        u += 1


def near_p():
    """The first point of the curve, not of small order, whose u is below p but has the top byte and
    the low byte of p: u[31] = 0x7f, u[2..31] = 0xff, u[1] = 0xfe, u[0] >= 0xed."""
    for low in range(0xED, 0x100):
        key = bytes([low, 0xFE]) + bytes([0xFF] * 29) + bytes([0x7F])
        if accepted(key):
            return key
    raise AssertionError("no point of the curve next to p")


def public_cases():
    le = lambda u: u.to_bytes(32, "little")
    yield {"name": "the key of the first vector", "key": public(hkdf(SEEDS[0], b"aura/resource/open-key/v1\x00aura-localnet")).hex()}
    yield {"name": "the base point", "key": le(9).hex()}
    yield {"name": "u = 0, the point of order 2", "key": le(0).hex()}
    yield {"name": "u = 1, a point of order 4", "key": le(1).hex()}
    yield {"name": "a point of order 8", "key": le(ORDER_8).hex()}
    yield {"name": "u = p - 1", "key": le(P - 1).hex()}
    yield {"name": "u = p, the non-canonical zero", "key": le(P).hex()}
    yield {"name": "u = p + 9, the non-canonical base point", "key": le(P + 9).hex()}
    yield {"name": "the top bit set on the base point", "key": (le(9)[:31] + bytes([0x80])).hex()}
    yield {"name": "the first point of the twist", "key": le(twist_point()).hex()}
    yield {"name": "a point of the curve whose bytes are next to those of p", "key": near_p().hex()}
    yield {"name": "31 bytes", "key": le(9)[:31].hex()}
    yield {"name": "33 bytes", "key": (le(9) + b"\x00").hex()}


def vectors():
    cases = []
    for case in public_cases():
        case["accepted"] = accepted(bytes.fromhex(case["key"]))
        cases.append(case)
    return {
        "description": "Keys of a resource from the seed of one epoch, HKDF-SHA256 with no salt: sk_e from aura/resource/open-key/v1 || 0x00 || chain-id, "
        "pk_e = X25519(sk_e, 9), K_n from aura/xs3/names-key/v1 || 0x00 || chain-id || bucket u64 BE, the Ed25519 seed w_e from aura/xs3/write-key/v1 || 0x00 || chain-id (no bucket) with its public key vk_e and its signature of 'aura xs3 write key vector'; "
        "and which X25519 public keys from outside are taken (32 bytes, u < p, a point of the curve, not p - 1, not of small order). "
        "Written by testdata/gen/keys.py from the standard library of Python only.",
        "derive": list(derive_cases()),
        "public_keys": cases,
    }


def main():
    path = pathlib.Path("testdata/keys/derive.json")
    text = json.dumps(vectors(), indent=2) + "\n"
    if sys.argv[1:] == ["--check"]:
        sys.exit(0 if path.exists() and path.read_text() == text else 1)
    if sys.argv[1:]:
        print("usage: python3 -B testdata/gen/keys.py [--check]", file=sys.stderr)
        sys.exit(2)
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)


if __name__ == "__main__":
    main()
