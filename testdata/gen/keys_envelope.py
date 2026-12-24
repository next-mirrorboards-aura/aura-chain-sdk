"""Checker of the golden vector of the envelope of a secret: testdata/keys/envelope.json.

An implementation independent of the Rust module `keys` of aura-chain-sdk, from the standard library
only, written from the format description and the description inside the vector. It reads the vector
and never writes a file. Run from the repository root:

    python3 -B testdata/gen/keys_envelope.py --check

Algorithms, all implemented here: HKDF-SHA256 (RFC 5869), X25519 (RFC 7748), AES-256 (FIPS 197) with
GCM (NIST SP 800-38D), HPKE base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM
(RFC 9180), deterministic CBOR (RFC 8949, 4.2.1), ECDSA over secp256k1 with SHA-256 (low s).

Checks, each named on stderr when it fails:
- seed_gives_pk_e: sk_e = HKDF(seed, "aura/resource/open-key/v1" || 0x00 || aura chain-id) and its
  X25519 public key is the key of field 11; the anchor of field 12 is pk_e of anchor_seed (epoch 1);
- wrap_size, wrap_opens: the wrap of file_key has 80 bytes (enc and ciphertext) and opens with sk_e to
  file_key, info "aura/xs3/wrap/v1", AAD = chain-id || bucket || file id || version || epoch;
- envelope_canonical: the bytes are one CBOR map with ascending unsigned keys, no tail, and exactly
  its canonical re-encoding;
- header: version 1, suite 2, epoch 2;
- fields: every field 4-18 has the shape and the value the vector description and the format give;
- signature, signature_low_s: field 18 verifies over SHA-256("aura/keys/envelope/sign/v1" || the
  encoding of the envelope with the header and fields 4-17) with the key of organization_private, and
  its s is at most n / 2;
- seal_opens: fields 16 and 17 open with recipient_private to the seed, info
  "aura/keys/envelope/seal/v1", AAD = the encoding of the envelope with the header and fields 4-15.

Exit 0 when every check holds, 1 when one fails, 2 for a wrong argument.
"""

import hashlib
import hmac
import json
import pathlib
import sys

VECTOR_PATH = pathlib.Path("testdata/keys/envelope.json")

OPEN_DOMAIN = b"aura/resource/open-key/v1\x00"
WRAP_INFO = b"aura/xs3/wrap/v1"
ENVELOPE_SEAL = b"aura/keys/envelope/seal/v1"
ENVELOPE_SIGN = b"aura/keys/envelope/sign/v1"

AURA_CHAIN_ID = "aura-localnet"
WRAP_BUCKET = 12
WRAP_FILE_ID = bytes([0x05] * 32)
WRAP_VERSION = 3
WRAP_EPOCH = 2

ENVELOPE_VERSION = 1
ENVELOPE_SUITE = 2
ENVELOPE_EPOCH = 2
ORGANIZATION = 41
RECIPIENT = 77
CREATED_AT = 1766400000
KIND_SEED = 1
RESOURCE = 21

WRAPPED_BYTES = 80

# X25519

P = 2**255 - 19
A24 = 121665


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


def clamp(private):
    scalar = bytearray(private)
    scalar[0] &= 248
    scalar[31] &= 127
    scalar[31] |= 64
    return int.from_bytes(scalar, "little")


def x25519(private, public_key):
    u = int.from_bytes(public_key, "little") & ((1 << 255) - 1)
    return ladder(clamp(private), u).to_bytes(32, "little")


def x25519_public(private):
    return ladder(clamp(private), 9).to_bytes(32, "little")


# HKDF-SHA256

def hkdf_extract(salt, ikm):
    return hmac.new(salt if salt else b"\x00" * 32, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


# AES-256 and GCM

def gf_multiply(a, b):
    """Multiplication in GF(2^8) with the polynomial x^8 + x^4 + x^3 + x + 1."""
    product = 0
    while b:
        if b & 1:
            product ^= a
        a = ((a << 1) ^ 0x11B) if a & 0x80 else a << 1
        b >>= 1
    return product


def rotate_left_byte(value, count):
    return ((value << count) | (value >> (8 - count))) & 0xFF


def build_sbox():
    sbox = []
    for value in range(256):
        inverse = 0
        if value:
            inverse = 1
            for _ in range(254):
                inverse = gf_multiply(inverse, value)
        mixed = inverse
        for count in range(1, 5):
            mixed ^= rotate_left_byte(inverse, count)
        sbox.append(mixed ^ 0x63)
    return sbox


SBOX = build_sbox()


def expand_key(key):
    """The 15 round keys of AES-256, each of 16 bytes."""
    words = [list(key[4 * i : 4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 60):
        word = list(words[i - 1])
        if i % 8 == 0:
            word = word[1:] + word[:1]
            word = [SBOX[b] for b in word]
            word[0] ^= rcon
            rcon = gf_multiply(rcon, 2)
        elif i % 8 == 4:
            word = [SBOX[b] for b in word]
        words.append([x ^ y for x, y in zip(words[i - 8], word)])
    return [bytes(sum(words[4 * r : 4 * r + 4], [])) for r in range(15)]


def shift_rows(state):
    return [state[4 * ((column + row) % 4) + row] for column in range(4) for row in range(4)]


def mix_columns(state):
    out = []
    for column in range(4):
        a = state[4 * column : 4 * column + 4]
        out += [
            gf_multiply(a[0], 2) ^ gf_multiply(a[1], 3) ^ a[2] ^ a[3],
            a[0] ^ gf_multiply(a[1], 2) ^ gf_multiply(a[2], 3) ^ a[3],
            a[0] ^ a[1] ^ gf_multiply(a[2], 2) ^ gf_multiply(a[3], 3),
            gf_multiply(a[0], 3) ^ a[1] ^ a[2] ^ gf_multiply(a[3], 2),
        ]
    return out


def add_round_key(state, round_key):
    return [x ^ y for x, y in zip(state, round_key)]


def aes_encrypt_block(round_keys, block):
    state = add_round_key(list(block), round_keys[0])
    for number in range(1, 14):
        state = [SBOX[b] for b in state]
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[number])
    state = [SBOX[b] for b in state]
    state = shift_rows(state)
    state = add_round_key(state, round_keys[14])
    return bytes(state)


GHASH_REDUCTION = 0xE1 << 120


def ghash_multiply(x, y):
    product = 0
    for bit in range(128):
        if (x >> (127 - bit)) & 1:
            product ^= y
        y = (y >> 1) ^ GHASH_REDUCTION if y & 1 else y >> 1
    return product


def padded(data):
    return data + b"\x00" * (-len(data) % 16)


def ghash(hash_key, aad, ciphertext):
    data = padded(aad) + padded(ciphertext) + (8 * len(aad)).to_bytes(8, "big") + (8 * len(ciphertext)).to_bytes(8, "big")
    state = 0
    for offset in range(0, len(data), 16):
        state = ghash_multiply(state ^ int.from_bytes(data[offset : offset + 16], "big"), hash_key)
    return state


def gcm_counter_stream(round_keys, nonce, length):
    stream = b""
    counter = 2
    while len(stream) < length:
        stream += aes_encrypt_block(round_keys, nonce + counter.to_bytes(4, "big"))
        counter += 1
    return stream[:length]


def aes_gcm_open(key, nonce, aad, sealed):
    """AES-256-GCM with a 12-byte nonce and a 16-byte tag; None when the tag does not hold."""
    if len(sealed) < 16:
        return None
    ciphertext, tag = sealed[:-16], sealed[-16:]
    round_keys = expand_key(key)
    hash_key = int.from_bytes(aes_encrypt_block(round_keys, bytes(16)), "big")
    mask = int.from_bytes(aes_encrypt_block(round_keys, nonce + (1).to_bytes(4, "big")), "big")
    expected = (mask ^ ghash(hash_key, aad, ciphertext)).to_bytes(16, "big")
    if not hmac.compare_digest(expected, tag):
        return None
    stream = gcm_counter_stream(round_keys, nonce, len(ciphertext))
    return bytes(x ^ y for x, y in zip(ciphertext, stream))


# HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM (RFC 9180)

KEM_SUITE_ID = b"KEM" + (0x0020).to_bytes(2, "big")
HPKE_SUITE_ID = b"HPKE" + (0x0020).to_bytes(2, "big") + (0x0001).to_bytes(2, "big") + (0x0002).to_bytes(2, "big")


def labeled_extract(suite_id, salt, label, ikm):
    return hkdf_extract(salt, b"HPKE-v1" + suite_id + label + ikm)


def labeled_expand(suite_id, prk, label, info, length):
    return hkdf_expand(prk, length.to_bytes(2, "big") + b"HPKE-v1" + suite_id + label + info, length)


def hpke_decapsulate(enc, private):
    dh = x25519(private, enc)
    context = enc + x25519_public(private)
    prk = labeled_extract(KEM_SUITE_ID, b"", b"eae_prk", dh)
    return labeled_expand(KEM_SUITE_ID, prk, b"shared_secret", context, 32)


def hpke_key_and_nonce(shared_secret, info):
    mode_base = b"\x00"
    psk_id_hash = labeled_extract(HPKE_SUITE_ID, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(HPKE_SUITE_ID, b"", b"info_hash", info)
    context = mode_base + psk_id_hash + info_hash
    secret = labeled_extract(HPKE_SUITE_ID, shared_secret, b"secret", b"")
    key = labeled_expand(HPKE_SUITE_ID, secret, b"key", context, 32)
    nonce = labeled_expand(HPKE_SUITE_ID, secret, b"base_nonce", context, 12)
    return key, nonce


def hpke_open(private, enc, info, aad, ciphertext):
    """The first message of a base-mode HPKE context; None when it does not open."""
    shared_secret = hpke_decapsulate(enc, private)
    key, nonce = hpke_key_and_nonce(shared_secret, info)
    return aes_gcm_open(key, nonce, aad, ciphertext)


# Deterministic CBOR, only what the envelope uses: unsigned integers, bytes, text, maps

def encode_head(major, value):
    if value < 24:
        return bytes([(major << 5) | value])
    for extra, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * size):
            return bytes([(major << 5) | extra]) + value.to_bytes(size, "big")
    raise ValueError("value too large")


def encode_item(item):
    if isinstance(item, int):
        return encode_head(0, item)
    if isinstance(item, bytes):
        return encode_head(2, len(item)) + item
    if isinstance(item, str):
        text = item.encode("utf-8")
        return encode_head(3, len(text)) + text
    if isinstance(item, dict):
        pairs = sorted((encode_item(key), encode_item(value)) for key, value in item.items())
        return encode_head(5, len(pairs)) + b"".join(key + value for key, value in pairs)
    raise TypeError("unsupported item")


def read_head(data, position):
    initial = data[position]
    major, extra = initial >> 5, initial & 31
    position += 1
    if extra < 24:
        return major, extra, position
    size = {24: 1, 25: 2, 26: 4, 27: 8}.get(extra)
    if size is None:
        raise ValueError("indefinite or reserved length")
    if position + size > len(data):
        raise ValueError("truncated head")
    return major, int.from_bytes(data[position : position + size], "big"), position + size


def read_item(data, position):
    major, value, position = read_head(data, position)
    if major == 0:
        return value, position
    if major in (2, 3):
        if position + value > len(data):
            raise ValueError("truncated string")
        raw = data[position : position + value]
        return (raw if major == 2 else raw.decode("utf-8")), position + value
    if major == 5:
        entries = {}
        last_key = None
        for _ in range(value):
            key, position = read_item(data, position)
            if not isinstance(key, int) or isinstance(key, bool):
                raise ValueError("key is not an unsigned integer")
            if last_key is not None and key <= last_key:
                raise ValueError("keys are not strictly ascending")
            last_key = key
            entries[key], position = read_item(data, position)
        return entries, position
    raise ValueError("unsupported major type")


def decode_map(data):
    item, position = read_item(data, 0)
    if position != len(data):
        raise ValueError("bytes after the map")
    if not isinstance(item, dict):
        raise ValueError("not a map")
    return item


def encoding_with_keys(fields, last_key):
    """The encoding of the envelope with the header (keys 1-3) and the fields up to last_key."""
    return encode_item({key: value for key, value in fields.items() if key <= last_key})


# ECDSA over secp256k1

CURVE_P = 2**256 - 2**32 - 977
CURVE_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GENERATOR = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def point_add(first, second):
    if first is None:
        return second
    if second is None:
        return first
    (x1, y1), (x2, y2) = first, second
    if x1 == x2 and (y1 + y2) % CURVE_P == 0:
        return None
    if first == second:
        slope = 3 * x1 * x1 * pow(2 * y1, -1, CURVE_P) % CURVE_P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, CURVE_P) % CURVE_P
    x3 = (slope * slope - x1 - x2) % CURVE_P
    return x3, (slope * (x1 - x3) - y1) % CURVE_P


def point_multiply(scalar, point):
    result = None
    while scalar:
        if scalar & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        scalar >>= 1
    return result


def ecdsa_verify(public_point, digest, signature):
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not (0 < r < CURVE_N and 0 < s < CURVE_N):
        return False
    z = int.from_bytes(digest, "big")
    inverse = pow(s, -1, CURVE_N)
    point = point_add(
        point_multiply(z * inverse % CURVE_N, GENERATOR),
        point_multiply(r * inverse % CURVE_N, public_point),
    )
    return point is not None and point[0] % CURVE_N == r


# Vector

def load_vector():
    raw = json.loads(VECTOR_PATH.read_text())
    return {
        name: bytes.fromhex(raw[name])
        for name in ("anchor_seed", "recipient_private", "organization_private", "seed", "file_key", "wrapped", "envelope")
    }


def open_key_of(seed):
    return hkdf_expand(hkdf_extract(b"", seed), OPEN_DOMAIN + AURA_CHAIN_ID.encode(), 32)


def envelope_fields(vector):
    return decode_map(vector["envelope"])


def u64(value):
    return value.to_bytes(8, "big")


def wrap_aad():
    return AURA_CHAIN_ID.encode() + u64(WRAP_BUCKET) + WRAP_FILE_ID + u64(WRAP_VERSION) + u64(WRAP_EPOCH)


# Checks

def check_seed_gives_pk_e(vector):
    open_key = open_key_of(vector["seed"])
    return len(vector["seed"]) == 32 and envelope_fields(vector).get(11) == x25519_public(open_key)


def check_wrap_size(vector):
    return len(vector["wrapped"]) == WRAPPED_BYTES


def check_wrap_opens(vector):
    open_key = open_key_of(vector["seed"])
    enc, ciphertext = vector["wrapped"][:32], vector["wrapped"][32:]
    opened = hpke_open(open_key, enc, WRAP_INFO, wrap_aad(), ciphertext)
    return opened is not None and opened == vector["file_key"]


def check_envelope_canonical(vector):
    fields = envelope_fields(vector)
    return encode_item(fields) == vector["envelope"] and sorted(fields) == list(range(1, 19))


def check_header(vector):
    fields = envelope_fields(vector)
    return (fields.get(1), fields.get(2), fields.get(3)) == (ENVELOPE_VERSION, ENVELOPE_SUITE, ENVELOPE_EPOCH)


def check_fields(vector):
    fields = envelope_fields(vector)
    expected = {
        4: AURA_CHAIN_ID,
        6: ORGANIZATION,
        7: KIND_SEED,
        8: RESOURCE,
        9: "",
        10: "",
        11: x25519_public(open_key_of(vector["seed"])),
        12: x25519_public(open_key_of(vector["anchor_seed"])),
        13: RECIPIENT,
        14: x25519_public(vector["recipient_private"]),
        15: CREATED_AT,
    }
    for key, value in expected.items():
        if type(fields.get(key)) is not type(value) or fields[key] != value:
            return False
    mirrorboards_chain_id = fields.get(5)
    if not isinstance(mirrorboards_chain_id, str) or not mirrorboards_chain_id:
        return False
    sizes = {16: 32, 17: 48, 18: 64}
    return all(isinstance(fields.get(key), bytes) and len(fields[key]) == size for key, size in sizes.items())


def organization_public_point(vector):
    scalar = int.from_bytes(vector["organization_private"], "big")
    if not 0 < scalar < CURVE_N:
        raise ValueError("organization key out of range")
    return point_multiply(scalar, GENERATOR)


def check_signature(vector):
    fields = envelope_fields(vector)
    digest = hashlib.sha256(ENVELOPE_SIGN + encoding_with_keys(fields, 17)).digest()
    return ecdsa_verify(organization_public_point(vector), digest, fields[18])


def check_signature_low_s(vector):
    s = int.from_bytes(envelope_fields(vector)[18][32:], "big")
    return 0 < s <= CURVE_N // 2


def check_seal_opens(vector):
    fields = envelope_fields(vector)
    aad = encoding_with_keys(fields, 15)
    opened = hpke_open(vector["recipient_private"], fields[16], ENVELOPE_SEAL, aad, fields[17])
    return opened is not None and opened == vector["seed"]


CHECKS = [
    ("seed_gives_pk_e", check_seed_gives_pk_e),
    ("wrap_size", check_wrap_size),
    ("wrap_opens", check_wrap_opens),
    ("envelope_canonical", check_envelope_canonical),
    ("header", check_header),
    ("fields", check_fields),
    ("signature", check_signature),
    ("signature_low_s", check_signature_low_s),
    ("seal_opens", check_seal_opens),
]


def holds(check, vector):
    try:
        return check(vector) is True
    except (ValueError, TypeError, KeyError, IndexError, ZeroDivisionError, UnicodeDecodeError):
        return False


def run_checks():
    vector = load_vector()
    failed = [name for name, check in CHECKS if not holds(check, vector)]
    for name in failed:
        print(f"check failed: {name}", file=sys.stderr)
    return 1 if failed else 0


def main():
    if sys.argv[1:] != ["--check"]:
        print("usage: python3 -B testdata/gen/keys_envelope.py --check", file=sys.stderr)
        sys.exit(2)
    sys.exit(run_checks())


if __name__ == "__main__":
    main()
