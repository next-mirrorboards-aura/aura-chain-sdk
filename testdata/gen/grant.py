"""Vectors of the aura fee grant the vault signs: testdata/grant/vectors.json.

An implementation independent of the Rust code in aura-chain-sdk (module grant): its own protobuf
encoding from the Python standard library. Run from the repository root:

    python3 -B testdata/gen/grant.py           # writes the vectors
    python3 -B testdata/gen/grant.py --check   # fails when the file differs

The only shape of a grant is a google.protobuf.Any of cosmos.feegrant.v1beta1.AllowedMsgAllowance
whose allowed_messages are exactly MESSAGES and whose allowance is an Any of PeriodicAllowance:
basic.spend_limit one coin and no expiration, period whole seconds within
[LEAST_PERIOD_SECONDS, MOST_PERIOD_SECONDS], period_spend_limit one coin of the same denom, no
period_can_spend, and period_reset the zero time of Go (0001-01-01T00:00:00Z, seconds
PERIOD_RESET_SECONDS), which Cosmos always encodes, so the grant has the bytes the node gives back. The denom follows the rule of the Cosmos SDK (a letter, then
2 to 127 of [A-Za-z0-9/:._-]); amounts are canonical decimals (digits only, no leading zero) from
1 to the largest u128, and spend_limit is at least period_limit. Every level is strict: no unknown
field, and its bytes are its own canonical encoding (fields in order, each once, no field set
explicitly to its default). Each refused case has exactly one fault.
"""

import json
import pathlib
import sys

MESSAGES = [
    "/aura.catalog.v1.MsgPinPolicyRequest",
    "/aura.policy.v1.MsgCreatePolicyRequest",
    "/aura.policy.v1.MsgWritePolicyRequest",
    "/aura.policy.v1.MsgOfferPolicyAdminRequest",
    "/aura.policy.v1.MsgAcceptPolicyAdminRequest",
    "/aura.catalog.v1.MsgBindServiceRequest",
    "/aura.resource.v1.MsgWriteRequest",
    "/akash.deployment.v1beta4.MsgCreateDeployment",
    "/akash.deployment.v1beta4.MsgUpdateDeployment",
    "/akash.deployment.v1beta4.MsgCloseDeployment",
    "/akash.escrow.v1.MsgAccountDeposit",
    "/akash.market.v1beta5.MsgCreateLease",
]
LEAST_PERIOD_SECONDS = 3600
MOST_PERIOD_SECONDS = 30 * 24 * 3600
U128_MAX = (1 << 128) - 1

ALLOWED_MSG_ALLOWANCE = "/cosmos.feegrant.v1beta1.AllowedMsgAllowance"
PERIODIC_ALLOWANCE = "/cosmos.feegrant.v1beta1.PeriodicAllowance"
BASIC_ALLOWANCE = "/cosmos.feegrant.v1beta1.BasicAllowance"
MSG_GRANT_ALLOWANCE = "/cosmos.feegrant.v1beta1.MsgGrantAllowance"
MSG_REVOKE_ALLOWANCE = "/cosmos.feegrant.v1beta1.MsgRevokeAllowance"

DENOM = "uakt"
SPEND_LIMIT = 5_000_000_000
PERIOD_SECONDS = 24 * 3600
PERIOD_LIMIT = 500_000_000
PERIOD_RESET_SECONDS = -62_135_596_800

# Not validated by grant_message and revoke_message (the vault checks addresses).
GRANTER = "akash1granter"
GRANTEE = "akash1grantee"


def varint(value):
    """The varint of an int; a negative one (an int64 or int32) as its 64-bit two's complement."""
    value &= (1 << 64) - 1
    out = bytearray()
    while True:
        low = value & 0x7F
        value >>= 7
        if value:
            out.append(low | 0x80)
        else:
            out.append(low)
            return bytes(out)


def tag(number, wire_type):
    return varint(number << 3 | wire_type)


def ldelim(number, value):
    """A length-delimited field, written even when empty (a message field that is set)."""
    return tag(number, 2) + varint(len(value)) + value


def string(number, value):
    """A proto3 string or bytes field: the empty default is not written."""
    value = value.encode() if isinstance(value, str) else value
    return ldelim(number, value) if value else b""


def integer(number, value):
    """A proto3 int64 or int32 field: the default 0 is not written."""
    return tag(number, 0) + varint(value) if value else b""


def any_(type_url, value, extra=b""):
    return string(1, type_url) + string(2, value) + extra


def coin(denom=DENOM, amount=1, extra=b""):
    return string(1, denom) + string(2, str(amount)) + extra


def duration(seconds=PERIOD_SECONDS, nanos=0, extra=b""):
    return integer(1, seconds) + integer(2, nanos) + extra


def timestamp(seconds, nanos=0):
    return integer(1, seconds) + integer(2, nanos)


def basic(spend_limit=None, expiration=None, extra=b""):
    spend_limit = [coin(amount=SPEND_LIMIT)] if spend_limit is None else spend_limit
    out = b"".join(ldelim(1, c) for c in spend_limit)
    if expiration is not None:
        out += ldelim(2, expiration)
    return out + extra


def periodic(basic_bytes=None, period=None, period_spend_limit=None, period_can_spend=(), period_reset=None, extra=b""):
    """The bytes of PeriodicAllowance; basic_bytes, period or period_reset False leaves the field out."""
    basic_bytes = basic() if basic_bytes is None else basic_bytes
    period_reset = timestamp(PERIOD_RESET_SECONDS) if period_reset is None else period_reset
    period = duration() if period is None else period
    period_spend_limit = [coin(amount=PERIOD_LIMIT)] if period_spend_limit is None else period_spend_limit
    out = b""
    if basic_bytes is not False:
        out += ldelim(1, basic_bytes)
    if period is not False:
        out += ldelim(2, period)
    out += b"".join(ldelim(3, c) for c in period_spend_limit)
    out += b"".join(ldelim(4, c) for c in period_can_spend)
    if period_reset is not False:
        out += ldelim(5, period_reset)
    return out + extra


def allowed(inner=None, messages=None, extra=b""):
    """The bytes of AllowedMsgAllowance; inner is the bytes of the inner Any, False leaves it out."""
    inner = any_(PERIODIC_ALLOWANCE, periodic()) if inner is None else inner
    messages = MESSAGES if messages is None else messages
    out = b"" if inner is False else ldelim(1, inner)
    return out + b"".join(ldelim(2, m.encode()) for m in messages) + extra


def grant(value=None, type_url=ALLOWED_MSG_ALLOWANCE, extra=b""):
    """The bytes of the outer Any."""
    return any_(type_url, allowed() if value is None else value, extra)


def with_periodic(**kwargs):
    return grant(allowed(any_(PERIODIC_ALLOWANCE, periodic(**kwargs))))


def shape(denom, spend_limit, period_seconds, period_limit):
    """The canonical bytes of a grant from its fields."""
    return grant(
        allowed(
            any_(
                PERIODIC_ALLOWANCE,
                periodic(
                    basic(spend_limit=[coin(denom, spend_limit)]),
                    duration(period_seconds),
                    [coin(denom, period_limit)],
                ),
            )
        )
    )


def fields(denom=DENOM, spend_limit=SPEND_LIMIT, period_seconds=PERIOD_SECONDS, period_limit=PERIOD_LIMIT):
    return {
        "denom": denom,
        "spend_limit": str(spend_limit),
        "period_seconds": period_seconds,
        "period_limit": str(period_limit),
    }


def valid(name, **kwargs):
    allowance = fields(**kwargs)
    return {
        "name": name,
        "allowance": allowance,
        "any": shape(
            allowance["denom"], int(allowance["spend_limit"]), allowance["period_seconds"], int(allowance["period_limit"])
        ).hex(),
    }


def refused(name, any_bytes, error):
    return {"name": name, "any": any_bytes.hex(), "error": error}


def refused_allowance(name, error, **kwargs):
    return {"name": name, "allowance": fields(**kwargs), "error": error}


def unknown(number=15):
    return integer(number, 7)


def valid_cases():
    return [
        valid("one day of uakt"),
        valid("the least period", period_seconds=LEAST_PERIOD_SECONDS),
        valid("the most period", period_seconds=MOST_PERIOD_SECONDS),
        valid("spend limit equal to the period limit", spend_limit=PERIOD_LIMIT),
        valid("amounts of 1", spend_limit=1, period_limit=1),
        valid("the largest amounts", spend_limit=U128_MAX, period_limit=U128_MAX),
        valid("the shortest denom", denom="abc"),
        valid("the longest denom", denom="a" * 128),
        valid("an ibc denom", denom="ibc/27394FB092D2ECCD56123C74F36E4C1F926001CEADA9CA97EA622B25F41E5EB2"),
        valid("a denom with every allowed sign", denom="Z0/:._-z9"),
    ]


def refused_cases():
    inner = any_(PERIODIC_ALLOWANCE, periodic())
    pieces = {
        "basic": ldelim(1, basic()),
        "period": ldelim(2, duration()),
        "period_spend_limit": ldelim(3, coin(amount=PERIOD_LIMIT)),
    }
    spend = lambda amount: basic(spend_limit=[coin(amount=amount)])
    period_coin = lambda amount: [coin(amount=amount)]
    return [
        # Zewnętrzny Any.
        refused("outer type is a PeriodicAllowance", grant(periodic(), type_url=PERIODIC_ALLOWANCE), "not_allowed_msg_allowance"),
        refused("outer type is a BasicAllowance", grant(basic(), type_url=BASIC_ALLOWANCE), "not_allowed_msg_allowance"),
        refused("outer type without the slash", grant(type_url=ALLOWED_MSG_ALLOWANCE[1:]), "not_allowed_msg_allowance"),
        refused("outer type with the googleapis prefix", grant(type_url="type.googleapis.com" + ALLOWED_MSG_ALLOWANCE), "not_allowed_msg_allowance"),
        refused("no outer type", grant(type_url=""), "not_allowed_msg_allowance"),
        refused("unknown field in the outer Any", grant(extra=unknown()), "unknown_field"),
        # AllowedMsgAllowance.
        refused("AllowedMsgAllowance is not protobuf", grant(b"\xff"), "decode"),
        refused("unknown field in AllowedMsgAllowance", grant(allowed(extra=unknown())), "unknown_field"),
        refused("unknown field in the inner Any", grant(allowed(any_(PERIODIC_ALLOWANCE, periodic(), extra=unknown()))), "unknown_field"),
        refused(
            "allowed_messages before allowance",
            grant(b"".join(ldelim(2, m.encode()) for m in MESSAGES) + ldelim(1, inner)),
            "not_canonical",
        ),
        refused("allowance twice", grant(ldelim(1, inner) + allowed()), "not_canonical"),
        refused("type_url of the inner Any twice", grant(allowed(string(1, PERIODIC_ALLOWANCE) + inner)), "not_canonical"),
        refused("one message missing", grant(allowed(messages=MESSAGES[:-1])), "messages"),
        refused("one message more", grant(allowed(messages=MESSAGES + ["/cosmos.bank.v1beta1.MsgSend"])), "messages"),
        refused("one message twice", grant(allowed(messages=MESSAGES + MESSAGES[:1])), "messages"),
        refused("messages in another order", grant(allowed(messages=MESSAGES[1:] + MESSAGES[:1])), "messages"),
        refused("a message in upper case", grant(allowed(messages=[MESSAGES[0].upper()] + MESSAGES[1:])), "messages"),
        refused("no messages", grant(allowed(messages=[])), "messages"),
        # Wewnętrzny Any.
        refused("no inner allowance", grant(allowed(False)), "not_periodic_allowance"),
        refused("inner type is a BasicAllowance", grant(allowed(any_(BASIC_ALLOWANCE, basic()))), "not_periodic_allowance"),
        refused("inner type is an AllowedMsgAllowance", grant(allowed(any_(ALLOWED_MSG_ALLOWANCE, allowed()))), "not_periodic_allowance"),
        # PeriodicAllowance i niżej.
        refused("PeriodicAllowance is not protobuf", grant(allowed(any_(PERIODIC_ALLOWANCE, b"\xff"))), "decode"),
        refused("unknown field in PeriodicAllowance", with_periodic(extra=unknown()), "unknown_field"),
        refused("unknown field in BasicAllowance", with_periodic(basic_bytes=basic(extra=unknown())), "unknown_field"),
        refused("unknown field in the spend limit coin", with_periodic(basic_bytes=basic(spend_limit=[coin(amount=SPEND_LIMIT, extra=unknown())])), "unknown_field"),
        refused("unknown field in the period limit coin", with_periodic(period_spend_limit=[coin(amount=PERIOD_LIMIT, extra=unknown())]), "unknown_field"),
        refused("unknown field in the period", with_periodic(period=duration(extra=unknown())), "unknown_field"),
        refused(
            "period before basic",
            grant(allowed(any_(PERIODIC_ALLOWANCE, pieces["period"] + pieces["basic"] + pieces["period_spend_limit"]))),
            "not_canonical",
        ),
        refused(
            "amount before denom in a coin",
            with_periodic(period_spend_limit=[string(2, str(PERIOD_LIMIT)) + string(1, DENOM)]),
            "not_canonical",
        ),
        refused(
            "period twice",
            grant(allowed(any_(PERIODIC_ALLOWANCE, pieces["basic"] + pieces["period"] + pieces["period"] + pieces["period_spend_limit"]))),
            "not_canonical",
        ),
        refused("denom twice in a coin", with_periodic(period_spend_limit=[string(1, DENOM) + coin(amount=PERIOD_LIMIT)]), "not_canonical"),
        refused("nanos of the period set to 0", with_periodic(period=duration() + tag(2, 0) + varint(0)), "not_canonical"),
        refused("seconds of the period in two fields", with_periodic(period=integer(1, 1) + duration()), "not_canonical"),
        refused("expiration", with_periodic(basic_bytes=basic(expiration=timestamp(1_800_000_000))), "expiration"),
        refused("expiration set and empty", with_periodic(basic_bytes=basic(expiration=b"")), "expiration"),
        refused("period_can_spend", with_periodic(period_can_spend=[coin(amount=1)]), "period_can_spend"),
        refused("period_reset of another time", with_periodic(period_reset=timestamp(1_800_000_000)), "period_reset"),
        refused("period_reset of the zero time and one nanosecond", with_periodic(period_reset=timestamp(PERIOD_RESET_SECONDS, 1)), "period_reset"),
        refused("period_reset set and empty", with_periodic(period_reset=b""), "period_reset"),
        refused("no period_reset", with_periodic(period_reset=False), "period_reset"),
        refused("no basic", with_periodic(basic_bytes=False), "coins"),
        refused("no spend limit coin", with_periodic(basic_bytes=basic(spend_limit=[])), "coins"),
        refused(
            "two spend limit coins",
            with_periodic(basic_bytes=basic(spend_limit=[coin(amount=SPEND_LIMIT), coin("uother", SPEND_LIMIT)])),
            "coins",
        ),
        refused("no period limit coin", with_periodic(period_spend_limit=[]), "coins"),
        refused(
            "two period limit coins",
            with_periodic(period_spend_limit=[coin(amount=PERIOD_LIMIT), coin("uother", PERIOD_LIMIT)]),
            "coins",
        ),
        refused("limits in different denoms", with_periodic(period_spend_limit=[coin("uother", PERIOD_LIMIT)]), "denom_mismatch"),
        *[
            refused(f"spend limit amount {text!r}", with_periodic(basic_bytes=spend(text)), "amount")
            for text in ["", "-1", "+1", "01", "1.0", "1e3", " 1", "1 ", str(U128_MAX + 1)]
        ],
        *[
            refused(f"period limit amount {text!r}", with_periodic(period_spend_limit=period_coin(text)), "amount")
            for text in ["-1", "00", str(U128_MAX + 1)]
        ],
        refused("spend limit of 0", with_periodic(basic_bytes=spend(0)), "amount"),
        refused("period limit of 0", with_periodic(period_spend_limit=period_coin(0)), "amount"),
        refused("period with 1 nanosecond", with_periodic(period=duration(nanos=1)), "period_nanos"),
        refused("period with -1 nanosecond", with_periodic(period=duration(nanos=-1)), "period_nanos"),
        refused("no period", with_periodic(period=False), "period_range"),
        refused("period of 0 seconds", with_periodic(period=b""), "period_range"),
        refused("period of -1 second", with_periodic(period=duration(-1)), "period_range"),
        refused("period one second below the least", with_periodic(period=duration(LEAST_PERIOD_SECONDS - 1)), "period_range"),
        refused("period one second above the most", with_periodic(period=duration(MOST_PERIOD_SECONDS + 1)), "period_range"),
        refused("spend limit below the period limit", with_periodic(basic_bytes=spend(PERIOD_LIMIT - 1)), "spend_below_period"),
        *[
            refused(
                f"denom {denom!r}",
                with_periodic(
                    basic_bytes=basic(spend_limit=[coin(denom, SPEND_LIMIT)]),
                    period_spend_limit=[coin(denom, PERIOD_LIMIT)],
                ),
                "denom",
            )
            for denom in ["", "ab", "1akt", "/akt", "a" * 129, "u akt", "uakt+", "uąkt"]
        ],
    ]


def refused_allowances():
    return [
        refused_allowance("an empty denom", "denom", denom=""),
        refused_allowance("a denom of two signs", "denom", denom="ab"),
        refused_allowance("a denom of 129 signs", "denom", denom="a" * 129),
        refused_allowance("a denom starting with a digit", "denom", denom="1akt"),
        refused_allowance("a spend limit of 0", "amount", spend_limit=0),
        refused_allowance("a period limit of 0", "amount", period_limit=0),
        refused_allowance("a period of 0 seconds", "period_range", period_seconds=0),
        refused_allowance("a period one second below the least", "period_range", period_seconds=LEAST_PERIOD_SECONDS - 1),
        refused_allowance("a period one second above the most", "period_range", period_seconds=MOST_PERIOD_SECONDS + 1),
        refused_allowance("the largest u64 period", "period_range", period_seconds=(1 << 64) - 1),
        refused_allowance("a spend limit below the period limit", "spend_below_period", spend_limit=PERIOD_LIMIT - 1),
    ]


def vectors():
    return {
        "messages": MESSAGES,
        "least_period_seconds": LEAST_PERIOD_SECONDS,
        "most_period_seconds": MOST_PERIOD_SECONDS,
        "valid": valid_cases(),
        "refused": refused_cases(),
        "refused_allowances": refused_allowances(),
        "grant": {
            "granter": GRANTER,
            "grantee": GRANTEE,
            "allowance": fields(),
            "message": any_(MSG_GRANT_ALLOWANCE, string(1, GRANTER) + string(2, GRANTEE) + ldelim(3, shape(DENOM, SPEND_LIMIT, PERIOD_SECONDS, PERIOD_LIMIT))).hex(),
        },
        "revoke": {
            "granter": GRANTER,
            "grantee": GRANTEE,
            "message": any_(MSG_REVOKE_ALLOWANCE, string(1, GRANTER) + string(2, GRANTEE)).hex(),
        },
    }


def main():
    path = pathlib.Path(__file__).resolve().parent.parent / "grant" / "vectors.json"
    text = json.dumps(vectors(), indent=2) + "\n"
    if sys.argv[1:] == ["--check"]:
        if not path.exists() or path.read_text() != text:
            sys.exit(f"{path} differs from the generator; run python3 -B testdata/gen/grant.py")
        return
    if sys.argv[1:]:
        sys.exit("usage: grant.py [--check]")
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)


if __name__ == "__main__":
    main()
