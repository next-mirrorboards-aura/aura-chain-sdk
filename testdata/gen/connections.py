"""Vectors of the list of the connections of a service (FW-182): testdata/cell/connections.json.

An implementation independent of the Go code (aura/cell/connections) and the Rust code
(cell::connections) in this repository, from the Python standard library. Run from the repository
root:

    python3 -B testdata/gen/connections.py           # writes the vectors
    python3 -B testdata/gen/connections.py --check   # fails when the file differs
"""

import json
import pathlib
import sys

PATH = pathlib.Path("testdata/cell/connections.json")

GET = "/aura.xs3.v1.Bucket/GetObject"
PUT = "/aura.xs3.v1.Bucket/PutObject"


def connection(**changes):
    made = {"methods": [GET], "name": "data", "resource": 17, "service": 12, "target": "mania/xs3"}
    made.update(changes)
    return {name: value for name, value in sorted(made.items()) if value is not None}


def form(connections):
    return json.dumps(connections, separators=(",", ":"), ensure_ascii=False)


def padded(size):
    """A list of exactly size bytes, within every other limit."""
    connections = [
        connection(name=f"c{index:02}", methods=[f"/p.S/M{number:03}" + "x" * 230 for number in range(8)])
        for index in range(9)
    ]
    most = len(form(connections))
    assert most >= size
    while len(form(connections)) > size:
        over = len(form(connections)) - size
        methods = connections[-1]["methods"]
        kept = max(len("/p.S/M000"), len(methods[-1]) - over)
        if kept == len(methods[-1]):
            methods.pop()
        else:
            methods[-1] = methods[-1][:kept]
    return form(connections)


ACCEPTED = {
    "no connection": form([]),
    "a resource": form([connection()]),
    "a whole service of a top-level identity": form([connection(resource=None, target="xs3")]),
    "two connections to one service": form([connection(), connection(name="logs", methods=[GET, PUT], resource=18)]),
    "the largest numbers": form([connection(resource=2**64 - 1, service=2**64 - 1)]),
    "the longest name": form([connection(name="a" * 32)]),
    "32 connections": form([connection(name=f"c{index:02}") for index in range(32)]),
    "64 methods": form([connection(methods=[f"/p.S/M{index:02}" for index in range(64)])]),
    "the longest method": form([connection(methods=["/p.S/" + "M" * 251])]),
    "the most bytes": padded(16 * 1024),
}

ONE = form([connection()])

REFUSED = {
    "nothing": "",
    "null": "null",
    "an object": "{}",
    "more after the list": ONE + "[]",
    "a space": ONE.replace(",", ", ", 1),
    "a new line at the end": ONE + "\n",
    "fields in another order": '[{"name":"data","methods":["%s"],"service":12,"target":"mania/xs3"}]' % GET,
    "a field twice": ONE.replace('"service":12', '"service":12,"service":12'),
    "an unknown field": ONE.replace('"service":12', '"service":12,"size":1'),
    "a field with a capital letter": ONE.replace('"service"', '"Service"'),
    "no methods field": '[{"name":"data","service":12,"target":"mania/xs3"}]',
    "no service": '[{"methods":["%s"],"name":"data","target":"mania/xs3"}]' % GET,
    "no target": '[{"methods":["%s"],"name":"data","service":12}]' % GET,
    "a null resource": ONE.replace('"resource":17', '"resource":null'),
    "an escaped letter": ONE.replace('"data"', '"d\\u0061ta"'),
    "a number as a text": ONE.replace(":12", ':"12"'),
    "a number with a fraction": ONE.replace(":12", ":12.0"),
    "a number with an exponent": ONE.replace(":12", ":12e0"),
    "a negative number": ONE.replace(":12", ":-12"),
    "a number over 64 bits": ONE.replace(":12", ":18446744073709551616"),
    "service zero": form([connection(service=0)]),
    "resource zero": form([connection(resource=0)]),
    "an empty name": form([connection(name="")]),
    "a name with a capital letter": form([connection(name="Data")]),
    "a name that starts with a digit": form([connection(name="1data")]),
    "a name with two hyphens": form([connection(name="da--ta")]),
    "a name of 33 bytes": form([connection(name="a" * 33)]),
    "a name with a new line": form([connection(name="data\n")]),
    "a short target": form([connection(target="xs")]),
    "a target of three parts": form([connection(target="mania/xs3/more")]),
    "a target without a label": form([connection(target="mania/")]),
    "no method": form([connection(methods=[])]),
    "65 methods": form([connection(methods=[f"/p.S/M{index:02}" for index in range(65)])]),
    "methods out of order": form([connection(methods=[PUT, GET])]),
    "a method twice": form([connection(methods=[GET, GET])]),
    "a method without a slash": form([connection(methods=["aura.xs3.v1.Bucket/GetObject"])]),
    "a method of a service without a package": form([connection(methods=["/Bucket/GetObject"])]),
    "a method with three parts": form([connection(methods=[GET + "/more"])]),
    "a method with a query": form([connection(methods=[GET + "?x=1"])]),
    "a method with an empty label": form([connection(methods=["/aura..Bucket/GetObject"])]),
    "a method outside ASCII": form([connection(methods=["/aura.xs3.v1.Bucket/Żądaj"])]),
    "a method with a new line": form([connection(methods=[GET + "\n"])]),
    "a method of 257 bytes": form([connection(methods=["/p.S/" + "M" * 252])]),
    "names out of order": form([connection(name="logs"), connection()]),
    "a name twice": form([connection(), connection(resource=18)]),
    "33 connections": form([connection(name=f"c{index:02}") for index in range(33)]),
    "a byte over the most": padded(16 * 1024 + 1),
}


def main():
    vectors = {
        "accepted": [
            {"name": name, "list": text, "services": sorted({one["service"] for one in json.loads(text)})}
            for name, text in ACCEPTED.items()
        ],
        "refused": [{"name": name, "list": text} for name, text in REFUSED.items()],
    }
    text = json.dumps(vectors, indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv[1:]:
        if PATH.read_text() != text:
            sys.exit(f"{PATH} differs from its generator")
        return
    PATH.write_text(text)


main()
