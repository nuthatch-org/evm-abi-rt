#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Builds an oracle request frame from a Solidity type list and ABI-encoded hex data.

    tools/make_frame.py "(uint256,address[],(bool,string))" 000000...      # hex frame on stdout
    tools/make_frame.py --lenient "(uint8)" 00..01                          # lenient mode
    tools/make_frame.py --raw "(uint8)" 00..01 | evm_abi_oracle             # binary frame
    tools/make_frame.py --event "address indexed,address indexed,uint256" \\
        --topics 0xSIG,0xFROM,0xTO DATA                                     # an event log

The type list is a Solidity tuple type: uintN, intN, address, bool, bytes, string, function,
bytesN, T[], T[k], and (T1,...,Tn). DATA is hex, with or without 0x, or `-` to read it from
standard input. For an event, the list is the event's parameters in declaration order, each with
an optional `indexed`; `--anonymous` omits the signature topic. It needs only the standard
library. The frame format is in README.md.
"""

from __future__ import annotations

import re
import sys

SCALARS = {"address": b"\x03", "bool": b"\x04", "bytes": b"\x06", "string": b"\x07", "function": b"\x08"}


def parse_type(s: str, i: int = 0) -> tuple[bytes, int]:
    """Parses one type from s[i:], returning its descriptor and where it ended."""
    if s[i] == "(":
        i += 1
        fields = []
        if s[i] == ")":
            raise ValueError("an empty tuple has no descriptor below the top level")
        while True:
            d, i = parse_type(s, i)
            fields.append(d)
            if s[i] == ",":
                i += 1
                continue
            if s[i] == ")":
                i += 1
                break
            raise ValueError(f"expected , or ) at {i}")
        base = bytes([0x12, len(fields)]) + b"".join(fields)
    else:
        m = re.compile(r"[a-z]+[0-9]*").match(s, i)
        if not m:
            raise ValueError(f"bad type at {i}")
        name, i = m.group(0), m.end()
        if name in SCALARS:
            base = SCALARS[name]
        elif (m2 := re.fullmatch(r"(uint|int)([0-9]+)", name)):
            bits = int(m2.group(2))
            if bits % 8 or not 8 <= bits <= 256:
                raise ValueError(f"bad width {name}")
            base = bytes([1 if m2.group(1) == "uint" else 2, bits // 8])
        elif (m2 := re.fullmatch(r"bytes([0-9]+)", name)):
            n = int(m2.group(1))
            if not 1 <= n <= 32:
                raise ValueError(f"bad width {name}")
            base = bytes([5, n])
        else:
            raise ValueError(f"unknown type {name}")
    while i < len(s) and s[i] == "[":
        j = s.index("]", i)
        k = s[i + 1:j]
        base = b"\x10" + base if k == "" else b"\x11" + int(k).to_bytes(2, "big") + base
        i = j + 1
    return base, i


def type_list(s: str) -> bytes:
    s = "".join(s.split())
    if s == "()":
        return b"\x12\x00"
    d, i = parse_type(s)
    if i != len(s):
        raise ValueError(f"trailing text at {i}")
    if d[0] != 0x12:
        raise ValueError("a parameter list must be a tuple, such as (uint256,address)")
    return d


def event_descriptor(s: str, anonymous: bool) -> bytes:
    # Tuple types contain commas, so split at depth zero instead.
    params, depth, cur = [], 0, ""
    for ch in s:
        if ch == "," and depth == 0:
            params.append(cur.strip())
            cur = ""
            continue
        depth += (ch == "(") - (ch == ")")
        cur += ch
    if cur.strip():
        params.append(cur.strip())
    out = bytes([1 if anonymous else 0, len(params)])
    for p in params:
        indexed = p.endswith(" indexed")
        if indexed:
            p = p[: -len(" indexed")].strip()
        d, i = parse_type(p)
        if i != len(p):
            raise ValueError(f"trailing text in {p}")
        out += bytes([1 if indexed else 0]) + d
    return out


def hex_bytes(s: str) -> bytes:
    s = s.strip()
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def main(argv: list[str]) -> int:
    strict, raw, event, anonymous, topics = True, False, False, False, []
    pos = []
    it = iter(argv)
    for a in it:
        if a == "--lenient":
            strict = False
        elif a == "--raw":
            raw = True
        elif a == "--event":
            event = True
        elif a == "--anonymous":
            anonymous = True
        elif a == "--topics":
            topics = [hex_bytes(t) for t in next(it).split(",") if t]
        else:
            pos.append(a)
    if len(pos) != 2 or any(len(t) != 32 for t in topics):
        print(__doc__)
        return 2
    data = hex_bytes(sys.stdin.read() if pos[1] == "-" else pos[1])
    desc = event_descriptor(pos[0], anonymous) if event else type_list(pos[0])
    head = b"EABI" + bytes([1, 2 if event else 1, 1 if strict else 0, 0]) + len(desc).to_bytes(2, "big") + desc
    if event:
        if len(topics) > 4:
            raise ValueError("at most four topics")
        head += bytes([len(topics)]) + b"".join(topics)
    frame = head + len(data).to_bytes(4, "big") + data
    if raw:
        sys.stdout.buffer.write(frame)
    else:
        print(frame.hex())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
