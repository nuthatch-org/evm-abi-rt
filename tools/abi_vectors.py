#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Generates and checks evm-abi-rt's golden vectors.

Each vector is a request frame for the oracle and the exact line and exit status that the oracle
must produce. This file holds three independent pieces:

- an ABI *encoder* and *renderer*, which build each well-formed payload from typed values and
  write the expected text from those same values, so the expectation never comes from a decoder;
- a *model* of the Rattle decoder, ported line by line from src/*.rt, which must agree with
  every expectation, including the error code and offset of every adversarial input;
- Keccak-256, for the real event signature hashes in topic 0 and for hashed indexed parameters.

    python3 tools/abi_vectors.py write   # regenerate vectors/
    python3 tools/abi_vectors.py check   # check vectors/ against this file and the model

It needs only the Python standard library.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

from amplify import nested_frame

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "vectors"

# --------------------------------------------------------------------------------------------
# Keccak-256 (the original Keccak padding that Ethereum uses, not NIST SHA3-256).

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
_MASK = (1 << 64) - 1


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK if n else x


def _keccak_f(a: list[list[int]]) -> None:
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x][y] ^= d[x]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
        a[0][0] ^= rc


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data) + b"\x01"
    while len(padded) % rate:
        padded.append(0)
    padded[-1] |= 0x80
    state = [[0] * 5 for _ in range(5)]
    for start in range(0, len(padded), rate):
        block = padded[start:start + rate]
        for i in range(rate // 8):
            state[i % 5][i // 5] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        _keccak_f(state)
    out = b"".join(state[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return out


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
assert (
    keccak256(b"Transfer(address,address,uint256)").hex()
    == "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
)

# --------------------------------------------------------------------------------------------
# Types, descriptors, encoding and canonical text.

T = tuple  # A type is a tuple whose first item is its kind.


def uint(bits: int) -> T:
    return ("uint", bits)


def int_(bits: int) -> T:
    return ("int", bits)


ADDRESS: T = ("address",)
BOOL: T = ("bool",)
BYTES: T = ("bytes",)
STRING: T = ("string",)
FUNCTION: T = ("function",)


def fbytes(n: int) -> T:
    return ("fbytes", n)


def array(elem: T) -> T:
    return ("array", elem)


def farray(elem: T, k: int) -> T:
    return ("farray", elem, k)


def tup(*fields: T) -> T:
    return ("tuple", list(fields))


def descriptor(t: T) -> bytes:
    kind = t[0]
    if kind == "uint":
        return bytes([0x01, t[1] // 8])
    if kind == "int":
        return bytes([0x02, t[1] // 8])
    if kind == "address":
        return b"\x03"
    if kind == "bool":
        return b"\x04"
    if kind == "fbytes":
        return bytes([0x05, t[1]])
    if kind == "bytes":
        return b"\x06"
    if kind == "string":
        return b"\x07"
    if kind == "function":
        return b"\x08"
    if kind == "array":
        return b"\x10" + descriptor(t[1])
    if kind == "farray":
        return b"\x11" + t[2].to_bytes(2, "big") + descriptor(t[1])
    if kind == "tuple":
        return bytes([0x12, len(t[1])]) + b"".join(descriptor(f) for f in t[1])
    raise ValueError(t)


def is_dynamic(t: T) -> bool:
    kind = t[0]
    if kind in ("bytes", "string", "array"):
        return True
    if kind == "farray":
        return is_dynamic(t[1])
    if kind == "tuple":
        return any(is_dynamic(f) for f in t[1])
    return False


def head_size(t: T) -> int:
    if is_dynamic(t):
        return 32
    if t[0] == "farray":
        return t[2] * head_size(t[1])
    if t[0] == "tuple":
        return sum(head_size(f) for f in t[1])
    return 32


def word(n: int) -> bytes:
    return (n % (1 << 256)).to_bytes(32, "big")


def pad_right(b: bytes) -> bytes:
    return b + b"\x00" * ((32 - len(b) % 32) % 32)


def encode_seq(types: list[T], values: list) -> bytes:
    heads, tails = [], []
    offset = sum(head_size(t) for t in types)
    for t, v in zip(types, values):
        if is_dynamic(t):
            heads.append(word(offset))
            tail = encode(t, v)
            tails.append(tail)
            offset += len(tail)
        else:
            heads.append(encode(t, v))
    return b"".join(heads) + b"".join(tails)


def encode(t: T, v) -> bytes:
    kind = t[0]
    if kind in ("uint", "int"):
        return word(v)
    if kind == "address":
        return b"\x00" * 12 + bytes.fromhex(v[2:])
    if kind == "bool":
        return word(1 if v else 0)
    if kind == "fbytes":
        return v.ljust(32, b"\x00")
    if kind == "function":
        return v.ljust(32, b"\x00")
    if kind == "bytes":
        return word(len(v)) + pad_right(v)
    if kind == "string":
        raw = v.encode()
        return word(len(raw)) + pad_right(raw)
    if kind == "array":
        return word(len(v)) + encode_seq([t[1]] * len(v), v)
    if kind == "farray":
        return encode_seq([t[1]] * t[2], v)
    if kind == "tuple":
        return encode_seq(t[1], v)
    raise ValueError(t)


def quantity(n: int) -> str:
    return "0x" + format(n, "x")


def render(t: T, v) -> str:
    kind = t[0]
    if kind == "uint":
        return f"u{t[1]}:{quantity(v)}"
    if kind == "int":
        return f"i{t[1]}:-{quantity(-v)}" if v < 0 else f"i{t[1]}:{quantity(v)}"
    if kind == "address":
        return "address:0x" + v[2:].lower()
    if kind == "bool":
        return "bool:true" if v else "bool:false"
    if kind == "fbytes":
        return f"bytes{t[1]}:0x" + v.hex()
    if kind == "function":
        return "function:0x" + v.hex()
    if kind == "bytes":
        return "bytes:0x" + v.hex()
    if kind == "string":
        return "string:0x" + v.encode().hex()
    if kind == "array":
        return "[" + ",".join(render(t[1], x) for x in v) + "]"
    if kind == "farray":
        return "[" + ",".join(render(t[1], x) for x in v) + "]"
    if kind == "tuple":
        return "(" + ",".join(render(f, x) for f, x in zip(t[1], v)) + ")"
    raise ValueError(t)


def signature(t: T) -> str:
    kind = t[0]
    if kind in ("uint", "int"):
        return f"{kind}{t[1]}"
    if kind == "fbytes":
        return f"bytes{t[1]}"
    if kind in ("address", "bool", "bytes", "string", "function"):
        return kind
    if kind == "array":
        return signature(t[1]) + "[]"
    if kind == "farray":
        return signature(t[1]) + f"[{t[2]}]"
    return "(" + ",".join(signature(f) for f in t[1]) + ")"


def is_value_type(t: T) -> bool:
    return t[0] in ("uint", "int", "address", "bool", "fbytes", "function")


# --------------------------------------------------------------------------------------------
# Frames.

FLAG_STRICT = 1


def params_frame(ty: bytes, data: bytes, strict: bool = True) -> bytes:
    return (
        b"EABI" + bytes([1, 1, FLAG_STRICT if strict else 0, 0])
        + len(ty).to_bytes(2, "big") + ty + len(data).to_bytes(4, "big") + data
    )


def event_frame(desc: bytes, topics: list[bytes], data: bytes, strict: bool = True) -> bytes:
    return (
        b"EABI" + bytes([1, 2, FLAG_STRICT if strict else 0, 0])
        + len(desc).to_bytes(2, "big") + desc + bytes([len(topics)]) + b"".join(topics)
        + len(data).to_bytes(4, "big") + data
    )


@dataclass
class Param:
    name: str
    type: T
    indexed: bool


def event_descriptor(params: list[Param], anonymous: bool = False) -> bytes:
    out = bytes([1 if anonymous else 0, len(params)])
    for p in params:
        out += bytes([1 if p.indexed else 0]) + descriptor(p.type)
    return out


def event_log(name: str, params: list[Param], values: list) -> tuple[list[bytes], bytes, str]:
    """Encodes a non-anonymous event the way Solidity emits it, and its expected text."""
    sig = keccak256(f"{name}({','.join(signature(p.type) for p in params)})".encode())
    topics, body_types, body_values, parts = [sig], [], [], []
    for p, v in zip(params, values):
        if p.indexed:
            if is_value_type(p.type):
                topics.append(encode(p.type, v))
                parts.append(render(p.type, v))
            else:
                # Solidity hashes an indexed string or bytes' contents, unpadded. (Arrays and
                # tuples hash their in-place encoding; no vector here needs that.)
                raw = v.encode() if p.type[0] == "string" else v
                topic = keccak256(raw)
                topics.append(topic)
                parts.append("topic:0x" + topic.hex())
        else:
            body_types.append(p.type)
            body_values.append(v)
            parts.append(render(p.type, v))
    data = encode_seq(body_types, body_values)
    return topics, data, f"sig:0x{sig.hex()} (" + ",".join(parts) + ")"


# --------------------------------------------------------------------------------------------
# The model: src/*.rt and oracle/src/main.rt, ported line by line.

CODES = {
    "frame": 1, "type": 2, "truncated_head": 3, "truncated_tail": 4, "offset_overflow": 5,
    "offset_out_of_bounds": 6, "misaligned_offset": 7, "length_overflow": 8,
    "length_out_of_bounds": 9, "invalid_bool": 10, "dirty_padding": 11, "invalid_utf8": 12,
    "depth_exceeded": 13, "topic_count": 14, "budget_exceeded": 15,
}
MAX_DEPTH = 32
HEAD_CAP = 1 << 40
MAX_FRAME = 1 << 24
U64_MAX = (1 << 64) - 1


class Refused(Exception):
    def __init__(self, code: str, at: int):
        super().__init__(code, at)
        self.code, self.at = code, at

    def line(self) -> str:
        return f"err {CODES[self.code]} {self.code} @{self.at}"


class Sink:
    def __init__(self, budget: int):
        self.out: list[str] = []
        self.budget = budget

    def charge(self, units: int, at: int) -> None:
        if units > self.budget:
            raise Refused("budget_exceeded", at)
        self.budget -= units

    def text(self, s: str) -> None:
        self.out.append(s)

    def hex(self, b: bytes) -> None:
        self.out.append(b.hex())

    def quantity(self, b: bytes) -> None:
        self.out.append(quantity(int.from_bytes(b, "big")))


def budget_for(size: int) -> int:
    if size > (U64_MAX - 1024) // 4:
        return U64_MAX
    return size * 4 + 1024


def load(data: bytes, pos: int, code: str) -> bytes:
    if pos > len(data) or len(data) - pos < 32:
        raise Refused(code, pos)
    return data[pos:pos + 32]


def zeros(w: bytes, start: int, end: int) -> bool:
    return all(b == 0 for b in w[start:end])


def ones(w: bytes, start: int, end: int) -> bool:
    return all(b == 0xFF for b in w[start:end])


def low64(w: bytes) -> int | None:
    if not zeros(w, 0, 24):
        return None
    return int.from_bytes(w[24:], "big")


def m_offset(w: bytes, pos: int, strict: bool) -> int:
    value = low64(w)
    if value is None:
        raise Refused("offset_overflow", pos)
    if strict and value % 32 != 0:
        raise Refused("misaligned_offset", pos)
    return value


def m_prefix(w: bytes, pos: int) -> int:
    value = low64(w)
    if value is None:
        raise Refused("length_overflow", pos)
    return value


def tag(ty: bytes, at: int) -> int:
    if at >= len(ty):
        raise Refused("type", at)
    return ty[at]


@dataclass
class Shape:
    end: int
    dynamic: bool
    head: int


def times_heads(a: int, count: int) -> int:
    return min(a * count, HEAD_CAP)


def fixed_count(ty: bytes, at: int) -> int:
    if at >= len(ty) or len(ty) - at < 3:
        raise Refused("type", at)
    count = ty[at + 1] * 256 + ty[at + 2]
    if count == 0:
        raise Refused("type", at + 1)
    return count


def width(ty: bytes, at: int) -> int:
    if at >= len(ty) or len(ty) - at < 2:
        raise Refused("type", at)
    n = ty[at + 1]
    if n == 0 or n > 32:
        raise Refused("type", at + 1)
    return n


def shape(ty: bytes, at: int, fuel: int) -> Shape:
    if fuel == 0:
        raise Refused("depth_exceeded", at)
    kind = tag(ty, at)
    if kind in (0x01, 0x02, 0x05):
        w = tag(ty, at + 1)
        if w == 0 or w > 32:
            raise Refused("type", at + 1)
        return Shape(at + 2, False, 32)
    if kind in (0x03, 0x04, 0x08):
        return Shape(at + 1, False, 32)
    if kind in (0x06, 0x07):
        return Shape(at + 1, True, 32)
    if kind == 0x10:
        element = shape(ty, at + 1, fuel - 1)
        return Shape(element.end, True, 32)
    if kind == 0x11:
        count = fixed_count(ty, at)
        element = shape(ty, at + 3, fuel - 1)
        if element.dynamic:
            return Shape(element.end, True, 32)
        return Shape(element.end, False, times_heads(element.head, count))
    if kind == 0x12:
        count = tag(ty, at + 1)
        if count == 0:
            raise Refused("type", at + 1)
        field, dynamic, head = at + 2, False, 0
        for _ in range(count):
            inner = shape(ty, field, fuel - 1)
            dynamic = dynamic or inner.dynamic
            head = min(head + inner.head, HEAD_CAP)
            field = inner.end
        return Shape(field, True, 32) if dynamic else Shape(field, False, head)
    raise Refused("type", at)


def utf8_valid(b: bytes) -> bool:
    try:
        b.decode("utf-8", errors="strict")
        return True
    except UnicodeDecodeError:
        return False


def value(sink: Sink, data: bytes, pos: int, ty: bytes, at: int, strict: bool, fuel: int) -> int:
    if fuel == 0:
        raise Refused("depth_exceeded", at)
    kind = tag(ty, at)
    if kind in (0x06, 0x07):
        bytes_value(sink, data, pos, kind == 0x07, strict)
        return at + 1
    if kind == 0x10:
        w = load(data, pos, "truncated_tail")
        count = m_prefix(w, pos)
        element = shape(ty, at + 1, fuel - 1)
        sink.charge(1, pos)
        sink.text("[")
        same(sink, data, pos + 32, count, "length_out_of_bounds", ty, at + 1, element, strict, fuel - 1)
        sink.text("]")
        return element.end
    if kind == 0x11:
        count = fixed_count(ty, at)
        element = shape(ty, at + 3, fuel - 1)
        sink.charge(1, pos)
        sink.text("[")
        same(sink, data, pos, count, "truncated_head", ty, at + 3, element, strict, fuel - 1)
        sink.text("]")
        return element.end
    if kind == 0x12:
        sink.charge(1, pos)
        sink.text("(")
        end = fields(sink, data, pos, ty, at, strict, fuel - 1)
        sink.text(")")
        return end
    return scalar(sink, data, pos, ty, at, kind, strict)


def same(sink, data, base, count, too_long, ty, at, form: Shape, strict, fuel) -> None:
    room = len(data) - base
    if count > room // form.head:
        raise Refused(too_long, base)
    head = base
    for index in range(count):
        if index > 0:
            sink.text(",")
        element(sink, data, base, head, ty, at, form, strict, fuel)
        head += form.head


def fields(sink, data, base, ty, at, strict, fuel) -> int:
    count = tag(ty, at + 1)
    if count == 0:
        raise Refused("type", at + 1)
    field, head = at + 2, base
    for seen in range(count):
        if seen > 0:
            sink.text(",")
        form = shape(ty, field, fuel)
        element(sink, data, base, head, ty, field, form, strict, fuel)
        head += form.head
        field = form.end
    return field


def element(sink, data, base, head, ty, at, form: Shape, strict, fuel) -> None:
    if form.head > len(data) - head:
        raise Refused("truncated_head", head)
    if not form.dynamic:
        value(sink, data, head, ty, at, strict, fuel)
        return
    w = load(data, head, "truncated_head")
    distance = m_offset(w, head, strict)
    if distance > len(data) - base:
        raise Refused("offset_out_of_bounds", head)
    value(sink, data, base + distance, ty, at, strict, fuel)


def bytes_value(sink, data, pos, text, strict) -> None:
    w = load(data, pos, "truncated_tail")
    size = m_prefix(w, pos)
    start = pos + 32
    if size > len(data) - start:
        raise Refused("length_out_of_bounds", pos)
    end = start + size
    if strict:
        pad = (32 - size % 32) % 32
        if pad > len(data) - end:
            raise Refused("truncated_tail", end)
        if not zeros(data, end, end + pad):
            raise Refused("dirty_padding", end)
    contents = data[start:end]
    if text and not utf8_valid(contents):
        raise Refused("invalid_utf8", start)
    sink.charge(size + 1, pos)
    sink.text("string:0x" if text else "bytes:0x")
    sink.hex(contents)


def scalar(sink, data, pos, ty, at, kind, strict) -> int:
    w = load(data, pos, "truncated_head")
    if kind == 0x04:
        if not zeros(w, 0, 31) or w[31] > 1:
            raise Refused("invalid_bool", pos)
        sink.charge(1, pos)
        sink.text("bool:true" if w[31] == 1 else "bool:false")
        return at + 1
    if kind == 0x03:
        if strict and not zeros(w, 0, 12):
            raise Refused("dirty_padding", pos)
        sink.charge(1, pos)
        sink.text("address:0x")
        sink.hex(w[12:])
        return at + 1
    if kind == 0x08:
        if strict and not zeros(w, 24, 32):
            raise Refused("dirty_padding", pos)
        sink.charge(1, pos)
        sink.text("function:0x")
        sink.hex(w[:24])
        return at + 1
    n = width(ty, at)
    if kind == 0x05:
        if strict and not zeros(w, n, 32):
            raise Refused("dirty_padding", pos)
        sink.charge(1, pos)
        sink.text(f"bytes{n}:0x")
        sink.hex(w[:n])
        return at + 2
    if kind == 0x01:
        if strict and not zeros(w, 0, 32 - n):
            raise Refused("dirty_padding", pos)
        sink.charge(1, pos)
        sink.text(f"u{8 * n}:")
        sink.quantity(w)
        return at + 2
    if kind == 0x02:
        if strict:
            filled = ones(w, 0, 32 - n) if w[32 - n] >= 0x80 else zeros(w, 0, 32 - n)
            if not filled:
                raise Refused("dirty_padding", pos)
        sink.charge(1, pos)
        sink.text(f"i{8 * n}:")
        if w[0] >= 0x80:
            sink.text("-")
            sink.quantity(((1 << 256) - int.from_bytes(w, "big")).to_bytes(32, "big"))
        else:
            sink.quantity(w)
        return at + 2
    raise Refused("type", at)


def decode_params(ty: bytes, data: bytes, strict: bool) -> str:
    sink = Sink(budget_for(len(data)))
    if tag(ty, 0) != 0x12:
        raise Refused("type", 0)
    if tag(ty, 1) == 0:
        if len(ty) != 2:
            raise Refused("type", 2)
        return "()"
    form = shape(ty, 0, MAX_DEPTH)
    if form.end != len(ty):
        raise Refused("type", form.end)
    value(sink, data, 0, ty, 0, strict, MAX_DEPTH)
    return "".join(sink.out)


def decode_event(desc: bytes, topics: bytes, data: bytes, strict: bool) -> str:
    sink = Sink(budget_for(len(data) + len(topics)))
    if len(topics) % 32 != 0 or len(topics) > 128:
        raise Refused("frame", 0)
    topic_count = len(topics) // 32
    anonymous = tag(desc, 0)
    if anonymous > 1:
        raise Refused("type", 0)
    count = tag(desc, 1)
    at, indexed = 2, 0
    for _ in range(count):
        flag = tag(desc, at)
        if flag > 1:
            raise Refused("type", at)
        form = shape(desc, at + 1, MAX_DEPTH)
        indexed += flag
        at = form.end
    if at != len(desc):
        raise Refused("type", at)
    if indexed > 4 or topic_count != indexed + (0 if anonymous else 1):
        raise Refused("topic_count", 0)
    topic = 0
    if anonymous:
        sink.text("anonymous (")
    else:
        sink.text("sig:0x")
        sink.hex(load(topics, 0, "topic_count"))
        sink.text(" (")
        topic = 32
    param, head = 2, 0
    for done in range(count):
        if done > 0:
            sink.text(",")
        flag = tag(desc, param)
        form = shape(desc, param + 1, MAX_DEPTH)
        kind = tag(desc, param + 1)
        if flag == 1:
            w = load(topics, topic, "topic_count")
            if kind in (0x01, 0x02, 0x03, 0x04, 0x05, 0x08):
                value(sink, w, 0, desc, param + 1, strict, MAX_DEPTH)
            else:
                sink.charge(1, topic)
                sink.text("topic:0x")
                sink.hex(w)
            topic += 32
        else:
            element(sink, data, 0, head, desc, param + 1, form, strict, MAX_DEPTH)
            head += form.head
        param = form.end
    sink.text(")")
    return "".join(sink.out)


class Cursor:
    def __init__(self, frame: bytes):
        self.frame, self.at = frame, 0

    def take(self, size: int) -> bytes:
        if self.at > len(self.frame) or size > len(self.frame) - self.at:
            raise Refused("frame", self.at)
        out = self.frame[self.at:self.at + size]
        self.at += size
        return out

    def byte(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def finish(self) -> None:
        if self.at != len(self.frame):
            raise Refused("frame", self.at)


def oracle(frame: bytes) -> tuple[str, int]:
    """What oracle/src/main.rt prints, without the newline, and its exit status."""
    if len(frame) > MAX_FRAME:
        return Refused("frame", MAX_FRAME).line(), 2
    try:
        c = Cursor(frame)
        if c.take(4) != b"EABI":
            raise Refused("frame", 0)
        if c.byte() != 1:
            raise Refused("frame", 4)
        kind = c.byte()
        flags = c.byte()
        if flags & ~FLAG_STRICT & 0xFF:
            raise Refused("frame", 6)
        strict = bool(flags & FLAG_STRICT)
        if c.byte() != 0:
            raise Refused("frame", 7)
        desc = c.take(c.u16())
        if kind == 1:
            data = c.take(c.u32())
            c.finish()
            return "ok " + decode_params(desc, data, strict), 0
        if kind == 2:
            topic_count = c.byte()
            if topic_count > 4:
                raise Refused("frame", c.at)
            topics = c.take(topic_count * 32)
            data = c.take(c.u32())
            c.finish()
            return "ok " + decode_event(desc, topics, data, strict), 0
        raise Refused("frame", 5)
    except Refused as refused:
        return refused.line(), 2 if refused.code == "frame" else 1


# --------------------------------------------------------------------------------------------
# The vectors.

@dataclass
class Vector:
    name: str
    about: str
    frame: bytes
    expected: str
    status: int
    recipe: str = ""

    def fixture(self) -> tuple[Path, str]:
        if self.recipe:
            return VECTORS / f"{self.name}.nested", self.recipe + "\n"
        return VECTORS / f"{self.name}.hex", self.frame.hex() + "\n"


def addr(s: str) -> str:
    return s.lower()


USDC = addr("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48")
VITALIK = addr("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045")
BINANCE_14 = addr("0x28C6c06298d514Db089934071355E5743bf21d60")
UNI_V2_ROUTER = addr("0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D")
UNI_V3_ROUTER = addr("0xE592427A0AEce92De3Edee1F18E0157C05861564")
ZERO = "0x" + "00" * 20
NFT_HOLDER = addr("0x5b3256965e7C3cF26E11FCAf296DfC8807C01073")


def ok_params(name: str, about: str, types: list[T], values: list, strict: bool = True) -> Vector:
    t = tup(*types)
    data = encode(t, values)
    return Vector(name, about, params_frame(descriptor(t), data, strict), "ok " + render(t, values), 0)


def ok_event(name: str, about: str, event: str, params: list[Param], values: list) -> Vector:
    topics, data, text = event_log(event, params, values)
    desc = event_descriptor(params)
    return Vector(name, about, event_frame(desc, topics, data), "ok " + text, 0)


def refused(name: str, about: str, frame: bytes, code: str) -> Vector:
    """An adversarial vector. The model gives the offset, and must agree on the code."""
    line, status = oracle(frame)
    assert line.startswith(f"err {CODES[code]} {code} @"), (name, line)
    return Vector(name, about, frame, line, status)


def vectors() -> list[Vector]:
    out: list[Vector] = []

    # --- Real-world event logs -------------------------------------------------------------
    transfer20 = [
        Param("from", ADDRESS, True), Param("to", ADDRESS, True), Param("value", uint(256), False),
    ]
    out.append(ok_event(
        "erc20_transfer", "ERC-20 Transfer(address indexed from, address indexed to, uint256 value): "
        "2,500 USDC (6 decimals) from an exchange hot wallet",
        "Transfer", transfer20, [BINANCE_14, VITALIK, 2_500_000_000]))
    out.append(ok_event(
        "erc20_mint", "ERC-20 Transfer from the zero address (a mint) of 2^256 - 1",
        "Transfer", transfer20, [ZERO, VITALIK, (1 << 256) - 1]))

    transfer721 = [
        Param("from", ADDRESS, True), Param("to", ADDRESS, True), Param("tokenId", uint(256), True),
    ]
    out.append(ok_event(
        "erc721_transfer", "ERC-721 Transfer(address indexed from, address indexed to, uint256 indexed "
        "tokenId): four topics and empty data",
        "Transfer", transfer721, [NFT_HOLDER, VITALIK, 8817]))

    swap2 = [
        Param("sender", ADDRESS, True), Param("amount0In", uint(256), False),
        Param("amount1In", uint(256), False), Param("amount0Out", uint(256), False),
        Param("amount1Out", uint(256), False), Param("to", ADDRESS, True),
    ]
    out.append(ok_event(
        "uniswap_v2_swap", "Uniswap V2 Swap(address indexed sender, uint amount0In, uint amount1In, uint "
        "amount0Out, uint amount1Out, address indexed to): 3,000 USDC in for 1 WETH out, with an "
        "indexed parameter after the data parameters",
        "Swap", swap2, [UNI_V2_ROUTER, 3_000_000_000, 0, 0, 10**18, VITALIK]))

    swap3 = [
        Param("sender", ADDRESS, True), Param("recipient", ADDRESS, True),
        Param("amount0", int_(256), False), Param("amount1", int_(256), False),
        Param("sqrtPriceX96", uint(160), False), Param("liquidity", uint(128), False),
        Param("tick", int_(24), False),
    ]
    out.append(ok_event(
        "uniswap_v3_swap", "Uniswap V3 Swap(address indexed sender, address indexed recipient, int256 "
        "amount0, int256 amount1, uint160 sqrtPriceX96, uint128 liquidity, int24 tick): the pool pays "
        "out USDC (negative amount0) and takes WETH, at a negative tick",
        "Swap", swap3, [
            UNI_V3_ROUTER, VITALIK, -2_998_765_432, 10**18,
            1_906_627_604_573_536_063_264_591_097_600_000, 23_000_000_000_000_000_000, -201_234,
        ]))
    out.append(ok_event(
        "uniswap_v3_swap_min", "Uniswap V3 Swap at the extremes: amount0 = -2^255, amount1 = 2^255 - 1, "
        "MIN_SQRT_RATIO and MIN_TICK",
        "Swap", swap3, [
            UNI_V3_ROUTER, VITALIK, -(1 << 255), (1 << 255) - 1, 4295128739, 1, -887272,
        ]))

    named = [Param("label", STRING, True), Param("owner", ADDRESS, True), Param("note", STRING, False)]
    out.append(ok_event(
        "indexed_string_hashed", "An indexed string is stored as the keccak-256 of its contents, and "
        "decodes as a topic hash; the non-indexed string decodes in full",
        "NameRegistered", named, ["vitalik", VITALIK, "gm ☀️"]))

    anon_desc = event_descriptor([Param("who", ADDRESS, True), Param("amount", uint(64), False)], True)
    out.append(Vector(
        "anonymous_event", "An anonymous event has no signature topic, so its indexed parameters start "
        "at topic 0",
        event_frame(anon_desc, [encode(ADDRESS, VITALIK)], encode(uint(64), 42)),
        f"ok anonymous ({render(ADDRESS, VITALIK)},{render(uint(64), 42)})", 0))

    # --- Dynamic bytes and strings ---------------------------------------------------------
    out.append(ok_params("string_empty", "An empty string: a length word of zero and no tail words",
                         [STRING], [""]))
    out.append(ok_params("bytes_empty", "Empty bytes", [BYTES], [b""]))
    out.append(ok_params("string_one_word", "A string of exactly 32 bytes: no padding",
                         [STRING], ["0123456789abcdef0123456789abcdef"]))
    out.append(ok_params("string_unaligned", "A 33-byte UTF-8 string that needs 31 bytes of padding",
                         [STRING], ["Ünïcødé ñame — 33 bytes ok"]))
    out.append(ok_params("bytes_multi_word", "Bytes over three words, not word-aligned (70 bytes)",
                         [BYTES], [bytes(range(70))]))
    out.append(ok_params("mixed_static_dynamic", "uint8, string, bool, bytes, address interleaved: "
                         "heads and tails in order", [uint(8), STRING, BOOL, BYTES, ADDRESS],
                         [255, "hello", True, b"\xde\xad\xbe\xef", USDC]))

    # --- Elementary types --------------------------------------------------------------------
    out.append(ok_params("elementary_widths", "Every width class: uint8, uint64, uint128, int8, "
                         "int64, int128, bytes1, bytes20, bytes32, function",
                         [uint(8), uint(64), uint(128), int_(8), int_(64), int_(128), fbytes(1),
                          fbytes(20), fbytes(32), FUNCTION],
                         [0, (1 << 64) - 1, 1 << 127, -128, -1, (1 << 127) - 1, b"\xff",
                          bytes.fromhex(USDC[2:]), keccak256(b"bytes32"),
                          bytes.fromhex(USDC[2:]) + bytes.fromhex("a9059cbb")]))

    # --- Arrays and tuples ---------------------------------------------------------------------
    out.append(ok_params("dynamic_array", "uint256[] of three elements", [array(uint(256))],
                         [[1, 2, 3]]))
    out.append(ok_params("empty_array", "An empty address[]", [array(ADDRESS)], [[]]))
    out.append(ok_params("string_array", "string[]: each element's offset is relative to the "
                         "array's contents", [array(STRING)], [["a", "", "multi word string that "
                                                              "spans two words"]]))
    out.append(ok_params("fixed_static_array", "uint16[3] is static and encoded in place",
                         [farray(uint(16), 3), BOOL], [[7, 8, 9], False]))
    out.append(ok_params("fixed_dynamic_array", "string[2] is dynamic: an offset, then a tuple of two",
                         [farray(STRING, 2)], [["x", "yz"]]))
    out.append(ok_params("nested_arrays", "uint8[][]: arrays of arrays", [array(array(uint(8)))],
                         [[[1], [], [2, 3]]]))
    order = tup(ADDRESS, uint(256), tup(BOOL, STRING), array(int_(32)))
    out.append(ok_params("nested_tuple", "A dynamic tuple (address, uint256, (bool, string), int32[]) "
                         "next to a static one", [order, tup(uint(8), fbytes(4))],
                         [[VITALIK, 10**18, [True, "nested"], [-1, 2, -3]], [9, b"\x12\x34\x56\x78"]]))
    out.append(ok_params("tuple_array", "(uint256,string)[]: Seaport-style arrays of dynamic structs",
                         [array(tup(uint(256), STRING))], [[[1, "one"], [2, "two"]]]))
    out.append(Vector("empty_params", "An empty parameter list decodes whatever the data",
                      params_frame(b"\x12\x00", b""), "ok ()", 0))

    # --- Lenient mode ------------------------------------------------------------------------
    dirty_address = b"\xff" * 12 + bytes.fromhex(VITALIK[2:])
    out.append(Vector("lenient_dirty_address", "Lenient mode keeps the low 20 bytes of an address "
                      "with dirty padding, as alloy does",
                      params_frame(descriptor(tup(ADDRESS)), dirty_address, strict=False),
                      f"ok ({render(ADDRESS, VITALIK)})", 0))

    # --- Adversarial inputs ------------------------------------------------------------------
    one_string = descriptor(tup(STRING))
    good = encode(tup(STRING), ["hello"])
    out.append(refused("truncated_head", "The data ends inside the first head word",
                       params_frame(descriptor(tup(uint(256))), b"\x00" * 31), "truncated_head"))
    out.append(refused("truncated_tail", "The offset is good, but the data ends before the length "
                       "word", params_frame(one_string, word(32)), "truncated_tail"))
    out.append(refused("truncated_contents", "The length word claims 5 bytes, but only 4 remain",
                       params_frame(one_string, word(32) + word(5) + b"hell"), "length_out_of_bounds"))
    out.append(refused("truncated_padding", "Strict mode: the contents are there but their padding "
                       "isn't", params_frame(one_string, word(32) + word(5) + b"hello"),
                       "truncated_tail"))
    out.append(refused("offset_u64_max", "An offset of 2^64 - 1, which a naive base + offset would "
                       "wrap", params_frame(one_string, word(U64_MAX) + good[32:], strict=False),
                       "offset_out_of_bounds"))
    out.append(refused("offset_huge", "An offset of 2^255, which doesn't fit in 64 bits",
                       params_frame(one_string, word(1 << 255) + good[32:]), "offset_overflow"))
    out.append(refused("offset_past_end", "An offset just past the end of the data",
                       params_frame(one_string, word(len(good) + 32) + good[32:]),
                       "offset_out_of_bounds"))
    out.append(refused("offset_misaligned", "Strict mode: an offset of 33",
                       params_frame(one_string, word(33) + good[32:] + b"\x00"), "misaligned_offset"))
    out.append(refused("length_huge", "A length word of 2^200",
                       params_frame(one_string, word(32) + word(1 << 200) + b"\x00" * 32),
                       "length_overflow"))
    out.append(refused("length_u64_max", "A length of 2^64 - 1, which a naive start + length would "
                       "wrap", params_frame(one_string, word(32) + word(U64_MAX) + b"\x00" * 32),
                       "length_out_of_bounds"))
    out.append(refused("array_length_excessive", "A uint256[] that claims 2^40 elements in 96 bytes: "
                       "refused before any element is read",
                       params_frame(descriptor(tup(array(uint(256)))), word(32) + word(1 << 40)
                                    + word(1)), "length_out_of_bounds"))
    out.append(refused("invalid_bool", "A bool word of 2",
                       params_frame(descriptor(tup(BOOL)), word(2)), "invalid_bool"))
    out.append(refused("invalid_bool_high_bits", "A bool word with a stray high bit",
                       params_frame(descriptor(tup(BOOL)), word(1 | (1 << 200))), "invalid_bool"))
    out.append(refused("dirty_address", "Strict mode: an address with non-zero padding",
                       params_frame(descriptor(tup(ADDRESS)), dirty_address), "dirty_padding"))
    out.append(refused("dirty_uint8", "Strict mode: a uint8 word of 256",
                       params_frame(descriptor(tup(uint(8))), word(256)), "dirty_padding"))
    out.append(refused("dirty_int8_sign", "Strict mode: an int8 of 0x80 without its sign extension",
                       params_frame(descriptor(tup(int_(8))), word(0x80)), "dirty_padding"))
    out.append(refused("dirty_bytes4", "Strict mode: a bytes4 with bytes after its fourth",
                       params_frame(descriptor(tup(fbytes(4))), b"\x01\x02\x03\x04\x05" + b"\x00" * 27),
                       "dirty_padding"))
    out.append(refused("dirty_string_padding", "Strict mode: a string whose padding isn't zero",
                       params_frame(one_string, good[:-1] + b"\x01"), "dirty_padding"))
    out.append(refused("invalid_utf8", "A string holding an overlong encoding of '/'",
                       params_frame(one_string, encode(tup(BYTES), [b"\xc0\xaf"])), "invalid_utf8"))
    out.append(refused("invalid_utf8_surrogate", "A string holding an encoded surrogate, U+D800",
                       params_frame(one_string, encode(tup(BYTES), [b"\xed\xa0\x80"])),
                       "invalid_utf8"))
    out.append(refused("invalid_utf8_cut", "A string that ends inside a three-byte character",
                       params_frame(one_string, encode(tup(BYTES), [b"ok\xe2\x82"])), "invalid_utf8"))

    # Cyclic and overlapping offsets. Offsets are relative to their sequence's base and the type
    # is finite, so a "cycle" can only re-read bytes; it can't make decoding loop.
    self_ref = word(0) + word(0)  # The array's offset points at itself: its length is 0.
    out.append(Vector("offset_self_reference", "A uint256[] whose offset points back at its own head "
                      "word, which then reads as a length of 0: decoding re-reads, never loops",
                      params_frame(descriptor(tup(array(uint(256)))), self_ref), "ok ([])", 0))
    overlap = word(64) + word(64) + word(3) + b"abc".ljust(32, b"\x00")
    out.append(Vector("offset_overlapping", "Two string parameters whose offsets share one tail",
                      params_frame(descriptor(tup(STRING, STRING)), overlap),
                      "ok (string:0x616263,string:0x616263)", 0))
    # A bomb: N elements of string[] that all point at one large string. Each element costs its
    # length, so the budget refuses it long before the output grows quadratically.
    n, size = 64, 2048
    bomb = word(32) + word(n) + b"".join(word(32 * n) for _ in range(n)) + word(size) + b"\x41" * size
    out.append(refused("offset_amplification", "64 string[] elements that all point at one 2 KiB "
                       "string: the work budget refuses the quadratic blow-up",
                       params_frame(descriptor(tup(array(STRING))), bomb), "budget_exceeded"))

    for depth, count in [(8, 4), (5, 8), (3, 1000)]:
        name = f"shared_tail_{depth}x{count}"
        frame = nested_frame(depth, count)
        line, status = oracle(frame)
        assert line.startswith("err 15 budget_exceeded @") and status == 1
        out.append(Vector(name, f"{depth} array levels of width {count} sharing child tails",
                          frame, line, status, f"{depth} {count}" if count == 1000 else ""))

    # Descriptors.
    deep = b"\x12\x01" * 40 + b"\x04"
    out.append(refused("type_too_deep", "A descriptor that nests 40 tuples deep",
                       params_frame(deep, word(1)), "depth_exceeded"))
    out.append(refused("type_bad_width", "uint264 does not exist",
                       params_frame(b"\x12\x01\x01\x21", word(1)), "type"))
    out.append(refused("type_trailing", "A descriptor with a byte after its tuple",
                       params_frame(b"\x12\x01\x04\x04", word(1)), "type"))
    out.append(refused("type_not_tuple", "A parameter list must be a tuple",
                       params_frame(b"\x04", word(1)), "type"))

    # Events.
    topics, data, _ = event_log("Transfer", transfer20, [BINANCE_14, VITALIK, 1])
    desc20 = event_descriptor(transfer20)
    out.append(refused("topic_count_short", "A Transfer log missing its `to` topic",
                       event_frame(desc20, topics[:2], data), "topic_count"))
    out.append(refused("event_data_truncated", "A Transfer log whose data is one byte short",
                       event_frame(desc20, topics, data[:-1]), "truncated_head"))
    out.append(refused("event_dirty_topic", "Strict mode: an indexed address topic with dirty padding",
                       event_frame(desc20, [topics[0], b"\x01" + topics[1][1:], topics[2]], data),
                       "dirty_padding"))

    # Frames.
    out.append(refused("frame_bad_magic", "A frame that doesn't start with EABI",
                       b"EAB!" + params_frame(b"\x12\x00", b"")[4:], "frame"))
    out.append(refused("frame_trailing", "A frame with a byte after its data",
                       params_frame(b"\x12\x00", b"") + b"\x00", "frame"))
    out.append(refused("frame_short", "A frame cut off inside its descriptor length",
                       b"EABI\x01\x01\x01\x00\x00", "frame"))
    return out


# --------------------------------------------------------------------------------------------

def write() -> None:
    VECTORS.mkdir(exist_ok=True)
    for old in VECTORS.glob("*.hex"):
        old.unlink()
    for old in VECTORS.glob("*.expected"):
        old.unlink()
    index = ["# Golden vectors", "", "Generated by `python3 tools/abi_vectors.py write`; checked by "
             "`tools/run_vectors.sh` against the oracle and by `python3 tools/abi_vectors.py check` "
             "against the model.", "", "| Vector | Status | What it covers |", "|---|---|---|"]
    for v in vectors():
        path, contents = v.fixture()
        path.write_text(contents)
        (VECTORS / f"{v.name}.expected").write_text(f"{v.expected}\n{v.status}\n")
        index.append(f"| `{v.name}` | {v.status} | {v.about} |")
    (VECTORS / "README.md").write_text("\n".join(index) + "\n")


def check() -> int:
    failures = 0
    names = set()
    for v in vectors():
        names.add(v.name)
        line, status = oracle(v.frame)
        if (line, status) != (v.expected, v.status):
            print(f"model disagrees on {v.name}:\n  want {v.expected} [{v.status}]\n  got  {line} [{status}]")
            failures += 1
        hex_path, contents = v.fixture()
        expected_path = VECTORS / f"{v.name}.expected"
        if not hex_path.exists() or hex_path.read_text() != contents:
            print(f"stale or missing {hex_path.name}")
            failures += 1
        if not expected_path.exists() or expected_path.read_text() != f"{v.expected}\n{v.status}\n":
            print(f"stale or missing {expected_path.name}")
            failures += 1
    for path in [*VECTORS.glob("*.hex"), *VECTORS.glob("*.nested")]:
        if path.stem not in names:
            print(f"unknown vector {path.name}")
            failures += 1
    print(f"{len(names)} vectors, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else "check"
    if command == "write":
        write()
        sys.exit(check())
    if command == "check":
        sys.exit(check())
    print(__doc__)
    sys.exit(2)
