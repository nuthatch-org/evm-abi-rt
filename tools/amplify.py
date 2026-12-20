#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Builds nested dynamic array payloads whose offsets make every element point at one child.

Level k of `uint8[]...[]` (depth levels) is a count word `n` followed by `n` offset words. Every
offset leads to the one block of level k+1, so a decoder that follows offsets without a limit
produces n^depth values from about depth * n * 32 bytes. The last level is `n` uint8 words.

    python3 tools/amplify.py DEPTH N            # the request frame, as hex on stdout
    python3 tools/amplify.py DEPTH N --raw      # the same, as bytes
"""

from __future__ import annotations

import sys


def word(n: int) -> bytes:
    return n.to_bytes(32, "big")


def nested_data(depth: int, n: int) -> bytes:
    """The ABI encoding of the one-parameter list `(uint8[]...[])` with `depth` array levels."""
    assert depth >= 1 and n >= 0
    block = word(n) + word(1) * n  # innermost: n uint8 words
    for _ in range(depth - 1):
        # An array of arrays: the count, then n offsets, relative to the byte after the count,
        # that all name the child that follows the offsets.
        block = word(n) + word(32 * n) * n + block
    return word(32) + block


def nested_descriptor(depth: int) -> bytes:
    return b"\x12\x01" + b"\x10" * depth + b"\x01\x01"


def nested_frame(depth: int, n: int, strict: bool = True) -> bytes:
    desc, data = nested_descriptor(depth), nested_data(depth, n)
    return (b"EABI" + bytes([1, 1, 1 if strict else 0, 0]) + len(desc).to_bytes(2, "big") + desc
            + len(data).to_bytes(4, "big") + data)


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 2:
        print(__doc__)
        sys.exit(2)
    frame = nested_frame(int(args[0]), int(args[1]))
    if "--raw" in sys.argv:
        sys.stdout.buffer.write(frame)
    else:
        print(frame.hex())
