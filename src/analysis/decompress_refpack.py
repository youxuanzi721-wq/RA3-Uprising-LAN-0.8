#!/usr/bin/env python3
"""Decode the RefPack variant used by the RA3 Apt resources."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path


def decompress_refpack(data: bytes) -> tuple[bytes, int]:
    if len(data) < 6 or data[1] != 0xFB:
        raise ValueError("not a supported RefPack stream")

    wide_size = bool(data[0] & 0x80)
    size_bytes = 4 if wide_size else 3
    header_size = 2 + size_bytes
    if len(data) < header_size + 1:
        raise ValueError("truncated RefPack header")
    expected_size = int.from_bytes(data[2:header_size], "big")

    source = header_size
    output = bytearray()

    def take(count: int) -> bytes:
        nonlocal source
        end = source + count
        if end > len(data):
            raise ValueError(f"truncated input at offset 0x{source:X}")
        result = data[source:end]
        source = end
        return result

    def append_literals(count: int) -> None:
        output.extend(take(count))
        if len(output) > expected_size:
            raise ValueError("literal run exceeds declared output size")

    def copy_match(offset: int, length: int) -> None:
        if offset <= 0 or offset > len(output):
            raise ValueError(
                f"invalid back-reference offset {offset} at output 0x{len(output):X}"
            )
        if len(output) + length > expected_size:
            raise ValueError("back-reference exceeds declared output size")
        for _ in range(length):
            output.append(output[-offset])

    while True:
        control_offset = source
        control = take(1)[0]
        if control <= 0x7F:
            second = take(1)[0]
            literal_count = control & 0x03
            match_length = ((control & 0x1C) >> 2) + 3
            match_offset = (((control & 0x60) << 3) | second) + 1
        elif control <= 0xBF:
            second, third = take(2)
            literal_count = second >> 6
            match_length = (control & 0x3F) + 4
            match_offset = (((second & 0x3F) << 8) | third) + 1
        elif control <= 0xDF:
            second, third, fourth = take(3)
            literal_count = control & 0x03
            match_length = (((control & 0x0C) << 6) | fourth) + 5
            match_offset = (
                ((control & 0x10) << 12) | (second << 8) | third
            ) + 1
        elif control <= 0xFB:
            append_literals(((control & 0x1F) << 2) + 4)
            continue
        else:
            append_literals(control & 0x03)
            if len(output) != expected_size:
                raise ValueError(
                    f"stop command at 0x{control_offset:X}: decoded 0x{len(output):X}, "
                    f"expected 0x{expected_size:X}"
                )
            return bytes(output), source

        append_literals(literal_count)
        copy_match(match_offset, match_length)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    packed = args.input.read_bytes()
    unpacked, consumed = decompress_refpack(packed)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(unpacked)
    digest = hashlib.sha256(unpacked).hexdigest()
    print(f"input={args.input} packed_size=0x{len(packed):X}")
    print(f"output={args.output} unpacked_size=0x{len(unpacked):X}")
    print(f"consumed=0x{consumed:X} trailing=0x{len(packed) - consumed:X}")
    print(f"sha256={digest}")


if __name__ == "__main__":
    main()
