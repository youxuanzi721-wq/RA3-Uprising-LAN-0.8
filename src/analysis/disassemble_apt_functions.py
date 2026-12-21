#!/usr/bin/env python3
"""Disassemble EA Apt functions with absolute alignment and scoped constants."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path

SIGNATURE = bytes.fromhex("32 54 76 98 78 56 34 12")

NAMES = {
    0x00: "end", 0x04: "next_frame", 0x05: "previous_frame", 0x06: "play",
    0x07: "stop", 0x0A: "add", 0x0B: "subtract", 0x0C: "multiply",
    0x0D: "divide", 0x0E: "equals", 0x0F: "less", 0x10: "and", 0x11: "or",
    0x12: "not", 0x17: "pop", 0x18: "to_integer", 0x1C: "get_variable",
    0x1D: "set_variable", 0x21: "string_add", 0x26: "trace", 0x3A: "delete",
    0x3C: "define_local", 0x3D: "call_function", 0x3E: "return", 0x40: "new_object",
    0x47: "add2", 0x48: "less2", 0x49: "equals2", 0x4A: "to_number",
    0x4B: "to_string", 0x4C: "push_duplicate", 0x4D: "stack_swap",
    0x4E: "get_member", 0x4F: "set_member", 0x50: "increment", 0x51: "decrement",
    0x52: "call_method", 0x56: "push_this", 0x58: "push_global",
    0x59: "push_zero", 0x5A: "push_one", 0x5B: "call_func_pop",
    0x5C: "call_func", 0x5D: "call_method_pop", 0x5E: "call_method",
    0x67: "greater", 0x70: "push_this_var", 0x71: "push_global_var",
    0x72: "zero_var", 0x73: "push_true", 0x74: "push_false",
    0x75: "push_null", 0x76: "push_undefined", 0x9A: "get_url2",
    0xA2: "push_constant_u8", 0xA3: "push_constant_u16",
    0xAE: "push_value_of_var", 0xAF: "get_named_member",
    0xB0: "call_named_func_pop", 0xB1: "call_named_func",
    0xB2: "call_named_method_pop", 0xB3: "call_named_method",
    0xB4: "push_float", 0xB5: "push_byte", 0xB6: "push_short",
    0xB7: "push_long", 0xB8: "branch_if_false", 0xB9: "push_register",
}
ALIGNED_I32 = {0x81: "goto_frame", 0x87: "set_register", 0x8C: "goto_label"}
U8_POOL = {0xA2, 0xAE, 0xAF, 0xB0, 0xB1, 0xB2, 0xB3}


@dataclass
class Pool:
    opcode_offset: int
    count: int
    table_offset: int
    entries: list[int]


@dataclass
class Function:
    record_offset: int
    header_offset: int
    body_offset: int
    body_size: int
    name_offset: int
    parameter_count: int
    parameter_offset: int


def u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 4], "little")


def cstring(data: bytes, offset: int) -> str:
    end = data.find(b"\0", offset)
    if end < 0:
        raise ValueError(f"unterminated string at 0x{offset:X}")
    return data[offset:end].decode("utf-8", errors="backslashreplace")


def parse_constants(data: bytes, signature_offset: int) -> list[str | int]:
    count = u32(data, signature_offset + 24)
    table = signature_offset + 32
    result: list[str | int] = []
    for index in range(count):
        kind = u32(data, table + index * 8)
        value = u32(data, table + index * 8 + 4)
        if kind == 1:
            result.append(cstring(data, signature_offset + value))
        elif kind == 4:
            result.append(value)
        else:
            result.append(f"<type {kind}: 0x{value:X}>")
    return result


def find_pools(data: bytes, apt_base: int, constant_count: int) -> list[Pool]:
    pools: list[Pool] = []
    for opcode_offset in range(apt_base, len(data) - 12):
        if data[opcode_offset] != 0x88:
            continue
        cursor = (opcode_offset + 4) & ~3
        count = u32(data, cursor)
        relative_table = u32(data, cursor + 4)
        table = apt_base + relative_table
        if not (1 <= count <= constant_count and table + 4 * count <= len(data)):
            continue
        entries = [u32(data, table + 4 * i) for i in range(count)]
        if all(0 <= value < constant_count for value in entries):
            pools.append(Pool(opcode_offset, count, table, entries))
    return pools


def find_functions(data: bytes, apt_base: int) -> list[Function]:
    functions: list[Function] = []
    position = apt_base
    while True:
        signature = data.find(SIGNATURE, position)
        if signature < 0:
            break
        position = signature + 1
        header = signature - 20
        body = signature + 8
        if header < apt_base or body > len(data):
            continue
        size = u32(data, signature - 4)
        if body + size > len(data):
            continue
        record = data.rfind(b"\x8e", header - 4, header)
        if record < 0 or any(data[record + 1:header]):
            continue
        functions.append(Function(
            record_offset=record,
            header_offset=header,
            body_offset=body,
            body_size=size,
            name_offset=u32(data, header),
            parameter_count=u32(data, header + 4),
            parameter_offset=u32(data, header + 12),
        ))
    return functions


def disassemble(
    data: bytes,
    function: Function,
    constants: list[str | int],
    pool: Pool,
) -> tuple[list[str], list[str], str | None]:
    lines: list[str] = []
    errors: list[str] = []
    first_trace: str | None = None
    position = function.body_offset
    end = position + function.body_size
    pending_constant: str | int | None = None

    while position < end:
        start = position
        opcode = data[position]
        position += 1
        operands = ""
        try:
            if opcode in ALIGNED_I32 or opcode in (0x99, 0x9D, 0xB8):
                position = (position + 3) & ~3
                value = int.from_bytes(data[position:position + 4], "little", signed=True)
                position += 4
                if opcode in (0x99, 0x9D, 0xB8):
                    operands = f"{value:+d} -> 0x{position + value:X}"
                elif opcode == 0x87:
                    operands = f"register={value}"
                else:
                    operands = str(value)
            elif opcode == 0x83:
                position = (position + 3) & ~3
                values = [u32(data, position), u32(data, position + 4)]
                position += 8
                operands = ", ".join(f"0x{value:X}" for value in values)
            elif opcode in (0x88, 0x96):
                position = (position + 3) & ~3
                count = u32(data, position)
                relative_table = u32(data, position + 4)
                position += 8
                operands = f"count={count}, table=0x{relative_table:X}"
            elif opcode in (0xA1, 0xA4, 0xA5):
                position = (position + 3) & ~3
                relative_string = u32(data, position)
                position += 4
                operands = f"0x{relative_string:X}"
            elif opcode in U8_POOL or opcode in (0xB5, 0xB9):
                value = data[position]
                position += 1
                operands = f"0x{value:02X}"
                if opcode in U8_POOL:
                    global_index = pool.entries[value] if value < len(pool.entries) else -1
                    mapped = constants[global_index] if global_index >= 0 else "<outside pool>"
                    operands += f" local[{value}] -> global[{global_index}] {mapped!r}"
                    pending_constant = mapped
            elif opcode == 0xA3:
                value = int.from_bytes(data[position:position + 2], "little")
                position += 2
                global_index = pool.entries[value] if value < len(pool.entries) else -1
                mapped = constants[global_index] if global_index >= 0 else "<outside pool>"
                operands = f"local[{value}] -> global[{global_index}] {mapped!r}"
                pending_constant = mapped
            elif opcode in (0xB6, 0xB7):
                width = 2 if opcode == 0xB6 else 4
                value = int.from_bytes(
                    data[position:position + width], "little", signed=opcode == 0xB7
                )
                position += width
                operands = str(value)
            elif opcode == 0xB4:
                operands = f"0x{data[position:position + 4].hex()}"
                position += 4
            elif opcode >= 0x80 and opcode not in NAMES:
                raise ValueError(f"unknown extended opcode 0x{opcode:02X}")

            if position > end:
                raise ValueError("instruction crosses function body boundary")
            name = ALIGNED_I32.get(opcode, NAMES.get(opcode, f"op_{opcode:02x}"))
            if opcode == 0x26 and first_trace is None:
                first_trace = str(pending_constant)
            raw = data[start:position].hex(" ")
            lines.append(
                f"0x{start:06X} (+0x{start - function.body_offset:04X})  "
                f"{raw:<36} {name:<22} {operands}"
            )
        except Exception as error:
            errors.append(f"0x{start:X}: {error}")
            break
    return lines, errors, first_trace


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    data = args.input.read_bytes()
    apt_base = data.find(b"Apt Data")
    const_signature = data.find(b"Apt constant file\x1a")
    if apt_base < 0 or const_signature < 0:
        raise ValueError("missing Apt Data or constant-file signature")
    constants = parse_constants(data, const_signature)
    pools = find_pools(data, apt_base, len(constants))
    functions = find_functions(data, apt_base)

    lines = [
        f"input={args.input}",
        f"apt_base=0x{apt_base:X}",
        f"constant_signature=0x{const_signature:X}",
        f"global_constants={len(constants)}",
        f"scoped_pools={len(pools)}",
        f"functions={len(functions)}",
        "",
    ]
    for index, pool in enumerate(pools):
        lines.append(
            f"POOL {index}: opcode=0x{pool.opcode_offset:X}, count={pool.count}, "
            f"table=0x{pool.table_offset:X}, "
            f"global={pool.entries[0]}..{pool.entries[-1]}"
        )
    lines.append("")

    total_errors = 0
    for function in functions:
        candidates = [p for p in pools if p.opcode_offset < function.record_offset]
        if not candidates:
            continue
        pool = candidates[-1]
        instructions, errors, first_trace = disassemble(data, function, constants, pool)
        total_errors += len(errors)
        lines.append(
            f"=== record=0x{function.record_offset:X} body=0x{function.body_offset:X} "
            f"size=0x{function.body_size:X} pool=0x{pool.opcode_offset:X} "
            f"first_trace={first_trace!r} ==="
        )
        lines.extend(instructions)
        lines.extend(f"ERROR: {error}" for error in errors)
        lines.append("")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(lines), encoding="utf-8")
    print(f"output={args.output}")
    print(f"apt_base=0x{apt_base:X} constants={len(constants)} pools={len(pools)} functions={len(functions)}")
    for pool in pools:
        print(
            f"pool=0x{pool.opcode_offset:X} count={pool.count} "
            f"global={pool.entries[0]}..{pool.entries[-1]}"
        )
    print(f"errors={total_errors}")
    for function in functions:
        pool = [p for p in pools if p.opcode_offset < function.record_offset][-1]
        _, _, trace = disassemble(data, function, constants, pool)
        if trace and any(key in trace for key in (
            "refreshTeamControls", "refreshFactionControls", "refreshColorControls",
            "refreshStartPositionControls", "refreshReadyControls",
        )):
            print(f"target record=0x{function.record_offset:X} body=0x{function.body_offset:X} {trace}")


if __name__ == "__main__":
    main()
