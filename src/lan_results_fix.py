# -*- coding: utf-8 -*-
"""main_mouse 的 LAN 结算条件修复；仅供 Apt 构建器调用，不访问进程。"""
from __future__ import annotations

import hashlib

from decompress_refpack import decompress_refpack

MAIN_MOUSE_TARGETS = {
    b"data\\aptui\\main_mouse.bin",
    b"data\\aptui\\main_mouse_l.bin",
    b"data\\aptui\\main_mouse_m.bin",
}
OLD = bytes.fromhex("B9 00 B9 01 AF 37 AF 40 66 9D 00 00 58 02 00 00")
NEW = bytes.fromhex("B9 00 B5 02 61 B6 EA 4E 66 9D 00 00 58 02 00 00")
ACCEPTED_MESSAGE_CODES = (20200, 20202)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compress_refpack_literals(data: bytes, original_header: bytes) -> bytes:
    if len(original_header) < 5 or original_header[1] != 0xFB:
        raise ValueError("unsupported RefPack header")
    size_bytes = 4 if original_header[0] & 0x80 else 3
    output = bytearray(original_header[:2])
    output.extend(len(data).to_bytes(size_bytes, "big"))
    cursor = 0
    while len(data) - cursor >= 4:
        count = min(112, (len(data) - cursor) & ~3)
        output.append(0xE0 | ((count - 4) // 4))
        output.extend(data[cursor:cursor + count])
        cursor += count
    remaining = len(data) - cursor
    if remaining > 3:
        raise AssertionError("invalid literal remainder")
    output.append(0xFC | remaining)
    output.extend(data[cursor:])
    return bytes(output)


def patch_main_mouse(packed: bytes, name: bytes):
    """保持函数与资源长度不变，仅修改条件中的 6 个字节。"""
    unpacked, consumed = decompress_refpack(packed)
    trailing = packed[consumed:]
    if unpacked.count(NEW) == 1 and unpacked.count(OLD) == 0:
        return packed, {
            "name": name.decode("ascii"), "patched": True, "already_patched": True,
            "unpacked_sha256_after": sha256(unpacked),
        }
    count = unpacked.count(OLD)
    if count != 1:
        raise ValueError(f"{name!r} 的结算条件数量为 {count}，拒绝猜测修补")
    condition = unpacked.index(OLD)
    patched = unpacked.replace(OLD, NEW, 1)
    if len(patched) != len(unpacked):
        raise AssertionError("结算函数长度发生变化")
    differences = [i for i, (a, b) in enumerate(zip(unpacked, patched)) if a != b]
    expected = [condition + i for i, (a, b) in enumerate(zip(OLD, NEW)) if a != b]
    if differences != expected or len(differences) != 6:
        raise AssertionError("LAN 结算修复超出预期的 6 个字节")
    repacked = compress_refpack_literals(patched, packed[:consumed])
    decoded, decoded_size = decompress_refpack(repacked)
    if decoded != patched or decoded_size != len(repacked):
        raise AssertionError("LAN 结算资源 RefPack 往返失败")
    output = repacked + trailing
    return output, {
        "name": name.decode("ascii"), "patched": True, "already_patched": False,
        "condition_offset": f"0x{condition:X}", "changed_byte_count": 6,
        "unpacked_sha256_before": sha256(unpacked),
        "unpacked_sha256_after": sha256(patched),
        "packed_sha256_before": sha256(packed), "packed_sha256_after": sha256(output),
    }
