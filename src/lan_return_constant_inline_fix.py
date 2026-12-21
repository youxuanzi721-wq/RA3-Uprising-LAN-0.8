# -*- coding: utf-8 -*-
"""LAN 结算“继续”返回常量修复：复用结算资源内部诊断字符串，不追加数据。"""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "analysis"))
from decompress_refpack import decompress_refpack
import disassemble_apt_functions as apt

POSTGAME_TARGETS = {
    b"data\\aptui\\fem_m_postgameroundup.bin",
    b"data\\aptui\\fem_m_postgameroundup_l.bin",
    b"data\\aptui\\fem_m_postgameroundup_m.bin",
}
OLD_KEY = "FEM_LAN_LOBBY"
DONOR_KEY = "ERROR: The game mode is not set to a skirmish or MP mode in fem_m_postgameRoundup::onNextClicked()"
PAGE_PATH = "screens/fem_m_lanLobby"
OLD_CODE = bytes.fromhex("B9 01 AF B9 AF C0")
NEW_CODE = bytes.fromhex("A2 C0 59 17 59 17")
LOCAL_INDEX = 0xC0
GLOBAL_INDEX = 344
DONOR_INDEX = 335
PATCHED_APT_SHA256 = "3a4cd06eb9ed23cd0c07b181c47ee9885e5736d8bf73e8bdd8430f29645cae31"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def patch_postgame_resource(packed: bytes, name: bytes):
    # 延迟导入避免与主 Apt 构建器互相导入。
    from build_lan_team_options_fix import compress_refpack_literals, header_size_for

    unpacked, consumed = decompress_refpack(packed)
    trailing = packed[consumed:]
    signature = unpacked.find(b"Apt constant file\x1a")
    apt_base = unpacked.find(b"Apt Data")
    if signature < 0 or apt_base < 0:
        raise ValueError(f"{name!r} 缺少 Apt 数据或常量文件")
    constants = apt.parse_constants(unpacked, signature)
    if constants[GLOBAL_INDEX] != OLD_KEY or constants[DONOR_INDEX] != DONOR_KEY:
        raise ValueError(f"{name!r} 目标或供体常量内容不符合 0.6 基线")
    if [index for index, value in enumerate(constants) if value == OLD_KEY] != [GLOBAL_INDEX]:
        raise ValueError(f"{name!r} LAN 常量索引异常")
    if [index for index, value in enumerate(constants) if value == DONOR_KEY] != [DONOR_INDEX]:
        raise ValueError(f"{name!r} 诊断供体常量索引异常")
    pools = apt.find_pools(unpacked, apt_base, len(constants))
    mapped_pools = [pool for pool in pools if LOCAL_INDEX < len(pool.entries) and pool.entries[LOCAL_INDEX] == GLOBAL_INDEX]
    if len(mapped_pools) != 1:
        raise ValueError(f"{name!r} 局部常量池映射不唯一：{len(mapped_pools)}")
    if unpacked.count(OLD_CODE) != 1:
        raise ValueError(f"{name!r} 返回函数读取序列数量不是 1")

    donor_entry = signature + 32 + DONOR_INDEX * 8
    target_entry = signature + 32 + GLOBAL_INDEX * 8
    if struct.unpack_from("<I", unpacked, donor_entry)[0] != 1 or struct.unpack_from("<I", unpacked, target_entry)[0] != 1:
        raise ValueError(f"{name!r} 目标或供体常量不是字符串类型")
    donor_relative = struct.unpack_from("<I", unpacked, donor_entry + 4)[0]
    donor_offset = signature + donor_relative
    donor_end = unpacked.index(0, donor_offset) + 1
    donor_capacity = donor_end - donor_offset
    replacement = PAGE_PATH.encode("ascii") + b"\0"
    if donor_capacity < len(replacement) or donor_offset != 0xCB1C or donor_capacity != 99:
        raise ValueError(f"{name!r} 诊断供体位置或大小不符合已验证基线")

    patched = bytearray(unpacked)
    patched[donor_offset:donor_end] = replacement + bytes(donor_capacity - len(replacement))
    struct.pack_into("<I", patched, target_entry + 4, donor_relative)
    code_offset = patched.index(OLD_CODE)
    patched[code_offset:code_offset + len(OLD_CODE)] = NEW_CODE
    patched = bytes(patched)
    patched_constants = apt.parse_constants(patched, signature)
    if patched_constants[GLOBAL_INDEX] != PAGE_PATH or patched_constants[DONOR_INDEX] != PAGE_PATH:
        raise AssertionError("内部页面路径常量重指向失败")
    if patched.count(NEW_CODE) != 1 or patched.count(OLD_CODE) != 0:
        raise AssertionError("返回函数等长替换校验失败")
    if len(patched) != len(unpacked):
        raise AssertionError("结算返回修复不得改变资源解包大小")
    repacked = compress_refpack_literals(patched, packed[:header_size_for(packed)])
    decoded, decoded_size = decompress_refpack(repacked)
    if decoded != patched or decoded_size != len(repacked):
        raise AssertionError("修复资源 RefPack 往返校验失败")
    report = {
        "name": name.decode("ascii"), "patched": True,
        "constant_global_index": GLOBAL_INDEX, "constant_local_index": LOCAL_INDEX,
        "constant_original": OLD_KEY, "constant_replacement": PAGE_PATH,
        "constant_entry_offset": f"0x{target_entry:X}",
        "donor_global_index": DONOR_INDEX, "donor_original": DONOR_KEY,
        "donor_offset": f"0x{donor_offset:X}", "donor_capacity": donor_capacity,
        "donor_only_used_for_unsupported_mode_trace": True,
        "code_offset": f"0x{code_offset:X}",
        "old_code": OLD_CODE.hex(" "), "new_code": NEW_CODE.hex(" "),
        "unpacked_size_before": len(unpacked), "unpacked_size_after": len(patched),
        "unpacked_sha256_before": sha256(unpacked), "unpacked_sha256_after": sha256(patched),
        "packed_sha256_before": sha256(packed), "packed_sha256_after": sha256(repacked + trailing),
    }
    return repacked + trailing, report, patched
