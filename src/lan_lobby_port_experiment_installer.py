# -*- coding: utf-8 -*-
"""真实大厅实验安装器：大镜像、GameSetup 兼容存根和保存联机名覆盖。"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import lan_manager_port_installer as manager
import lan_native_room as native_room

PORT_BASE = manager.PORT_BASE
PORT_IMAGE = ROOT / "lan_lobby_port_experiment.bin"
PORT_MANIFEST = ROOT / "lan_lobby_port_experiment_manifest.json"
PORT_ALLOC_SIZE = 0x13000
STUB_OFFSET = 0x12000
NAME_OFFSET = 0x1A0
NAME_CAPACITY = 0x20
NAME_WIDE_OFFSET = 0x1C0
NAME_WIDE_CAPACITY = 0x100
WRAPPER_OFFSET = 0x2C0
SLOT_NAME_WRAPPER_OFFSET = 0x300
STUB_SIZE = 0x360
CALL_SITE_OFFSET = 0xF4  # B01BF0+F4：调用 61E660 读取 UserName。
SLOT_CALL_SITE_OFFSET = 0x1E2  # 6587C0+0x1E2：调用 6335E0 构造本机槽位。
NATIVE_PROFILE_LOOKUP = 0x628020
NATIVE_ASSIGN_NARROW = 0x4D3130
NATIVE_ASSIGN_WIDE = 0x4D3530
BASE_BUILD_STUB = manager.build_stub

# 让标准安装流程加载实验镜像，同时保留其 GameSetup 回读和失败恢复。
manager.PORT_IMAGE = PORT_IMAGE
manager.PORT_MANIFEST = PORT_MANIFEST
manager.PORT_ALLOC_SIZE = PORT_ALLOC_SIZE
manager.STUB_OFFSET = STUB_OFFSET

WRAPPER_ASSEMBLY = r"""
    ; 诊断模式：起义没有 NetworkPref.ini，跳过原版 61E660，保留原生当前档案对象。
    ret 4
"""

SLOT_NAME_WRAPPER_ASSEMBLY = r"""
    push ecx
    push esi
    mov esi, dword ptr [esp + 0xC]
    test esi, esi
    jz slot_name_done
    push SAVED_NAME_WIDE
    lea ecx, [esi + 0x30]
    mov edx, ASSIGN_WIDE
    call edx
    push SAVED_NAME_NARROW
    lea ecx, [esi + 0x34]
    mov edx, ASSIGN_NARROW
    call edx
slot_name_done:
    pop esi
    pop ecx
    mov edx, SLOT_CTOR
    jmp edx
"""


def manifest_data():
    return json.loads(PORT_MANIFEST.read_text(encoding="utf-8"))


def build_experiment_stub(remote, room_pointer, constructor, host_test, player_name):
    # 与 0.6 房间模块一致：1—24 字符、无控制字符、UTF-8 ≤31 字节。
    if not isinstance(player_name, str):
        raise TypeError("联机名必须是字符串")
    player_name = player_name.strip()
    if not player_name or len(player_name) > 24 or any(ord(char) < 32 for char in player_name):
        raise ValueError("联机名必须为 1—24 个可见字符")
    narrow = player_name.encode("utf-8") + b"\0"
    wide = (player_name + "\0").encode("utf-16-le")
    if len(wide) > NAME_WIDE_CAPACITY:
        raise ValueError("联机名 UTF-16 编码超过 255 字节")
    if len(narrow) > NAME_CAPACITY:
        raise ValueError("联机名 UTF-8 编码超过 31 字节")
    stub, count = BASE_BUILD_STUB(remote, room_pointer, constructor, host_test)
    image = bytearray(stub.ljust(NAME_OFFSET, b"\x90") + bytes(STUB_SIZE - NAME_OFFSET))
    image[NAME_OFFSET:NAME_OFFSET + len(narrow)] = narrow
    image[NAME_WIDE_OFFSET:NAME_WIDE_OFFSET + len(wide)] = wide
    replacements = {
        "PROFILE_READER": int(manifest_data()["ported_functions"]["0x0061E660"], 0),
        "PROFILE_NAME": remote + NAME_OFFSET,
        "PROFILE_LOOKUP": int(manifest_data()["ported_functions"]["0x0061CD40"], 0),
        "ASSIGN_NARROW": NATIVE_ASSIGN_NARROW,
        "SAVED_NAME_NARROW": remote + NAME_OFFSET,
        "SAVED_NAME_WIDE": remote + NAME_WIDE_OFFSET,
        "ASSIGN_WIDE": NATIVE_ASSIGN_WIDE,
        "SLOT_CTOR": int(manifest_data()["ported_functions"]["0x006335E0"], 0),
    }
    wrapper, wrapper_count = manager.assemble(
        WRAPPER_ASSEMBLY, remote + WRAPPER_OFFSET, replacements,
    )
    if WRAPPER_OFFSET + len(wrapper) > SLOT_NAME_WRAPPER_OFFSET:
        raise RuntimeError("档案诊断包装与房间名称包装重叠")
    image[WRAPPER_OFFSET:WRAPPER_OFFSET + len(wrapper)] = wrapper
    slot_wrapper, slot_count = manager.assemble(
        SLOT_NAME_WRAPPER_ASSEMBLY, remote + SLOT_NAME_WRAPPER_OFFSET, replacements,
    )
    if SLOT_NAME_WRAPPER_OFFSET + len(slot_wrapper) > STUB_SIZE:
        raise RuntimeError("房间名称包装超出安装器预留区")
    image[SLOT_NAME_WRAPPER_OFFSET:SLOT_NAME_WRAPPER_OFFSET + len(slot_wrapper)] = slot_wrapper
    return bytes(image), count + wrapper_count + slot_count


def transform_port_image(port_image, stub_remote):
    """回读后重定向档案诊断和本机槽位名称注入两个调用点。"""
    manifest = manifest_data()
    image = bytearray(port_image)

    def patch_call(call_site, original_target, replacement, label):
        offset = call_site - PORT_BASE
        if image[offset] != 0xE8:
            raise RuntimeError(f"{label}调用点不是 call rel32")
        old_displacement = struct.unpack_from("<i", image, offset + 1)[0]
        if call_site + 5 + old_displacement != original_target:
            raise RuntimeError(f"{label}原调用目标与清单不一致")
        struct.pack_into("<i", image, offset + 1, replacement - (call_site + 5))
        actual = struct.unpack_from("<i", image, offset + 1)[0]
        if call_site + 5 + actual != replacement:
            raise RuntimeError(f"{label}回读目标错误")

    patch_call(
        int(manifest["ported_functions"]["0x00B01BF0"], 0) + CALL_SITE_OFFSET,
        int(manifest["ported_functions"]["0x0061E660"], 0),
        stub_remote + WRAPPER_OFFSET,
        "档案诊断",
    )
    patch_call(
        int(manifest["ported_functions"]["0x006587C0"], 0) + SLOT_CALL_SITE_OFFSET,
        int(manifest["ported_functions"]["0x006335E0"], 0),
        stub_remote + SLOT_NAME_WRAPPER_OFFSET,
        "本机槽位名称注入",
    )
    return bytes(image)


def build_loadable(player_name="主机甲"):
    port_image, manifest, constructor, host_test = manager.load_port()
    # 原基线函数在扩展镜像中的地址必须逐项不变。
    baseline = json.loads((ROOT / "lan_manager_port_manifest.json").read_text(encoding="utf-8"))
    for name, address in baseline["ported_functions"].items():
        if manifest["ported_functions"].get(name) != address:
            raise RuntimeError(f"扩展镜像改变了基线函数地址：{name}")
    stub_remote = PORT_BASE + STUB_OFFSET
    stub, count = build_experiment_stub(
        stub_remote, 0x10200C60, constructor, host_test, player_name,
    )
    transformed = transform_port_image(port_image, stub_remote)
    loadable = transformed.ljust(STUB_OFFSET, b"\x90") + stub
    if len(loadable) > PORT_ALLOC_SIZE:
        raise RuntimeError("真实大厅完整加载镜像超过分配区")
    return loadable, {
        "schema": 1,
        "player_name": player_name,
        "port_base": f"0x{PORT_BASE:X}",
        "allocation_size": f"0x{PORT_ALLOC_SIZE:X}",
        "stub_offset": f"0x{STUB_OFFSET:X}",
        "original_port_sha256": manifest["sha256"],
        "transformed_port_sha256": hashlib.sha256(transformed).hexdigest(),
        "loadable_sha256": hashlib.sha256(loadable).hexdigest(),
        "loadable_size": len(loadable),
        "stub_instructions": count,
        "profile_reader_call_site": f"0x{int(manifest['ported_functions']['0x00B01BF0'], 0) + CALL_SITE_OFFSET:X}",
        "profile_name_wrapper": f"0x{stub_remote + WRAPPER_OFFSET:X}",
        "profile_name_source": "起义 directory.ini CurrentProfile（诊断，不注入保存名）",
        "profile_name_override": False,
        "baseline_function_addresses_preserved": True,
        "static_verification": "passed",
        "deployed": False,
        "runtime_tested": False,
    }


def prepare():
    """实机入口仅在用户明确授权重启部署后调用。"""
    session = json.loads(manager.base.SESSION.read_text(encoding="utf-8"))
    player_name = session.get("player_name")
    if not isinstance(player_name, str) or not player_name.strip():
        raise RuntimeError("当前会话没有已保存联机名，拒绝部署真实大厅实验")
    original_build_stub = manager.build_stub
    manager.build_stub = lambda remote, room_pointer, constructor, host_test: build_experiment_stub(
        remote, room_pointer, constructor, host_test, player_name,
    )
    try:
        manager.prepare(image_transform=transform_port_image)
        session = json.loads(manager.base.SESSION.read_text(encoding="utf-8"))
        session["real_lobby_experiment"] = {
            "port_sha256": manifest_data()["sha256"],
            "profile_name_override": False,
            "profile_name_source": "native_current_profile_diagnostic",
            "player_name": player_name,
            "call_site_offset": CALL_SITE_OFFSET,
            "callbacks_replaced": False,
            "runtime_tested": False,
        }
        manager.base.SESSION.write_text(json.dumps(session, ensure_ascii=False, indent=2), encoding="utf-8")
    finally:
        manager.build_stub = original_build_stub


def main():
    loadable, report = build_loadable()
    (ROOT / "lan_lobby_port_experiment_loadable.bin").write_bytes(loadable)
    (ROOT / "lan_lobby_port_experiment_installer_manifest.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
    )
    stub = loadable[STUB_OFFSET:]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    lines = [f"stub=0x{PORT_BASE + STUB_OFFSET:X}", f"player_name={report['player_name']}", ""]
    for ins in md.disasm(stub, PORT_BASE + STUB_OFFSET):
        lines.append(f"0x{ins.address:X}: {ins.bytes.hex(' '):<24} {ins.mnemonic} {ins.op_str}")
    (ROOT / "lan_lobby_port_experiment_installer_disassembly.txt").write_text(
        "\n".join(lines) + "\n", encoding="utf-8",
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
