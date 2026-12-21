# -*- coding: utf-8 -*-
"""把完整原版 LAN 聚合接入 GameSetup 专用创建路径；不修改通用 Apt 分发。"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from keystone import Ks, KS_ARCH_X86, KS_MODE_32

import lan_return_injector as base
import lan_session_controller as lan_session
import lan_native_room as native_room
from apt_update_probe import protect_write

PORT_BASE = 0x10000000
PORT_IMAGE = ROOT / "lan_manager_port.bin"
PORT_MANIFEST = ROOT / "lan_manager_port_manifest.json"
PORT_ALLOC_SIZE = 0x5000
STUB_OFFSET = 0x4000
CTOR_HOOK_OFFSET = 0x40
CODE_SIZE = 0x100
LAN_ALLOC_COUNT_OFFSET = 0x100
LAN_CTOR_COUNT_OFFSET = 0x104

ALLOC_HOOK = 0xB0CB17
ALLOC_RESUME = 0xB0CB1C
ALLOC_STOLEN = bytes.fromhex("68 8C 01 00 00")
CTOR_CALL = 0xB0CB32
CTOR_STOLEN = bytes.fromhex("E8 E9 69 02 00")
MODE_HOOK = 0xB0CADA
MODE_RESUME = 0xB0CADF
MODE_STOLEN = bytes.fromhex("3D 5D 73 D6 E0")
LAN_MODE = 0x7249B932
NORMAL_MODE = 0xE0D6735D
NORMAL_AGGREGATE_SIZE = 0x18C
LAN_AGGREGATE_SIZE = 0x158
NORMAL_AGGREGATE_CTOR = 0xB33520
MODE_HOOK_OFFSET = 0x80
LAN_MODE_COUNT_OFFSET = 0x108
MODE_OWNER_OFFSET = 0x10C
HOST_QUERY_HOOK = 0xB0C8CB
HOST_QUERY_STOLEN = bytes.fromhex("83 3D 50 73 CF 00 00 74 C4")
HOST_QUERY_OFFSET = 0x110
QUERY_SERIALIZE = 0xB0C89A
NORMAL_ROOM_GLOBAL = 0xCF7350
SIZE = 0x190

ALLOC_ASSEMBLY = r"""
    mov eax, dword ptr [ROOM_POINTER]
    test eax, eax
    jnz lan_alloc
    mov eax, dword ptr [REAL_ACTIVE_ROOM_GLOBAL]
    test eax, eax
    jz normal_alloc
lan_alloc:
    inc dword ptr [LAN_ALLOC_COUNT]
    push LAN_AGGREGATE_SIZE
    mov eax, ALLOC_RESUME
    jmp eax
normal_alloc:
    push NORMAL_AGGREGATE_SIZE
    mov eax, ALLOC_RESUME
    jmp eax
"""

CTOR_ASSEMBLY = r"""
    mov edx, dword ptr [ROOM_POINTER]
    test edx, edx
    jnz lan_ctor
    mov edx, dword ptr [REAL_ACTIVE_ROOM_GLOBAL]
    test edx, edx
    jz normal_ctor
lan_ctor:
    ; 原生顺序：arg1=Apt 根对象，arg2=真实原生房间。
    mov edx, dword ptr [NATIVE_ROOM_POINTER]
    test edx, edx
    jnz lan_ctor_have_room
    mov edx, dword ptr [REAL_ACTIVE_ROOM_GLOBAL]
lan_ctor_have_room:
    mov dword ptr [esp + 8], edx
    inc dword ptr [LAN_CTOR_COUNT]
    mov edx, LAN_AGGREGATE_CTOR
    jmp edx
normal_ctor:
    mov edx, NORMAL_AGGREGATE_CTOR
    jmp edx
"""

MODE_ASSEMBLY = r"""
    mov edx, dword ptr [ROOM_POINTER]
    test edx, edx
    jnz check_lan_mode
    mov edx, dword ptr [REAL_ACTIVE_ROOM_GLOBAL]
    test edx, edx
    jz normal_mode
check_lan_mode:
    cmp eax, LAN_MODE
    jne normal_mode
    mov dword ptr [MODE_OWNER], edi
    inc dword ptr [LAN_MODE_COUNT]
    mov edx, ALLOC_HOOK
    jmp edx
normal_mode:
    cmp eax, NORMAL_MODE
    mov edx, MODE_RESUME
    jmp edx
"""

HOST_QUERY_ASSEMBLY = r"""
    ; 恢复原版 AF48B0 的 LAN 分支，再保留起义原有普通房间判断。
    push ecx
    push edx
    mov ecx, dword ptr [LAN_MANAGER_GLOBAL]
    test ecx, ecx
    jz normal_room_host
    mov eax, dword ptr [ecx]
    mov eax, dword ptr [eax + 0xD8]
    call eax
    test eax, eax
    jz normal_room_host
    mov ecx, eax
    mov eax, LAN_HOST_TEST
    call eax
    test al, al
    jz normal_room_host
    ; 62CCB0 的一条成功路径只写 AL；查询序列化必须收到规范化的 0/1。
    mov eax, 1
    jmp host_value_ready
normal_room_host:
    xor eax, eax
    cmp dword ptr [NORMAL_ROOM_GLOBAL], 0
    setne al
host_value_ready:
    pop edx
    pop ecx
    push eax
    mov edx, QUERY_SERIALIZE
    jmp edx
"""


def load_port() -> tuple[bytes, dict, int, int]:
    image = PORT_IMAGE.read_bytes()
    manifest = json.loads(PORT_MANIFEST.read_text(encoding="utf-8"))
    if manifest.get("probe_base") != PORT_BASE:
        raise RuntimeError("移植模块探针基址与安装器不一致")
    if manifest.get("image_size") != len(image):
        raise RuntimeError("移植模块长度与清单不一致")
    digest = hashlib.sha256(image).hexdigest()
    if manifest.get("sha256") != digest:
        raise RuntimeError("移植模块 SHA-256 与清单不一致")
    if manifest.get("static_verification") != "passed":
        raise RuntimeError("移植模块尚未通过静态验证")
    if len(image) > STUB_OFFSET:
        raise RuntimeError("移植模块与安装器存根地址重叠")
    constructor = int(manifest["ported_functions"]["0x00B249D0"], 0)
    lan_host_test = int(manifest["ported_functions"]["0x0062CDA0"], 0)
    for name, address in (("完整 LAN 构造函数", constructor), ("LAN 主机身份函数", lan_host_test)):
        if not PORT_BASE <= address < PORT_BASE + len(image):
            raise RuntimeError(f"{name}不在移植模块内")
    return image, manifest, constructor, lan_host_test


def assemble(source: str, address: int, replacements: dict[str, int]) -> tuple[bytes, int]:
    lines = []
    for raw in source.splitlines():
        line = raw.split(";", 1)[0].strip()
        for name in sorted(replacements, key=len, reverse=True):
            line = line.replace(name, f"0x{replacements[name]:X}")
        if line:
            lines.append(line)
    encoded, count = Ks(KS_ARCH_X86, KS_MODE_32).asm("\n".join(lines), address)
    return bytes(encoded), count


def build_stub(remote: int, room_pointer: int, lan_constructor: int, lan_host_test: int) -> tuple[bytes, int]:
    replacements = {
        "ROOM_POINTER": room_pointer,
        "REAL_ACTIVE_ROOM_GLOBAL": native_room.MANAGER_ACTIVE_ROOM_GLOBAL,
        # 与 lan_ui_injector 的实际布局一致，不能把会话区大小误算进房间地址。
        "NATIVE_ROOM_POINTER": (
            room_pointer - 0xC60 + 0x2000 + lan_session.REMOTE_SIZE
            + native_room.DATA["room_pointer"]
        ),
        "LAN_ALLOC_COUNT": remote + LAN_ALLOC_COUNT_OFFSET,
        "LAN_CTOR_COUNT": remote + LAN_CTOR_COUNT_OFFSET,
        "LAN_MODE_COUNT": remote + LAN_MODE_COUNT_OFFSET,
        "MODE_OWNER": remote + MODE_OWNER_OFFSET,
        "LAN_AGGREGATE_SIZE": LAN_AGGREGATE_SIZE,
        "NORMAL_AGGREGATE_SIZE": NORMAL_AGGREGATE_SIZE,
        "ALLOC_HOOK": ALLOC_HOOK,
        "ALLOC_RESUME": ALLOC_RESUME,
        "MODE_RESUME": MODE_RESUME,
        "LAN_MODE": LAN_MODE,
        "NORMAL_MODE": NORMAL_MODE,
        "LAN_AGGREGATE_CTOR": lan_constructor,
        "NORMAL_AGGREGATE_CTOR": NORMAL_AGGREGATE_CTOR,
        "LAN_MANAGER_GLOBAL": native_room.MANAGER_GLOBAL,
        "NORMAL_ROOM_GLOBAL": NORMAL_ROOM_GLOBAL,
        "LAN_HOST_TEST": lan_host_test,
        "QUERY_SERIALIZE": QUERY_SERIALIZE,
    }
    alloc_code, alloc_count = assemble(ALLOC_ASSEMBLY, remote, replacements)
    if len(alloc_code) > CTOR_HOOK_OFFSET:
        raise RuntimeError("分配分支代码超过构造函数入口")
    ctor_code, ctor_count = assemble(
        CTOR_ASSEMBLY, remote + CTOR_HOOK_OFFSET, replacements,
    )
    if len(ctor_code) > MODE_HOOK_OFFSET - CTOR_HOOK_OFFSET:
        raise RuntimeError("构造分支代码超过模式分派入口")
    mode_code, mode_count = assemble(
        MODE_ASSEMBLY, remote + MODE_HOOK_OFFSET, replacements,
    )
    code = (
        alloc_code.ljust(CTOR_HOOK_OFFSET, b"\x90")
        + ctor_code.ljust(MODE_HOOK_OFFSET - CTOR_HOOK_OFFSET, b"\x90")
        + mode_code
    )
    if len(code) > CODE_SIZE:
        raise RuntimeError("GameSetup 专用接入代码超过预留区")
    host_code, host_count = assemble(
        HOST_QUERY_ASSEMBLY, remote + HOST_QUERY_OFFSET, replacements,
    )
    if len(host_code) > SIZE - HOST_QUERY_OFFSET:
        raise RuntimeError("IsPcGameHost LAN 查询恢复代码超过预留区")
    prefix = code.ljust(CODE_SIZE, b"\x90") + bytes(HOST_QUERY_OFFSET - CODE_SIZE)
    return (
        prefix + host_code.ljust(SIZE - HOST_QUERY_OFFSET, b"\x90"),
        alloc_count + ctor_count + mode_count + host_count,
    )


def prepare(image_transform=None) -> None:
    port_image, manifest, lan_constructor, lan_host_test = load_port()
    session, process = base.open_saved_process()
    remote = None
    patched = []
    originals = {
        ALLOC_HOOK: ALLOC_STOLEN,
        CTOR_CALL: CTOR_STOLEN,
        MODE_HOOK: MODE_STOLEN,
        HOST_QUERY_HOOK: HOST_QUERY_STOLEN,
    }
    try:
        if session.get("controller") != "lan_ui" or session.get("state") != "suspended":
            raise RuntimeError("只能在暂停的 LAN UI 测试会话中安装完整聚合")
        if session.get("lan_manager_port"):
            raise RuntimeError("当前会话已经安装完整 LAN 聚合")
        if session.get("native_game_setup_bridge"):
            raise RuntimeError("禁止与旧通用 Apt 构造桥同时安装")
        room_pointer = int(session["remote_base"]) + 0xC60
        for address, expected in originals.items():
            actual = base.read_memory(process, address, len(expected))
            if actual != expected:
                raise RuntimeError(f"GameSetup 专用入口 0x{address:X} 字节不匹配：{actual.hex(' ')}")
        remote = base.kernel32.VirtualAllocEx(
            process, base.LPVOID(PORT_BASE), PORT_ALLOC_SIZE,
            base.MEM_COMMIT | base.MEM_RESERVE, base.PAGE_EXECUTE_READWRITE,
        )
        if not remote:
            base.win_error("在固定基址分配完整 LAN 移植模块")
        remote = int(remote)
        if remote != PORT_BASE:
            raise RuntimeError(f"固定基址分配返回异常地址：0x{remote:X}")
        stub, instruction_count = build_stub(
            remote + STUB_OFFSET, room_pointer, lan_constructor, lan_host_test,
        )
        if image_transform is not None:
            port_image = image_transform(port_image, remote + STUB_OFFSET)
            if len(port_image) > STUB_OFFSET:
                raise RuntimeError("转换后的移植模块与安装器存根重叠")
        base.write_memory(process, remote, port_image)
        base.write_memory(process, remote + STUB_OFFSET, stub)
        if not base.kernel32.FlushInstructionCache(process, base.LPVOID(remote), PORT_ALLOC_SIZE):
            base.win_error("刷新完整 LAN 移植模块指令缓存")
        host_query_patch = b"\xE9" + struct.pack(
            "<i", remote + STUB_OFFSET + HOST_QUERY_OFFSET - (HOST_QUERY_HOOK + 5),
        )
        patches = (
            (ALLOC_HOOK, b"\xE9" + struct.pack("<i", remote + STUB_OFFSET - (ALLOC_HOOK + 5))),
            (CTOR_CALL, b"\xE8" + struct.pack("<i", remote + STUB_OFFSET + CTOR_HOOK_OFFSET - (CTOR_CALL + 5))),
            (MODE_HOOK, b"\xE9" + struct.pack("<i", remote + STUB_OFFSET + MODE_HOOK_OFFSET - (MODE_HOOK + 5))),
            (HOST_QUERY_HOOK, host_query_patch.ljust(len(HOST_QUERY_STOLEN), b"\x90")),
        )
        for address, patch in patches:
            protect_write(process, address, patch)
            patched.append(address)
        session["lan_manager_port"] = {
            "base": remote,
            "stub": remote + STUB_OFFSET,
            "room_pointer": room_pointer,
            "constructor": lan_constructor,
            "lan_host_test": lan_host_test,
            "sha256": manifest["sha256"],
            "instruction_count": instruction_count,
            "path": "B0CA90/B0CADA/B0CB17/B0CB32",
            "lan_mode_branch": True,
            "lan_host_query_restored": True,
            "host_query_hook": HOST_QUERY_HOOK,
            "host_query_stub": remote + STUB_OFFSET + HOST_QUERY_OFFSET,
            "generic_apt_hook": False,
        }
        base.SESSION.write_text(json.dumps(session, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"完整 LAN 聚合已接入 GameSetup 专用路径：0x{remote:X}，构造=0x{lan_constructor:X}")
        print(f"{len(manifest['ported_functions'])} 个移植函数，接入存根指令={instruction_count}；普通遭遇战构造保持原路径。")
        print("已补回 LAN 模式 0x7249B932；未调用通用 Apt 钩子或 UISystemMessage。")
        print(f"已恢复 IsPcGameHost 的 LAN 分支，主机判断函数=0x{lan_host_test:X}，普通房间判断保留。")
    except Exception:
        for address in reversed(patched):
            protect_write(process, address, originals[address])
        raise
    finally:
        base.kernel32.CloseHandle(process)


def patch_running() -> None:
    _, manifest, lan_constructor, lan_host_test = load_port()
    session, process = base.open_saved_process()
    thread = None
    suspended = False
    patched = False
    try:
        if session.get("controller") != "lan_ui" or session.get("state") != "resumed":
            raise RuntimeError("当前不是已启动的 LAN UI 测试会话")
        info = session.get("lan_manager_port")
        if not info:
            raise RuntimeError("当前会话尚未安装完整 LAN 聚合")
        if info.get("lan_mode_branch"):
            raise RuntimeError("当前会话已经补回 LAN 模式分派")
        if int(info["constructor"]) != lan_constructor or info.get("sha256") != manifest["sha256"]:
            raise RuntimeError("当前移植模块与磁盘静态验证版本不一致")
        actual = base.read_memory(process, MODE_HOOK, len(MODE_STOLEN))
        if actual != MODE_STOLEN:
            raise RuntimeError(f"LAN 模式入口 0x{MODE_HOOK:X} 字节不匹配：{actual.hex(' ')}")
        stub = int(info["stub"])
        room_pointer = int(info["room_pointer"])
        image, instruction_count = build_stub(stub, room_pointer, lan_constructor, lan_host_test)
        thread = base.kernel32.OpenThread(base.THREAD_SUSPEND_RESUME, False, session["tid"])
        if not thread:
            base.win_error("打开测试主线程")
        if base.kernel32.SuspendThread(thread) == 0xFFFFFFFF:
            base.win_error("暂停测试主线程")
        suspended = True
        base.write_memory(process, stub, image)
        if not base.kernel32.FlushInstructionCache(process, base.LPVOID(stub), len(image)):
            base.win_error("刷新 LAN 模式分派指令缓存")
        patch = b"\xE9" + struct.pack("<i", stub + MODE_HOOK_OFFSET - (MODE_HOOK + 5))
        protect_write(process, MODE_HOOK, patch)
        patched = True
        info.update({
            "instruction_count": instruction_count,
            "path": "B0CA90/B0CADA/B0CB17/B0CB32",
            "lan_mode_branch": True,
        })
        base.SESSION.write_text(json.dumps(session, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"已在线补回 LAN 模式 0x7249B932，分派存根=0x{stub + MODE_HOOK_OFFSET:X}")
        print("完整构造仍在原 GameSetup 专用路径；请返回大厅后重新建立对战。")
    except Exception:
        if patched:
            protect_write(process, MODE_HOOK, MODE_STOLEN)
        raise
    finally:
        if suspended:
            if base.kernel32.ResumeThread(thread) == 0xFFFFFFFF:
                base.win_error("恢复测试主线程")
        if thread:
            base.kernel32.CloseHandle(thread)
        base.kernel32.CloseHandle(process)


def status() -> None:
    session, process = base.open_saved_process(base.PROCESS_QUERY_LIMITED_INFORMATION | 0x0010)
    try:
        info = session["lan_manager_port"]
        stub = int(info["stub"])
        allocations, constructors, modes, owner = struct.unpack(
            "<4I", base.read_memory(process, stub + LAN_ALLOC_COUNT_OFFSET, 16),
        )
        room = struct.unpack("<I", base.read_memory(process, int(info["room_pointer"]), 4))[0]
        print(
            f"LAN 模式={modes}，LAN 分配={allocations}，LAN 构造={constructors}，"
            f"自定义房间=0x{room:08X}"
        )
        print(f"GameSetup 所有者=0x{owner:08X}，移植构造=0x{int(info['constructor']):08X}")
        manager, setup_manager = struct.unpack("<2I", base.read_memory(process, 0xCF7324, 4) + base.read_memory(process, 0xCF7350, 4))
        print(f"LAN 管理器全局=0x{manager:08X}，普通房间全局=0x{setup_manager:08X}")
        if manager:
            manager_room = struct.unpack("<I", base.read_memory(process, manager + 0x5C, 4))[0]
            print(f"LAN 管理器当前房间=0x{manager_room:08X}")
        if owner:
            try:
                aggregate = struct.unpack("<I", base.read_memory(process, owner + 0x2C, 4))[0]
                print(f"GameSetup 聚合=0x{aggregate:08X}")
            except RuntimeError as error:
                print(f"GameSetup 聚合暂不可读：{error}")
    finally:
        base.kernel32.CloseHandle(process)


def disassemble() -> None:
    port_image, manifest, lan_constructor, lan_host_test = load_port()
    stub, count = build_stub(
        PORT_BASE + STUB_OFFSET, 0x10200C60, lan_constructor, lan_host_test,
    )
    if len(stub) != SIZE:
        raise RuntimeError(f"安装器存根长度异常：0x{len(stub):X}")
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    lines = [
        f"port_base=0x{PORT_BASE:08X}",
        f"port_size=0x{len(port_image):X}",
        f"lan_constructor=0x{lan_constructor:08X}",
        f"lan_host_test=0x{lan_host_test:08X}",
        f"stub=0x{PORT_BASE + STUB_OFFSET:08X}",
        f"host_query_hook=0x{HOST_QUERY_HOOK:08X}",
        f"host_query_stub=0x{PORT_BASE + STUB_OFFSET + HOST_QUERY_OFFSET:08X}",
        f"host_query_stolen={HOST_QUERY_STOLEN.hex(' ')}",
        f"host_query_resume=0x{QUERY_SERIALIZE:08X}",
        f"instructions={count}",
        "generic_apt_hook=false",
        "normal_skirmish_preserved=true",
        "normal_room_host_preserved=true",
        "",
        "[GameSetup allocation/constructor/mode]",
    ]
    for ins in md.disasm(stub[:CODE_SIZE], PORT_BASE + STUB_OFFSET):
        lines.append(f"0x{ins.address:08X}  {ins.bytes.hex(' '):<24} {ins.mnemonic} {ins.op_str}")
    lines.extend(("", "[IsPcGameHost LAN restore]"))
    for ins in md.disasm(
        stub[HOST_QUERY_OFFSET:], PORT_BASE + STUB_OFFSET + HOST_QUERY_OFFSET,
    ):
        lines.append(f"0x{ins.address:08X}  {ins.bytes.hex(' '):<24} {ins.mnemonic} {ins.op_str}")
    (ROOT / "lan_manager_port_installer.bin").write_bytes(stub)
    (ROOT / "lan_manager_port_installer_disassembly.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    combined = port_image.ljust(STUB_OFFSET, b"\x90") + stub
    if len(combined) > PORT_ALLOC_SIZE:
        raise RuntimeError("完整可加载映像超过预留分配区")
    (ROOT / "lan_manager_port_loadable.bin").write_bytes(combined)
    print(f"GameSetup 专用安装器静态生成成功：{count} 条指令，完整构造=0x{lan_constructor:X}")
    print(f"IsPcGameHost LAN 查询恢复存根=0x{PORT_BASE + STUB_OFFSET + HOST_QUERY_OFFSET:X}，主机判断=0x{lan_host_test:X}")
    print("普通分配=0x18C，LAN 分配=0x158；普通房间主机判断保留；未使用通用 Apt 分发钩子。")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "patch_running", "status", "disassemble"))
    args = parser.parse_args()
    if args.action == "prepare":
        prepare()
    elif args.action == "patch_running":
        patch_running()
    elif args.action == "status":
        status()
    else:
        disassemble()


if __name__ == "__main__":
    main()
