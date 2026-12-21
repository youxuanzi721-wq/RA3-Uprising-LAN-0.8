# -*- coding: utf-8 -*-
"""记录通用 Apt 处理入口的真实调用，不发送消息、不改变页面数据。"""
import argparse
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from keystone import Ks, KS_ARCH_X86, KS_MODE_32

import lan_return_injector as base

HANDLER = 0xA92490
RESUME = 0xA92496
STOLEN = bytes.fromhex("56 8b 71 10 85 f6")
TOTAL_OFFSET = 0x100
LAST_OFFSET = 0x104
RECORD_COUNT_OFFSET = 0x108
GAME_SETUP_FRAMES_OFFSET = 0x10C
REFRESH_COUNT_OFFSET = 0x110
REFRESH_RESULT_OFFSET = 0x114
RECORDS_OFFSET = 0x120
MAX_RECORDS = 32
RECORD_SIZE = 12
SIZE = RECORDS_OFFSET + MAX_RECORDS * RECORD_SIZE

ASSEMBLY = r"""
probe_entry:
    pushfd
    pushad
    inc dword ptr [probe_total]
    mov eax, ecx
    mov dword ptr [probe_last], eax
    mov edx, dword ptr [probe_record_count]
    cmp edx, 32
    jae probe_record_done
    mov edi, edx
    imul edi, edi, 12
    lea edi, dword ptr [probe_records + edi]
    mov dword ptr [edi], eax
    mov eax, dword ptr [esp + 0x28]
    mov dword ptr [edi + 4], eax
    mov eax, dword ptr [esp + 0x2c]
    mov dword ptr [edi + 8], eax
    inc edx
    mov dword ptr [probe_record_count], edx
probe_record_done:
    mov eax, dword ptr [ecx]
    cmp eax, 0xC9A194
    jne probe_done
    inc dword ptr [setup_frames]
    mov eax, dword ptr [setup_pending]
    test eax, eax
    jz probe_done
    dec eax
    mov dword ptr [setup_pending], eax
    test eax, eax
    jnz probe_done
    inc dword ptr [refresh_count]
    xor eax, eax
    mov ecx, dword ptr [0xCFF820]
    test ecx, ecx
    jz refresh_store_result
    push 0
    push 0
    push 0
    push 0
    push setup_argument
    push 1
    push setup_name
    push 0
    mov edx, 0x929C90
    call edx
refresh_store_result:
    mov dword ptr [refresh_result], eax
probe_done:
    popad
    popfd
    push esi
    mov esi, dword ptr [ecx + 0x10]
    test esi, esi
    mov edx, 0xA92496
    jmp edx
"""


def build(remote_base, setup_base=None):
    if setup_base is None:
        setup_base = remote_base + 0x200
    replacements = {
        "probe_total": remote_base + TOTAL_OFFSET,
        "probe_last": remote_base + LAST_OFFSET,
        "probe_record_count": remote_base + RECORD_COUNT_OFFSET,
        "probe_records": remote_base + RECORDS_OFFSET,
        "setup_frames": remote_base + GAME_SETUP_FRAMES_OFFSET,
        "refresh_count": remote_base + REFRESH_COUNT_OFFSET,
        "refresh_result": remote_base + REFRESH_RESULT_OFFSET,
        "setup_pending": setup_base + 0x180,
        "setup_name": setup_base + 0x140,
        "setup_argument": setup_base + 0x160,
    }
    lines = []
    for raw in ASSEMBLY.splitlines():
        line = raw.split(";", 1)[0].strip()
        for name, address in replacements.items():
            line = line.replace(name, f"0x{address:X}")
        if line:
            lines.append(line)
    ks = Ks(KS_ARCH_X86, KS_MODE_32)
    encoded, count = ks.asm("\n".join(lines), remote_base)
    code = bytes(encoded)
    if len(code) > TOTAL_OFFSET:
        raise RuntimeError("Apt 调用探针代码超出预留区")
    return code.ljust(TOTAL_OFFSET, b"\x90") + bytes(SIZE - TOTAL_OFFSET), count


def protect_write(process, address, data):
    old = base.wintypes.DWORD()
    if not base.kernel32.VirtualProtectEx(
        process, base.LPVOID(address), len(data), base.PAGE_EXECUTE_READWRITE,
        base.ctypes.byref(old),
    ):
        base.win_error("修改 Apt 调用入口保护属性")
    try:
        base.write_memory(process, address, data)
        if not base.kernel32.FlushInstructionCache(process, base.LPVOID(address), len(data)):
            base.win_error("刷新 Apt 调用入口指令缓存")
    finally:
        if not base.kernel32.VirtualProtectEx(
            process, base.LPVOID(address), len(data), old.value, base.ctypes.byref(old),
        ):
            base.win_error("恢复 Apt 调用入口保护属性")


def prepare():
    session, process = base.open_saved_process()
    remote = None
    try:
        if session.get("controller") != "lan_ui" or session.get("state") != "resumed":
            raise RuntimeError("当前会话不是已启动的 LAN UI 测试")
        if session.get("apt_update_probe"):
            raise RuntimeError("当前会话已经安装 Apt 调用探针")
        original = base.read_memory(process, HANDLER, len(STOLEN))
        if original != STOLEN:
            raise RuntimeError(f"Apt 调用入口字节不匹配：{original.hex(' ')}")
        remote = base.kernel32.VirtualAllocEx(
            process, None, 0x1000, base.MEM_COMMIT | base.MEM_RESERVE,
            base.PAGE_EXECUTE_READWRITE,
        )
        if not remote:
            base.win_error("分配 Apt 调用探针内存")
        remote = int(remote)
        image, instruction_count = build(remote)
        base.write_memory(process, remote, image)
        jump = b"\xE9" + struct.pack("<i", remote - (HANDLER + 5))
        protect_write(process, HANDLER, jump.ljust(len(STOLEN), b"\x90"))
        session["apt_update_probe"] = remote
        base.SESSION.write_text(json.dumps(session, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"Apt 调用探针已安装：0x{remote:X}，指令={instruction_count}，未发送任何消息。")
    finally:
        base.kernel32.CloseHandle(process)


def upgrade():
    session, process = base.open_saved_process()
    try:
        if not session.get("apt_update_probe"):
            raise RuntimeError("当前会话缺少 Apt 调用探针")
        remote = int(session["apt_update_probe"])
        setup_base = int(session.get("game_setup_refresh_probe", remote + 0x200))
        jump = b"\xE9" + struct.pack("<i", remote - (HANDLER + 5))
        actual = base.read_memory(process, HANDLER, 5)
        if actual != jump:
            raise RuntimeError(f"Apt 当前跳转不匹配：{actual.hex(' ')}")
        protect_write(process, HANDLER, STOLEN)
        base.write_memory(process, setup_base + 0x140, b"UISystemMessage\0")
        base.write_memory(process, setup_base + 0x160, b"FE_MP_UPDATE_GAME_SETTINGS\0")
        base.write_memory(process, setup_base + 0x180, struct.pack("<I", 30))
        image, instruction_count = build(remote, setup_base)
        base.write_memory(process, remote, image)
        if not base.kernel32.FlushInstructionCache(process, base.LPVOID(remote), len(image)):
            base.win_error("刷新 Apt 探针指令缓存")
        protect_write(process, HANDLER, jump.ljust(len(STOLEN), b"\x90"))
        print(f"Apt UI 线程单次刷新已布防：0x{remote:X}，指令={instruction_count}。")
    finally:
        base.kernel32.CloseHandle(process)


def status():
    session, process = base.open_saved_process(base.PROCESS_QUERY_LIMITED_INFORMATION | 0x0010)
    try:
        if not session.get("apt_update_probe"):
            raise RuntimeError("当前会话没有 Apt 调用探针")
        remote = int(session["apt_update_probe"])
        total, last, count, frames, refreshes, result = struct.unpack(
            "<6I", base.read_memory(process, remote + TOTAL_OFFSET, 24),
        )
        print(
            f"Apt 通用调用={total}，最近对象=0x{last:08X}，记录={count}，"
            f"GameSetup 帧={frames}，UI 线程刷新={refreshes}，返回=0x{result:08X}"
        )
        count = min(count, MAX_RECORDS)
        raw = base.read_memory(process, remote + RECORDS_OFFSET, count * RECORD_SIZE)
        for index in range(count):
            this_pointer, argument0, argument1 = struct.unpack_from("<3I", raw, index * RECORD_SIZE)
            print(
                f"  {index:02d}: 对象=0x{this_pointer:08X}，"
                f"参数0=0x{argument0:08X}，参数1=0x{argument1:08X}"
            )
    finally:
        base.kernel32.CloseHandle(process)


def disassemble():
    remote = 0x10000000
    image, count = build(remote)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    lines = [f"probe_base=0x{remote:X}", f"size={len(image)}", f"instructions={count}", ""]
    for instruction in md.disasm(image[:TOTAL_OFFSET], remote):
        lines.append(
            f"0x{instruction.address:X}: {instruction.bytes.hex(' '):<24} "
            f"{instruction.mnemonic} {instruction.op_str}"
        )
    output = ROOT / "apt_update_probe_disassembly.txt"
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    (ROOT / "apt_update_probe.bin").write_bytes(image)
    print(f"Apt 调用探针静态生成成功：{len(image)} 字节，{count} 条指令")
    print(f"反汇编校验：{output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "upgrade", "status", "disassemble"))
    args = parser.parse_args()
    if args.action == "prepare":
        prepare()
    elif args.action == "upgrade":
        upgrade()
    elif args.action == "status":
        status()
    else:
        disassemble()


if __name__ == "__main__":
    main()
