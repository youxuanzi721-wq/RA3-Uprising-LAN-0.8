# -*- coding: utf-8 -*-
"""在工作区测试进程内验证原生基础房间与 LAN 槽位构造，不触碰正式目录。"""
import argparse
import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
import lan_return_injector as base

NATIVE_GAMEINFO_CTOR = 0x64E080
NATIVE_SLOT_CTOR = 0x646DD0
NATIVE_SLOT_BASE_VTABLE = 0xBFA7B8
GAMEINFO_PATCH_POINTER = 0x1866C64
SLOT_PATCH_POINTER = 0x1866CF4
ROOM_SIZE = 0x40C
RESULT_OFFSET = 0x400
ROOM_OFFSET = 0x500
REMOTE_SIZE = 0x1000

ASSEMBLY = r"""
thread_entry:
    push ebp
    mov ebp, esp
    mov ecx, ROOM_BUFFER
    call room_ctor
    mov dword ptr [RESULT_BUFFER], eax
    mov dword ptr [RESULT_BUFFER + 4], 1
    xor eax, eax
    pop ebp
    ret

room_ctor:
    push ebx
    push ebp
    push esi
    push edi
    mov edi, ecx
    mov eax, NATIVE_GAMEINFO_CTOR
    call eax
    lea ebp, [edi + 0xFC]
    mov ebx, 6
room_slot_loop:
    mov ecx, ebp
    call slot_ctor
    mov eax, ebp
    mov edx, 6
    sub edx, ebx
    shl edx, 2
    mov dword ptr [edi + edx + 4], eax
    add ebp, 0x80
    dec ebx
    jne room_slot_loop
    mov dword ptr [edi + 0x3FC], 0
    mov dword ptr [edi + 0x400], 0
    mov dword ptr [edi + 0x404], 0
    mov byte ptr [edi + 0x408], 0
    mov eax, edi
    pop edi
    pop esi
    pop ebp
    pop ebx
    ret

slot_ctor:
    push esi
    mov esi, ecx
    mov dword ptr [esi], NATIVE_SLOT_BASE_VTABLE
    push edi
    xor edi, edi
    mov dword ptr [esi + 0x30], edi
    mov dword ptr [esi + 0x34], edi
    mov dword ptr [esi + 0x38], edi
    mov word ptr [esi + 0x3C], di
    mov dword ptr [esi + 0x58], edi
    mov eax, NATIVE_SLOT_CTOR
    call eax
    mov dword ptr [esi], NATIVE_SLOT_BASE_VTABLE
    mov dword ptr [esi + 0x5C], edi
    mov dword ptr [esi + 0x60], edi
    mov dword ptr [esi + 0x64], edi
    mov dword ptr [esi + 0x68], edi
    mov dword ptr [esi + 0x6C], edi
    mov dword ptr [esi + 0x70], edi
    mov word ptr [esi + 0x74], di
    mov dword ptr [esi + 0x78], edi
    mov dword ptr [esi + 0x7C], edi
    mov eax, esi
    pop edi
    pop esi
    ret
"""

base.kernel32.CreateRemoteThread.argtypes = [
    wintypes.HANDLE, base.LPVOID, base.SIZE_T, base.LPVOID,
    base.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
]
base.kernel32.CreateRemoteThread.restype = wintypes.HANDLE
base.kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
base.kernel32.WaitForSingleObject.restype = wintypes.DWORD
base.kernel32.GetExitCodeThread.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
base.kernel32.GetExitCodeThread.restype = wintypes.BOOL


def build(remote):
    replacements = {
        "ROOM_BUFFER": f"0x{remote + ROOM_OFFSET:X}",
        "RESULT_BUFFER": f"0x{remote + RESULT_OFFSET:X}",
        "NATIVE_GAMEINFO_CTOR": f"0x{NATIVE_GAMEINFO_CTOR:X}",
        "NATIVE_SLOT_CTOR": f"0x{NATIVE_SLOT_CTOR:X}",
        "NATIVE_SLOT_BASE_VTABLE": f"0x{NATIVE_SLOT_BASE_VTABLE:X}",
    }
    lines = []
    for raw in ASSEMBLY.splitlines():
        line = raw.strip()
        if not line:
            continue
        for name, value in replacements.items():
            line = line.replace(name, value)
        lines.append(line)
    code, count = Ks(KS_ARCH_X86, KS_MODE_32).asm("\n".join(lines), remote)
    raw = bytes(code)
    assert len(raw) < RESULT_OFFSET
    return raw, count


def inspect(process):
    gameinfo_bytes = base.read_memory(process, NATIVE_GAMEINFO_CTOR, 16)
    slot_bytes = base.read_memory(process, NATIVE_SLOT_CTOR, 20)
    gameinfo_patch = struct.unpack("<I", base.read_memory(process, GAMEINFO_PATCH_POINTER, 4))[0]
    slot_patch = struct.unpack("<I", base.read_memory(process, SLOT_PATCH_POINTER, 4))[0]
    print(f"基础房间入口={gameinfo_bytes.hex(' ')}，跳板=0x{gameinfo_patch:08X}")
    print(f"基础槽位入口={slot_bytes.hex(' ')}，跳板=0x{slot_patch:08X}")
    if gameinfo_bytes[:6] != b"\x53\x33\xDB\x56\x8B\xF1":
        raise RuntimeError("基础房间构造器入口与静态分析不一致")
    if slot_bytes[:6] != b"\x83\xEC\x08\x53\x56\x8B":
        raise RuntimeError("基础槽位构造器入口与静态分析不一致")
    for label, address in (("房间", gameinfo_patch), ("槽位", slot_patch)):
        if not address:
            raise RuntimeError(f"{label}构造器跳板为空，不能安全调用")
        target = base.read_memory(process, address, 16)
        print(f"{label}跳板代码 0x{address:08X}={target.hex(' ')}")


def run_probe():
    session, process = base.open_saved_process()
    remote = 0
    thread = None
    try:
        inspect(process)
        remote = base.kernel32.VirtualAllocEx(
            process, None, REMOTE_SIZE, base.MEM_COMMIT | base.MEM_RESERVE,
            base.PAGE_EXECUTE_READWRITE,
        )
        if not remote:
            base.win_error("分配原生房间验证页")
        remote = int(remote)
        code, instruction_count = build(remote)
        base.write_memory(process, remote, code)
        thread_id = wintypes.DWORD()
        thread = base.kernel32.CreateRemoteThread(
            process, None, 0, base.LPVOID(remote), None, 0, ctypes.byref(thread_id),
        )
        if not thread:
            base.win_error("创建原生房间验证线程")
        wait = base.kernel32.WaitForSingleObject(thread, 5000)
        if wait != 0:
            raise RuntimeError(f"原生房间构造未在 5 秒内返回，等待结果=0x{wait:X}；请关闭游戏后再排查")
        exit_code = wintypes.DWORD()
        if not base.kernel32.GetExitCodeThread(thread, ctypes.byref(exit_code)):
            base.win_error("读取原生房间验证线程返回值")
        result = base.read_memory(process, remote + RESULT_OFFSET, 8)
        room_address, completed = struct.unpack("<2I", result)
        if completed != 1 or room_address != remote + ROOM_OFFSET:
            raise RuntimeError(f"房间构造结果无效：{result.hex(' ')}")
        room = base.read_memory(process, room_address, ROOM_SIZE)
        slot_pointers = struct.unpack_from("<6I", room, 4)
        expected = tuple(room_address + 0xFC + index * 0x80 for index in range(6))
        if slot_pointers != expected:
            raise RuntimeError(f"槽位指针不匹配：{[hex(x) for x in slot_pointers]}")
        slot_vtables = [struct.unpack_from("<I", room, 0xFC + index * 0x80)[0] for index in range(6)]
        if any(value != NATIVE_SLOT_BASE_VTABLE for value in slot_vtables):
            raise RuntimeError(f"槽位基础虚表不匹配：{[hex(x) for x in slot_vtables]}")
        report = {
            "pid": session["pid"],
            "remote_base": f"0x{remote:X}",
            "instructions": instruction_count,
            "thread_exit_code": exit_code.value,
            "room_address": f"0x{room_address:X}",
            "room_vtable": f"0x{struct.unpack_from('<I', room, 0)[0]:X}",
            "slot_pointers": [f"0x{x:X}" for x in slot_pointers],
            "slot_vtables": [f"0x{x:X}" for x in slot_vtables],
            "scope": "共享基础房间与 6 个 LAN 槽位构造验证；不是完整房间管理器",
        }
        output = ROOT / "capture" / "native_room_probe.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        (ROOT / "capture" / "native_room_probe.bin").write_bytes(room)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        print("原生布局构造验证通过；尚未实现 LAN 派生虚表、房间发现或加入。")
    finally:
        if thread:
            base.kernel32.CloseHandle(thread)
        base.kernel32.CloseHandle(process)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inspect", "build", "run"))
    args = parser.parse_args()
    if args.action == "build":
        code, count = build(0x10000000)
        (ROOT / "native_room_probe.bin").write_bytes(code)
        print(f"静态生成成功：{len(code)} 字节，{count} 条指令")
    elif args.action == "inspect":
        session, process = base.open_saved_process(base.PROCESS_QUERY_LIMITED_INFORMATION | 0x0010)
        try:
            print(f"PID={session['pid']}")
            inspect(process)
        finally:
            base.kernel32.CloseHandle(process)
    else:
        run_probe()


if __name__ == "__main__":
    main()
