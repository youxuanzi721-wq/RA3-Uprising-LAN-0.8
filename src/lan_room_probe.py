# -*- coding: utf-8 -*-
"""生成并验证完整 LAN 玩家槽／房间虚表，仅在测试副本进程内运行。"""
import argparse
import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
sys.path.insert(0, str(ROOT.parent / "UprisingNetworkScan"))
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
import compare_network_core as core
import native_room_probe as native

base = native.base
RESULT_OFFSET = 0x1800
ROOM1_OFFSET = 0x1900
ROOM2_OFFSET = 0x2400
VTABLE_OFFSET = 0x2000
NAME_OFFSET = 0x2100
SCRATCH_OFFSET = 0x2200
REMOTE_SIZE = 0x3000
ROOM_SIZE = 0x40C
LAN_NAME = b"LANGameInfo\0"
assert ROOM1_OFFSET + ROOM_SIZE <= VTABLE_OFFSET
assert SCRATCH_OFFSET + 0x20 <= ROOM2_OFFSET
assert ROOM2_OFFSET + ROOM_SIZE <= REMOTE_SIZE

NATIVE = {
    "NATIVE_GAMEINFO_CTOR": 0x64E080,
    "NATIVE_SLOT_CTOR": 0x646DD0,
    "NATIVE_GAMEINFO_DTOR": 0x646860,
    "NATIVE_STRING_DTOR": 0x4D1EC0,
    "NATIVE_WSTRING_DTOR": 0x4D1840,
    "NATIVE_STRING_COPY": 0x4D1E80,
    # 实机跳转表与 IDA 交叉确认：4D3130 为窄字符串赋值；4D3530 经 wcslen 走宽字符串赋值。
    "NATIVE_ASSIGN_WIDE": 0x4D3530,
    "NATIVE_ASSIGN_NARROW": 0x4D3130,
    "NATIVE_FREE": 0x4169C0,
    "NATIVE_BASE_SLOT_VTABLE": 0xBF47D4,
    "NATIVE_EMPTY_OBJECT": 0xCEB700,
}

# 前 9 项是 LAN 玩家槽接口，后 37 项是 LAN 房间接口。
VTABLE_METHODS = (
    "slot_dtor", "ret_stub", "0x54F950", "0x63CC50", "slot_ctor",
    "mov_ecx_ret", "zero_ret", "zero_ret", "0x646910",
    "room_dtor", "ret_stub", "name_getter", "0x63A7D0", "mov_ecx_ret",
    "zero_ret", "count_human_players", "0x63C940", "0x646910", "0x666120",
    "0x646A80", "0x63CA60", "find_local_slot", "clear_ai_slots", "0x637010",
    "0x65BA20", "0x65BF10", "0x63CA90", "0x63CAE0", "zero_ret",
    "get_slot30_string", "ret_stub", "zero_al_ret", "ret4_stub", "assign_empty_wide",
    "ret4_stub", "assign_empty_narrow", "ret4_stub", "zero_ret", "ret4_stub",
    "return_empty_object", "ret4_stub", "return_empty_object", "0x65C060",
    "0x637060", "zero_al_ret", "get_room404_string",
)
assert len(VTABLE_METHODS) == 46

ASSEMBLY = r"""
thread_entry:
    push ebp
    mov ebp, esp
    call init_vtable

    mov ecx, ROOM1_BUFFER
    call room_ctor
    mov dword ptr [RESULT_BUFFER], eax
    mov dword ptr [RESULT_BUFFER + 0x24], 1
    cmp dword ptr [RESULT_BUFFER + 0x28], 1
    je thread_success

    mov ecx, eax
    mov edx, dword ptr [ecx]
    mov edx, dword ptr [edx + 0x20]
    call edx
    mov dword ptr [RESULT_BUFFER + 0x24], 2
    cmp dword ptr [RESULT_BUFFER + 0x28], 2
    je thread_success

    mov ecx, ROOM1_BUFFER
    mov edx, dword ptr [ecx]
    mov edx, dword ptr [edx + 8]
    call edx
    mov dword ptr [RESULT_BUFFER + 8], eax
    mov dword ptr [RESULT_BUFFER + 0x24], 3
    cmp dword ptr [RESULT_BUFFER + 0x28], 3
    je thread_success

    mov ecx, ROOM1_BUFFER
    mov edx, dword ptr [ecx]
    mov edx, dword ptr [edx + 0x18]
    call edx
    mov dword ptr [RESULT_BUFFER + 0xC], eax
    mov dword ptr [RESULT_BUFFER + 0x24], 4
    cmp dword ptr [RESULT_BUFFER + 0x28], 4
    je thread_success

    mov ecx, ROOM1_BUFFER
    mov edx, dword ptr [ecx]
    mov edx, dword ptr [edx + 0x1C]
    call edx
    mov dword ptr [RESULT_BUFFER + 0x10], eax
    mov dword ptr [RESULT_BUFFER + 0x24], 5
    cmp dword ptr [RESULT_BUFFER + 0x28], 5
    je thread_success

    mov ecx, ROOM1_BUFFER
    mov edx, dword ptr [ecx]
    mov edx, dword ptr [edx + 0x2C]
    call edx
    mov dword ptr [RESULT_BUFFER + 0x14], eax
    mov dword ptr [RESULT_BUFFER + 0x24], 6
    cmp dword ptr [RESULT_BUFFER + 0x28], 6
    je thread_success

    mov ecx, ROOM1_BUFFER
    mov edx, dword ptr [ecx]
    mov edx, dword ptr [edx + 0x30]
    call edx
    mov dword ptr [RESULT_BUFFER + 0x18], eax
    mov dword ptr [RESULT_BUFFER + 0x24], 7
    cmp dword ptr [RESULT_BUFFER + 0x28], 7
    je thread_success

    mov ecx, ROOM1_BUFFER
    mov edx, dword ptr [ecx]
    mov edx, dword ptr [edx + 0x34]
    call edx
    mov dword ptr [RESULT_BUFFER + 0x24], 8
    cmp dword ptr [RESULT_BUFFER + 0x28], 8
    je thread_success

    mov ecx, ROOM2_BUFFER
    call room_ctor
    mov dword ptr [RESULT_BUFFER + 0x1C], eax
    mov dword ptr [RESULT_BUFFER + 0x24], 9
    cmp dword ptr [RESULT_BUFFER + 0x28], 9
    je thread_success

    mov ecx, eax
    mov edx, dword ptr [ecx]
    mov edx, dword ptr [edx]
    push 0
    call edx
    mov dword ptr [RESULT_BUFFER + 0x20], eax
    mov dword ptr [RESULT_BUFFER + 0x24], 10
thread_success:
    mov dword ptr [RESULT_BUFFER + 4], 1
    xor eax, eax
    pop ebp
    ret

init_vtable:
    ret

room_ctor:
    push ebx
    push ebp
    push esi
    push edi
    mov edi, ecx
    mov eax, NATIVE_GAMEINFO_CTOR
    call eax
    mov dword ptr [edi], lan_vtable + 0x24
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
    mov dword ptr [esi], 0xBFA7B8
    push edi
    xor edi, edi
    mov dword ptr [esi + 0x30], edi
    mov dword ptr [esi + 0x34], edi
    mov dword ptr [esi + 0x38], edi
    mov word ptr [esi + 0x3C], di
    mov dword ptr [esi + 0x58], edi
    mov eax, NATIVE_SLOT_CTOR
    call eax
    mov dword ptr [esi], lan_vtable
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

slot_dtor:
    push esi
    mov esi, ecx
    push edi
    lea ecx, [esi + 0x78]
    mov eax, NATIVE_WSTRING_DTOR
    call eax
    lea edi, [esi + 0x5C]
    lea ecx, [edi + 8]
    mov eax, NATIVE_STRING_DTOR
    call eax
    lea ecx, [edi + 4]
    mov eax, NATIVE_STRING_DTOR
    call eax
    mov ecx, edi
    mov eax, NATIVE_STRING_DTOR
    call eax
    lea ecx, [esi + 0x58]
    mov eax, NATIVE_WSTRING_DTOR
    call eax
    lea ecx, [esi + 0x34]
    mov eax, NATIVE_STRING_DTOR
    call eax
    lea ecx, [esi + 0x30]
    mov eax, NATIVE_WSTRING_DTOR
    call eax
    test byte ptr [esp + 0xC], 1
    mov dword ptr [esi], NATIVE_BASE_SLOT_VTABLE
    je slot_dtor_done
    push esi
    mov eax, NATIVE_FREE
    call eax
    add esp, 4
slot_dtor_done:
    mov eax, esi
    pop edi
    pop esi
    ret 4

room_dtor:
    push esi
    mov esi, ecx
    call room_destroy
    test byte ptr [esp + 8], 1
    je room_dtor_done
    push esi
    mov eax, NATIVE_FREE
    call eax
    add esp, 4
room_dtor_done:
    mov eax, esi
    pop esi
    ret 4

room_destroy:
    push ebx
    push ebp
    push esi
    push edi
    mov ebp, ecx
    lea ecx, [ebp + 0x404]
    mov eax, NATIVE_STRING_DTOR
    call eax
    lea edi, [ebp + 0xFC]
    mov ebx, 6
room_destroy_loop:
    mov ecx, edi
    push 0
    call slot_dtor
    add edi, 0x80
    dec ebx
    jne room_destroy_loop
    mov ecx, ebp
    mov eax, NATIVE_GAMEINFO_DTOR
    call eax
    mov eax, ebp
    pop edi
    pop esi
    pop ebp
    pop ebx
    ret

name_getter:
    mov eax, NAME_STRING
    ret

find_local_slot:
    or eax, 0xFFFFFFFF
    cmp byte ptr [ecx + 0x2C], 0
    je find_local_done
    push esi
    push edi
    xor esi, esi
    mov edi, ecx
find_local_loop:
    mov edx, dword ptr [edi + esi * 4 + 4]
    test edx, edx
    je find_local_next
    cmp dword ptr [edx + 4], 6
    jne find_local_next
    mov ecx, dword ptr [edi + 0x30]
    cmp dword ptr [edx + 0x38], ecx
    jne find_local_next
    mov cx, word ptr [edi + 0x3C]
    cmp word ptr [edx + 0x3C], cx
    je find_local_match
    ; 原版 62CCB0 的第二分支：开局预备会把真人槽位端口加 8。
    add cx, 8
    cmp word ptr [edx + 0x3C], cx
    jne find_local_next
find_local_match:
    mov eax, esi
    jmp find_local_return
find_local_next:
    inc esi
    cmp esi, 6
    jl find_local_loop
    or eax, 0xFFFFFFFF
find_local_return:
    pop edi
    pop esi
find_local_done:
    ret

clear_ai_slots:
    push esi
    mov esi, ecx
    ; 原版 633650 先通过管理器 +0x7C 清除开局／就绪状态。
    mov ecx, dword ptr [0xCF7324]
    test ecx, ecx
    je clear_ai_manager_done
    mov eax, dword ptr [ecx]
    mov eax, dword ptr [eax + 0x7C]
    call eax
clear_ai_manager_done:
    xor eax, eax
clear_ai_loop:
    mov edx, dword ptr [esi + eax * 4 + 4]
    test edx, edx
    je clear_ai_next
    cmp dword ptr [edx + 4], 6
    jne clear_ai_next
    mov byte ptr [edx + 8], 0
clear_ai_next:
    inc eax
    cmp eax, 6
    jl clear_ai_loop
    pop esi
    ret

get_slot30_string:
    push esi
    mov esi, dword ptr [esp + 8]
    add ecx, 0x12C
    push ecx
    mov ecx, esi
    mov eax, NATIVE_STRING_COPY
    call eax
    mov eax, esi
    pop esi
    ret 4

get_room404_string:
    push esi
    mov esi, dword ptr [esp + 8]
    add ecx, 0x404
    push ecx
    mov ecx, esi
    mov eax, NATIVE_STRING_COPY
    call eax
    mov eax, esi
    pop esi
    ret 4

assign_empty_wide:
    push esi
    mov esi, dword ptr [esp + 8]
    push EMPTY_WIDE
    mov ecx, esi
    mov eax, NATIVE_ASSIGN_WIDE
    call eax
    mov eax, esi
    pop esi
    ret 4

assign_empty_narrow:
    push esi
    mov esi, dword ptr [esp + 8]
    push EMPTY_NARROW
    mov ecx, esi
    mov eax, NATIVE_ASSIGN_NARROW
    call eax
    mov eax, esi
    pop esi
    ret 4

return_empty_object:
    mov eax, NATIVE_EMPTY_OBJECT
    ret

mov_ecx_ret:
    mov eax, ecx
    ret
zero_ret:
    xor eax, eax
    ret
zero_al_ret:
    xor al, al
    ret
ret_stub:
    ret
ret4_stub:
    ret 4

count_human_players:
"""


def original_count_human_bytes():
    """读取随补丁附带并已校验的 162 字节原生函数，无需原版安装。"""
    raw = (ROOT / "data" / "original_count_human_632610.bin").read_bytes()
    assert len(raw) == 162 and raw[-1] == 0xC3
    return raw


def build(remote):
    replacements = {
        "RESULT_BUFFER": f"0x{remote + RESULT_OFFSET:X}",
        "ROOM1_BUFFER": f"0x{remote + ROOM1_OFFSET:X}",
        "ROOM2_BUFFER": f"0x{remote + ROOM2_OFFSET:X}",
        "NAME_STRING": f"0x{remote + NAME_OFFSET:X}",
        "EMPTY_WIDE": f"0x{remote + SCRATCH_OFFSET:X}",
        "EMPTY_NARROW": f"0x{remote + SCRATCH_OFFSET + 0x10:X}",
        "lan_vtable": f"0x{remote + VTABLE_OFFSET:X}",
        **{name: f"0x{value:X}" for name, value in NATIVE.items()},
    }
    lines = []
    for raw in ASSEMBLY.splitlines():
        line = raw.strip()
        if not line:
            continue
        for name, value in replacements.items():
            line = line.replace(name, value)
        lines.append(line)
    count_human = original_count_human_bytes()
    for offset in range(0, len(count_human), 16):
        lines.append("    .byte " + ", ".join(f"0x{x:02X}" for x in count_human[offset:offset + 16]))
    init_lines = []
    for index, method in enumerate(VTABLE_METHODS):
        init_lines.append(f"mov dword ptr [0x{remote + VTABLE_OFFSET + index * 4:X}], {method}")
    init_lines.append("ret")
    source = "\n".join(lines)
    needle = "init_vtable:\nret"
    assert needle in source, "init_vtable 占位函数未找到"
    source = source.replace(needle, "init_vtable:\n" + "\n".join(init_lines), 1)
    code, count = Ks(KS_ARCH_X86, KS_MODE_32).asm(source, remote)
    raw = bytes(code)
    assert len(raw) < RESULT_OFFSET, f"代码过大：0x{len(raw):X}"

    # 静态确认 46 个槽位各有一次非零立即数写入，避免实机时才发现初始化未执行。
    disassembler = core.Cs(core.CS_ARCH_X86, core.CS_MODE_32)
    disassembler.detail = True
    writes = {}
    for instruction in disassembler.disasm(raw, remote):
        if instruction.mnemonic != "mov" or len(instruction.operands) != 2:
            continue
        destination, value = instruction.operands
        if destination.type != core.X86_OP_MEM or value.type != core.X86_OP_IMM:
            continue
        memory = destination.mem
        if memory.segment or memory.base or memory.index:
            continue
        offset = memory.disp - (remote + VTABLE_OFFSET)
        if not 0 <= offset < len(VTABLE_METHODS) * 4 or offset % 4:
            continue
        index = offset // 4
        assert index not in writes, f"虚表第 {index} 项被重复写入"
        assert value.imm != 0, f"虚表第 {index} 项被写为零"
        writes[index] = value.imm
    missing = sorted(set(range(len(VTABLE_METHODS))) - set(writes))
    assert not missing, f"虚表缺少初始化写入：{missing}"
    assert len(writes) == len(VTABLE_METHODS), "虚表初始化写入数量不是 46"
    return raw, count


def run_probe(phase):
    if not 1 <= phase <= 10:
        raise ValueError("阶段必须为 1 到 10")
    session, process = base.open_saved_process()
    thread = None
    try:
        native.inspect(process)
        remote = base.kernel32.VirtualAllocEx(
            process, None, REMOTE_SIZE, base.MEM_COMMIT | base.MEM_RESERVE,
            base.PAGE_EXECUTE_READWRITE,
        )
        if not remote:
            base.win_error("分配 LAN 虚表验证页")
        remote = int(remote)
        code, instruction_count = build(remote)
        base.write_memory(process, remote, code)
        base.write_memory(process, remote + NAME_OFFSET, LAN_NAME)
        base.write_memory(process, remote + RESULT_OFFSET + 0x28, struct.pack("<I", phase))
        request = {"pid": session["pid"], "remote_base": f"0x{remote:X}", "requested_phase": phase}
        capture = ROOT / "capture"
        capture.mkdir(parents=True, exist_ok=True)
        (capture / "lan_room_probe_request.json").write_text(
            json.dumps(request, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(f"开始 LAN 虚表阶段 {phase}，PID={session['pid']}，远程页=0x{remote:X}", flush=True)
        thread_id = wintypes.DWORD()
        thread = base.kernel32.CreateRemoteThread(
            process, None, 0, base.LPVOID(remote), None, 0, ctypes.byref(thread_id),
        )
        if not thread:
            base.win_error("创建 LAN 虚表验证线程")
        wait = base.kernel32.WaitForSingleObject(thread, 8000)
        if wait != 0:
            raise RuntimeError(f"阶段 {phase} 未在 8 秒内返回，等待结果=0x{wait:X}；请关闭游戏后再排查")
        exit_code = wintypes.DWORD()
        if not base.kernel32.GetExitCodeThread(thread, ctypes.byref(exit_code)):
            base.win_error("读取 LAN 虚表验证线程返回值")
        if exit_code.value != 0:
            raise RuntimeError(f"阶段 {phase} 的验证线程异常返回：0x{exit_code.value:08X}")
        result_raw = base.read_memory(process, remote + RESULT_OFFSET, 0x2C)
        (
            room1, completed, name, humans, players, is_local, local_index,
            room2, destroyed, stage, requested,
        ) = struct.unpack("<11I", result_raw)
        if completed != 1 or stage != phase or requested != phase or room1 != remote + ROOM1_OFFSET:
            raise RuntimeError(f"阶段 {phase} 返回结果无效：{result_raw.hex(' ')}")
        if phase >= 3 and (name != remote + NAME_OFFSET or base.read_memory(process, name, len(LAN_NAME)) != LAN_NAME):
            raise RuntimeError("LAN 名称 getter 返回错误")
        if phase >= 9 and room2 != remote + ROOM2_OFFSET:
            raise RuntimeError("第二个房间构造地址错误")
        if phase >= 10 and destroyed != room2:
            raise RuntimeError("析构验证没有返回原房间地址")
        room1_raw = base.read_memory(process, room1, ROOM_SIZE)
        expected_room_vtable = remote + VTABLE_OFFSET + 0x24
        expected_slot_vtable = remote + VTABLE_OFFSET
        if struct.unpack_from("<I", room1_raw, 0)[0] != expected_room_vtable:
            raise RuntimeError("活动房间未使用 LAN 派生虚表")
        slot_pointers = struct.unpack_from("<6I", room1_raw, 4)
        expected_slots = tuple(room1 + 0xFC + index * 0x80 for index in range(6))
        if slot_pointers != expected_slots:
            raise RuntimeError("活动房间槽位指针错误")
        for index in range(6):
            if struct.unpack_from("<I", room1_raw, 0xFC + index * 0x80)[0] != expected_slot_vtable:
                raise RuntimeError(f"活动槽位 {index} 未使用 LAN 派生虚表")
        vtable_raw = base.read_memory(process, remote + VTABLE_OFFSET, 46 * 4)
        (ROOT / "capture" / f"lan_room_vtable_phase_{phase}.bin").write_bytes(vtable_raw)
        methods = struct.unpack("<46I", vtable_raw)
        empty = [index for index, value in enumerate(methods) if value == 0]
        if empty:
            raise RuntimeError(f"LAN 虚表仍有空项：{empty}；当前值={[hex(x) for x in methods]}")
        report = {
            "pid": session["pid"], "remote_base": f"0x{remote:X}", "phase": phase,
            "instructions": instruction_count, "vtable_entries": len(methods),
            "room1": f"0x{room1:X}", "room1_vtable": f"0x{expected_room_vtable:X}",
            "slot_vtable": f"0x{expected_slot_vtable:X}",
            "name": "LANGameInfo" if phase >= 3 else None,
            "human_count": humans if phase >= 4 else None,
            "player_count": players if phase >= 5 else None,
            "is_local": is_local if phase >= 6 else None,
            "local_index": struct.unpack("<i", struct.pack("<I", local_index))[0] if phase >= 7 else None,
            "room2_destructor_return": f"0x{destroyed:X}" if phase >= 10 else None,
            "scope": "分阶段 LAN 虚表验证；尚未接入广播或真实开局",
        }
        output = capture / f"lan_room_vtable_phase_{phase}.json"
        output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        (capture / f"lan_room_vtable_phase_{phase}.bin").write_bytes(vtable_raw)
        (capture / f"lan_room_active_phase_{phase}.bin").write_bytes(room1_raw)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        print(f"LAN 虚表阶段 {phase} 验证通过；尚未实现网络发现、加入或开局。")
    finally:
        if thread:
            base.kernel32.CloseHandle(thread)
        base.kernel32.CloseHandle(process)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "run"))
    parser.add_argument("--phase", type=int, default=10)
    args = parser.parse_args()
    if args.action == "build":
        code, count = build(0x10000000)
        (ROOT / "lan_room_probe.bin").write_bytes(code)
        print(f"静态生成成功：{len(code)} 字节，{count} 条指令，虚表 46 项")
    else:
        run_probe(args.phase)


if __name__ == "__main__":
    main()
