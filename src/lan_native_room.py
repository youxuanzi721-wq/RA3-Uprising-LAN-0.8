# -*- coding: utf-8 -*-
"""在已验证的 LAN 房间对象上准备本地主机槽位，不调用原版缺失的管理器。"""
from pathlib import Path
import json
import struct
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

import lan_room_probe as room

INIT_ENTRY_OFFSET = 0x00
PREPARE_ENTRY_OFFSET = 0x10
DESTROY_ENTRY_OFFSET = 0x20
ROOM_CTOR_ENTRY_OFFSET = 0x30
REMOTE_SIZE = 0x5000
ROOM_SIZE = room.ROOM_SIZE
DATA = {
    "room_pointer": room.RESULT_OFFSET,
    "prepare_stage": room.RESULT_OFFSET + 4,
    "prepare_count": room.RESULT_OFFSET + 8,
    "destroy_count": room.RESULT_OFFSET + 0xC,
}

NATIVE = {
    **room.NATIVE,
    "NATIVE_SET_COLOR": 0x636EE0,
    "NATIVE_SET_FACTION": 0x637260,
    "NATIVE_FACTION_MANAGER": 0xCFC738,
    "NATIVE_SET_TEAM": 0x646AE0,
    "NATIVE_SET_START_POSITION": 0x646C20,
}

MANAGER_CODE_OFFSET = 0x2810
MANAGER_ACTIVATE_OFFSET = MANAGER_CODE_OFFSET
MANAGER_DEACTIVATE_OFFSET = MANAGER_CODE_OFFSET + 0x10
MANAGER_GET_ROOM_OFFSET = MANAGER_CODE_OFFSET + 0x20
MANAGER_GET_IDENTITY_OFFSET = MANAGER_CODE_OFFSET + 0x30
MANAGER_NOTIFY_OFFSET = MANAGER_CODE_OFFSET + 0x40
MANAGER_OBJECT_OFFSET = 0x2900
MANAGER_IDENTITY_OFFSET = MANAGER_OBJECT_OFFSET + 0x60
MANAGER_VTABLE_OFFSET = 0x2A00
MANAGER_BLOCK_END = 0x2B00
MANAGER_TRACE_CODE_OFFSET = 0x2B00
MANAGER_ACTIVATE_IMPL_OFFSET = MANAGER_TRACE_CODE_OFFSET
MANAGER_TRACE_LAST_OFFSET = 0x3F00
MANAGER_TRACE_LAST_CALLER = 0x3F04
MANAGER_TRACE_COUNT = 0x3F08
MANAGER_IMAGE_END = 0x4000
MANAGER_GLOBAL = 0xCF7324
MANAGER_NATIVE_ROOM_GLOBAL = 0xCF7328
MANAGER_ACTIVE_ROOM_GLOBAL = 0xCF734C
MANAGER_TRANSPORT_SIZE = 0x41130
NATIVE_ALLOC = 0x416930
NATIVE_TRANSPORT_CTOR = 0x638980
NATIVE_LOCAL_IPV4_QUERY = 0x6472B0
NATIVE_IP_LIST_CONTEXT_DTOR = 0x65D9E0
NATIVE_TRANSPORT_BIND = 0x640340
NATIVE_PORT_BASE = 8086
NATIVE_PORT_LIMIT = 0x1F9E
MANAGER_ORIGINAL_VTABLE = 0xC15DE0
MANAGER_PORT_BASE = 0x10000000
MANAGER_PORT_MANIFEST = ROOT / "lan_manager_port_manifest.json"
ENABLE_MANAGER_ADAPTER = True
TRACE_MANAGER_CALLS = True

MANAGER_ASSEMBLY = r"""
    jmp manager_activate
    .space 14, 0x90
    jmp manager_deactivate
    .space 14, 0x90
    mov eax, dword ptr [ROOM_POINTER]
    ret
    .space 10, 0x90
    mov eax, MANAGER_IDENTITY
    ret
    .space 10, 0x90
    xor eax, eax
    ret
    .space 13, 0x90
manager_deactivate:
    cmp dword ptr [MANAGER_GLOBAL], MANAGER_OBJECT
    jne manager_deactivate_done
    mov dword ptr [MANAGER_GLOBAL], 0
    mov dword ptr [MANAGER_OBJECT + 0x28], 0
    mov dword ptr [MANAGER_OBJECT + 0x5C], 0
manager_deactivate_done:
    ret
manager_activate:
    jmp MANAGER_ACTIVATE_IMPL
"""

MANAGER_ACTIVATE_IMPL_ASSEMBLY = r"""
manager_activate_impl:
    push ebx
    push esi
    push edi
    mov ebx, MANAGER_OBJECT
    mov dword ptr [ebx], MANAGER_VTABLE
    mov edx, dword ptr [ROOM_POINTER]
    mov dword ptr [ebx + 0x5C], edx
    mov dword ptr [MANAGER_NATIVE_ROOM_GLOBAL], edx
    mov dword ptr [MANAGER_ACTIVE_ROOM_GLOBAL], edx
    mov dword ptr [ebx + 0x60], 0
    mov word ptr [ebx + 0x64], 0
    mov dword ptr [ebx + 0x6C], -1
    mov dword ptr [MANAGER_GLOBAL], ebx

    push MANAGER_TRANSPORT_SIZE
    mov edx, NATIVE_ALLOC
    call edx
    add esp, 4
    test eax, eax
    jz manager_activate_done
    mov ecx, eax
    mov edx, NATIVE_TRANSPORT_CTOR
    call edx
    mov dword ptr [ebx + 0x68], eax

    ; 原版 62C8F0 的 8 字节上下文：链表头为空，WSA 初始化标记为假。
    sub esp, 8
    mov ecx, esp
    mov dword ptr [ecx], 0
    mov byte ptr [ecx + 4], 0
    mov edx, NATIVE_LOCAL_IPV4_QUERY
    call edx
    mov esi, eax
    test esi, esi
    jz manager_identity_cleanup
    mov eax, dword ptr [esi + 4]
    mov dword ptr [ebx + 0x60], eax
manager_identity_cleanup:
    mov ecx, esp
    mov edx, NATIVE_IP_LIST_CONTEXT_DTOR
    call edx
    add esp, 8

    ; 无论查询成功与否都清除旧身份；失败时保持零值并跳过 UDP 绑定。
    mov edx, dword ptr [ROOM_POINTER]
    test edx, edx
    jz manager_identity_synced
    mov eax, dword ptr [ebx + 0x60]
    mov dword ptr [edx + 0x30], eax
    lea esi, [edx + 0xFC]
    mov dword ptr [esi + 0x38], eax
    xor eax, eax
    mov word ptr [edx + 0x3C], ax
    mov word ptr [esi + 0x3C], ax
manager_identity_synced:
    cmp dword ptr [ebx + 0x60], 0
    je manager_activate_done

    mov edi, NATIVE_PORT_BASE
manager_bind_loop:
    cmp edi, NATIVE_PORT_LIMIT
    jae manager_activate_done
    mov word ptr [ebx + 0x64], di
    lea eax, [ebx + 0x60]
    push eax
    mov ecx, dword ptr [ebx + 0x68]
    mov edx, NATIVE_TRANSPORT_BIND
    call edx
    test al, al
    jnz manager_bind_succeeded
    inc edi
    jmp manager_bind_loop

manager_bind_succeeded:
    ; 原生基础端口绑定成功后，同步房间和本地槽；开局链随后沿用既有 +8 调整。
    mov edx, dword ptr [ROOM_POINTER]
    test edx, edx
    jz manager_activate_done
    mov ax, word ptr [ebx + 0x64]
    mov word ptr [edx + 0x3C], ax
    lea esi, [edx + 0xFC]
    mov word ptr [esi + 0x3C], ax

manager_activate_done:
    pop edi
    pop esi
    pop ebx
    ret
"""

ENTRY_STUBS = r"""
    jmp init_vtable
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    jmp prepare_host
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    jmp destroy_host
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    jmp room_ctor
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
"""

PREPARATION = r"""
prepare_host:
    push ebx
    push ebp
    push esi
    push edi
    inc dword ptr [PREPARE_COUNT]
    mov dword ptr [PREPARE_STAGE], 1
    mov eax, dword ptr [ROOM_POINTER]
    test eax, eax
    jne prepare_existing

    call init_vtable
    mov dword ptr [PREPARE_STAGE], 2
    mov ecx, ROOM1_BUFFER
    call room_ctor
    test eax, eax
    jz prepare_failed
    mov ebx, eax
    mov dword ptr [ROOM_POINTER], ebx

    ; 房间虚表 +0x20 是原生初始化，不是安全占位。
    mov dword ptr [PREPARE_STAGE], 7
    mov ecx, ebx
    mov eax, dword ptr [ebx]
    mov eax, dword ptr [eax + 0x20]
    call eax
    mov dword ptr [PREPARE_STAGE], 8

    ; 网络身份由激活流程查询并填写；查询失败时保持零值，不写占位地址或端口。
    mov byte ptr [ebx + 0x2C], 1
    mov dword ptr [ebx + 0x30], 0
    mov word ptr [ebx + 0x3C], 0

    ; 直接取得槽位 0，等价于原版 62CD30(0)，避免依赖缺失的 LAN 管理器。
    lea esi, [ebx + 0xFC]
    mov eax, dword ptr [ebx + 0x30]
    mov dword ptr [esi + 0x38], eax
    mov ax, word ptr [ebx + 0x3C]
    mov word ptr [esi + 0x3C], ax
    mov dword ptr [esi + 4], 6
    mov byte ptr [esi + 8], 1
    mov dword ptr [esi + 0x40], 1
    mov dword ptr [PREPARE_STAGE], 4

    ; 原生 playerDisplayName 读取 +0x30 并按 UTF-16 比较；playerName 从 +0x34 读取窄字符。
    ; 两个长度来源不同：宽字符元数据长度必须与 wcslen 一致，否则同槽比较也会失败。
    push HOST_NAME_WIDE
    lea ecx, [esi + 0x30]
    mov eax, NATIVE_ASSIGN_WIDE
    call eax
    push HOST_NAME_NARROW
    lea ecx, [esi + 0x34]
    mov eax, NATIVE_ASSIGN_NARROW
    call eax
    mov dword ptr [PREPARE_STAGE], 5

    push 0
    mov ecx, esi
    mov eax, NATIVE_SET_COLOR
    call eax
    ; 与两版原生房间一致：本地主机槽位默认使用阵营管理器 +0x90。
    ; 当前该值为随机阵营索引，由原生开局预处理解析为可玩阵营；不能传空阵营 0。
    mov eax, dword ptr [NATIVE_FACTION_MANAGER]
    mov eax, dword ptr [eax + 0x90]
    push eax
    mov ecx, esi
    mov eax, NATIVE_SET_FACTION
    call eax
    mov dword ptr [PREPARE_STAGE], 6

    mov eax, dword ptr [esi + 0x54]
    push eax
    mov ecx, ebx
    mov eax, NATIVE_SET_TEAM
    call eax
    mov eax, dword ptr [esi + 0x50]
    push eax
    mov ecx, ebx
    mov eax, NATIVE_SET_START_POSITION
    call eax
    add dword ptr [ebx + 0x94], 1

    call MANAGER_ACTIVATE
    mov eax, MANAGER_OBJECT
    cmp dword ptr [eax + 0x28], 0
    jne prepare_registration_failed
    mov dword ptr [eax + 0x28], ebx
    mov dword ptr [ebx + 0x3FC], 0
    mov dword ptr [PREPARE_STAGE], 0x101
    mov eax, ebx
    jmp prepare_return

prepare_existing:
    call MANAGER_ACTIVATE
    mov eax, dword ptr [ROOM_POINTER]
    jmp prepare_return

prepare_registration_failed:
    mov dword ptr [PREPARE_STAGE], 0x80000002
    xor eax, eax
    jmp prepare_return

prepare_failed:
    mov dword ptr [PREPARE_STAGE], 0x80000001
    xor eax, eax

prepare_return:
    pop edi
    pop esi
    pop ebp
    pop ebx
    ret

destroy_host:
    push esi
    inc dword ptr [DESTROY_COUNT]
    mov esi, dword ptr [ROOM_POINTER]
    test esi, esi
    jz destroy_done
    mov dword ptr [PREPARE_STAGE], 0x200
    mov eax, dword ptr [MANAGER_NATIVE_ROOM_GLOBAL]
    cmp eax, esi
    jne destroy_check_active_room
    mov dword ptr [MANAGER_NATIVE_ROOM_GLOBAL], 0
destroy_check_active_room:
    mov eax, dword ptr [MANAGER_ACTIVE_ROOM_GLOBAL]
    cmp eax, esi
    jne destroy_room_globals_done
    mov dword ptr [MANAGER_ACTIVE_ROOM_GLOBAL], 0
destroy_room_globals_done:
    call MANAGER_DEACTIVATE
    push 0
    mov ecx, esi
    mov eax, dword ptr [esi]
    mov eax, dword ptr [eax]
    call eax
    mov dword ptr [ROOM_POINTER], 0
    mov dword ptr [PREPARE_STAGE], 0x201
destroy_done:
    xor eax, eax
    pop esi
    ret
"""


def manager_vtable_spec():
    """读取预提取的原版 64 项虚表目标、栈清理约定和真实移植地址。"""
    spec = json.loads((ROOT / "data" / "manager_vtable_spec.json").read_text(encoding="utf-8"))
    targets = tuple(int(value, 0) for value in spec["targets"])
    cleanup = {int(key, 0): int(value) for key, value in spec["cleanup"].items()}
    ported = {int(key, 0): int(value, 0) for key, value in spec["ported"].items()}
    assert len(targets) == 64
    assert all(value % 4 == 0 and value <= 0x100 for value in cleanup.values())
    manifest = json.loads(MANAGER_PORT_MANIFEST.read_text(encoding="utf-8"))
    assert manifest["probe_base"] == MANAGER_PORT_BASE
    manifest_ported = {
        int(source, 0): int(destination, 0)
        for source, destination in manifest["ported_functions"].items()
    }
    assert ported == manifest_ported, "预提取移植地址与管理器清单不一致"
    return targets, cleanup, ported


def build_manager(remote):
    replacements = {
        "ROOM_POINTER": f"0x{remote + DATA['room_pointer']:X}",
        "MANAGER_OBJECT": f"0x{remote + MANAGER_OBJECT_OFFSET:X}",
        "MANAGER_IDENTITY": f"0x{remote + MANAGER_IDENTITY_OFFSET:X}",
        "MANAGER_VTABLE": f"0x{remote + MANAGER_VTABLE_OFFSET:X}",
        "MANAGER_GLOBAL": f"0x{MANAGER_GLOBAL:X}",
        "MANAGER_NATIVE_ROOM_GLOBAL": f"0x{MANAGER_NATIVE_ROOM_GLOBAL:X}",
        "MANAGER_ACTIVE_ROOM_GLOBAL": f"0x{MANAGER_ACTIVE_ROOM_GLOBAL:X}",
        "MANAGER_TRANSPORT_SIZE": f"0x{MANAGER_TRANSPORT_SIZE:X}",
        "MANAGER_ACTIVATE_IMPL": f"0x{remote + MANAGER_ACTIVATE_IMPL_OFFSET:X}",
        "NATIVE_ALLOC": f"0x{NATIVE_ALLOC:X}",
        "NATIVE_TRANSPORT_CTOR": f"0x{NATIVE_TRANSPORT_CTOR:X}",
        "NATIVE_LOCAL_IPV4_QUERY": f"0x{NATIVE_LOCAL_IPV4_QUERY:X}",
        "NATIVE_IP_LIST_CONTEXT_DTOR": f"0x{NATIVE_IP_LIST_CONTEXT_DTOR:X}",
        "NATIVE_TRANSPORT_BIND": f"0x{NATIVE_TRANSPORT_BIND:X}",
        "NATIVE_PORT_BASE": f"0x{NATIVE_PORT_BASE:X}",
        "NATIVE_PORT_LIMIT": f"0x{NATIVE_PORT_LIMIT:X}",
    }
    targets, cleanup, ported = manager_vtable_spec()
    custom = {
        0xD8: remote + MANAGER_GET_ROOM_OFFSET,
        0xF8: remote + MANAGER_GET_IDENTITY_OFFSET,
    }
    missing_cleanup = sorted({
        cleanup[target]
        for offset, target in enumerate(targets)
        if offset * 4 not in custom and target not in ported and cleanup[target]
    })

    def render(source):
        lines = []
        for raw_line in source.splitlines():
            line = raw_line.split(";", 1)[0].strip()
            for name, value in replacements.items():
                line = line.replace(name, value)
            if line.startswith(".space"):
                lines.extend(["nop"] * int(line.split(",")[0].split()[1]))
            elif line:
                lines.append(line)
        return "\n".join(lines)

    ks = Ks(KS_ARCH_X86, KS_MODE_32)
    encoded, count = ks.asm(render(MANAGER_ASSEMBLY), remote + MANAGER_CODE_OFFSET)
    code = bytearray(encoded)

    # 每个导出必须真实占满 16 字节；不能只验证虚表常量，否则 NOP 会滑入下一入口。
    entry_base = remote + MANAGER_CODE_OFFSET
    entry_md = Cs(CS_ARCH_X86, CS_MODE_32)
    for offset, mnemonic in ((0x00, "jmp"), (0x10, "jmp"), (0x20, "mov"),
                             (0x30, "mov"), (0x40, "xor"), (0x50, "cmp")):
        instruction = next(entry_md.disasm(code[offset:offset + 0x10], entry_base + offset))
        assert instruction.address == entry_base + offset, f"管理器入口 +0x{offset:X} 错位"
        assert instruction.mnemonic == mnemonic, f"管理器入口 +0x{offset:X} 首指令错误"
    activate_jump = next(entry_md.disasm(code[:2], entry_base))
    deactivate_jump = next(entry_md.disasm(code[0x10:0x12], entry_base + 0x10))
    activate_target = int(activate_jump.op_str, 16)
    assert entry_base + 0x50 < activate_target < entry_base + 0x80, "激活入口目标超出短跳转布局"
    assert deactivate_jump.op_str == f"0x{entry_base + 0x50:x}", "清理入口未跳到真实函数体"
    activate_body = next(entry_md.disasm(code[activate_target - entry_base:], activate_target))
    assert activate_body.mnemonic == "jmp", "激活入口未跳到长实现 trampoline"
    assert activate_body.op_str == f"0x{remote + MANAGER_ACTIVATE_IMPL_OFFSET:x}", "激活长实现地址错误"
    for offset in (0x00, 0x10):
        assert code[offset] == 0xEB, f"管理器跳转入口 +0x{offset:X} 编码改变"
        assert all(byte == 0x90 for byte in code[offset + 2:offset + 0x10])
    for offset, instruction_size in ((0x20, 6), (0x30, 6), (0x40, 3)):
        assert code[offset + instruction_size - 1] == 0xC3, f"管理器入口 +0x{offset:X} 缺少返回"
        assert all(byte == 0x90 for byte in code[offset + instruction_size:offset + 0x10])

    safe_stubs = {0: remote + MANAGER_NOTIFY_OFFSET}
    for stack_cleanup in missing_cleanup:
        address = remote + MANAGER_CODE_OFFSET + len(code)
        source = "xor eax, eax\nret " + str(stack_cleanup)
        encoded, stub_count = ks.asm(source, address)
        code.extend(encoded)
        count += stub_count
        safe_stubs[stack_cleanup] = address
    assert len(code) <= MANAGER_OBJECT_OFFSET - MANAGER_CODE_OFFSET, "管理器适配代码越界"

    # 长激活实现与调用记录存根共用 0x2B00 起始区域，但游标必须顺序推进。
    image = bytearray(MANAGER_IMAGE_END - MANAGER_CODE_OFFSET)
    image[:len(code)] = code
    impl_address = remote + MANAGER_ACTIVATE_IMPL_OFFSET
    encoded, impl_count = ks.asm(render(MANAGER_ACTIVATE_IMPL_ASSEMBLY), impl_address)
    impl_relative = MANAGER_ACTIVATE_IMPL_OFFSET - MANAGER_CODE_OFFSET
    image[impl_relative:impl_relative + len(encoded)] = encoded
    count += impl_count
    cursor = impl_address + len(encoded)
    assert cursor <= remote + MANAGER_TRACE_LAST_OFFSET, "管理器激活长实现越界"

    vtable = []
    for offset, target in enumerate(targets):
        byte_offset = offset * 4
        if byte_offset in custom:
            address = custom[byte_offset]
        elif target in ported:
            address = ported[target]
        else:
            address = safe_stubs[cleanup[target]]
        assert address != 0, f"管理器虚表 +0x{byte_offset:X} 仍为空"
        vtable.append(address)
    if TRACE_MANAGER_CALLS:
        for byte_offset, actual in enumerate(vtable):
            byte_offset *= 4
            source = f"""
                push eax
                mov eax, dword ptr [esp + 4]
                mov dword ptr [0x{remote + MANAGER_TRACE_LAST_CALLER:X}], eax
                pop eax
                mov dword ptr [0x{remote + MANAGER_TRACE_LAST_OFFSET:X}], 0x{byte_offset:X}
                pushfd
                inc dword ptr [0x{remote + MANAGER_TRACE_COUNT:X}]
                popfd
                jmp 0x{actual:X}
            """
            encoded, stub_count = ks.asm(source, cursor)
            relative = cursor - (remote + MANAGER_CODE_OFFSET)
            image[relative:relative + len(encoded)] = encoded
            vtable[byte_offset // 4] = cursor
            cursor += len(encoded)
            count += stub_count
        assert cursor <= remote + MANAGER_TRACE_LAST_OFFSET, "管理器调用记录存根越界"
    struct.pack_into(
        "<64I", image, MANAGER_VTABLE_OFFSET - MANAGER_CODE_OFFSET, *vtable,
    )
    return bytes(image), count


def build(remote, host_name="Host"):
    if not isinstance(host_name, str):
        raise TypeError("host_name 必须是字符串")
    host_name = host_name.strip()
    if not host_name or len(host_name) > 24 or any(ord(char) < 32 for char in host_name):
        raise ValueError("玩家名必须为 1—24 个可见字符")
    narrow_name = host_name.encode("utf-8") + b"\0"
    wide_name = (host_name + "\0").encode("utf-16-le")
    if len(narrow_name) > 0x20:
        raise ValueError("玩家名的 UTF-8 编码不能超过 31 字节")
    if len(wide_name) > 0x100:
        raise ValueError("玩家名的 UTF-16 编码不能超过 255 字节")
    replacements = {
        "RESULT_BUFFER": f"0x{remote + room.RESULT_OFFSET:X}",
        "ROOM1_BUFFER": f"0x{remote + room.ROOM1_OFFSET:X}",
        "ROOM2_BUFFER": f"0x{remote + room.ROOM2_OFFSET:X}",
        "NAME_STRING": f"0x{remote + room.NAME_OFFSET:X}",
        "EMPTY_WIDE": f"0x{remote + room.SCRATCH_OFFSET:X}",
        "EMPTY_NARROW": f"0x{remote + room.SCRATCH_OFFSET + 0x10:X}",
        "HOST_NAME_NARROW": f"0x{remote + room.SCRATCH_OFFSET + 0x40:X}",
        "HOST_NAME_WIDE": f"0x{remote + room.SCRATCH_OFFSET + 0x60:X}",
        "MANAGER_ACTIVATE": f"0x{remote + MANAGER_ACTIVATE_OFFSET:X}",
        "MANAGER_DEACTIVATE": f"0x{remote + MANAGER_DEACTIVATE_OFFSET:X}",
        "MANAGER_OBJECT": f"0x{remote + MANAGER_OBJECT_OFFSET:X}",
        "MANAGER_NATIVE_ROOM_GLOBAL": f"0x{MANAGER_NATIVE_ROOM_GLOBAL:X}",
        "MANAGER_ACTIVE_ROOM_GLOBAL": f"0x{MANAGER_ACTIVE_ROOM_GLOBAL:X}",
        "lan_vtable": f"0x{remote + room.VTABLE_OFFSET:X}",
        **{name.upper(): f"0x{remote + value:X}" for name, value in DATA.items()},
        **{name: f"0x{value:X}" for name, value in NATIVE.items()},
    }
    combined = ENTRY_STUBS + room.ASSEMBLY.replace("count_human_players:", PREPARATION + "\ncount_human_players:")
    if not ENABLE_MANAGER_ADAPTER:
        combined = combined.replace("    call MANAGER_ACTIVATE\n", "")
        combined = combined.replace("    call MANAGER_DEACTIVATE\n", "")
    lines = []
    for raw_line in combined.splitlines():
        line = raw_line.split(";", 1)[0].strip()
        if not line:
            continue
        for name, value in replacements.items():
            line = line.replace(name, value)
        lines.append(line)
    count_human = room.original_count_human_bytes()
    for offset in range(0, len(count_human), 16):
        lines.append("    .byte " + ", ".join(f"0x{x:02X}" for x in count_human[offset:offset + 16]))
    init_lines = []
    for index, method in enumerate(room.VTABLE_METHODS):
        init_lines.append(f"mov dword ptr [0x{remote + room.VTABLE_OFFSET + index * 4:X}], {method}")
    init_lines.append("ret")
    source = "\n".join(lines)
    needle = "init_vtable:\nret"
    assert needle in source, "init_vtable 占位函数未找到"
    source = source.replace(needle, "init_vtable:\n" + "\n".join(init_lines), 1)
    encoded, count = Ks(KS_ARCH_X86, KS_MODE_32).asm(source, remote)
    raw_code = bytes(encoded)
    assert len(raw_code) < room.RESULT_OFFSET, f"代码过大：0x{len(raw_code):X}"
    image = bytearray(REMOTE_SIZE)
    image[:len(raw_code)] = raw_code
    image[room.NAME_OFFSET:room.NAME_OFFSET + len(room.LAN_NAME)] = room.LAN_NAME
    narrow_offset = room.SCRATCH_OFFSET + 0x40
    wide_offset = room.SCRATCH_OFFSET + 0x60
    image[narrow_offset:narrow_offset + len(narrow_name)] = narrow_name
    image[wide_offset:wide_offset + len(wide_name)] = wide_name
    if ENABLE_MANAGER_ADAPTER:
        manager_image, manager_count = build_manager(remote)
        manager_end = MANAGER_IMAGE_END
        image[MANAGER_CODE_OFFSET:manager_end] = manager_image
        manager_table = struct.unpack_from(
            "<64I", manager_image, MANAGER_VTABLE_OFFSET - MANAGER_CODE_OFFSET,
        )
        assert all(manager_table), "管理器 64 项虚表仍有空条目"
        manifest = json.loads(MANAGER_PORT_MANIFEST.read_text(encoding="utf-8"))
        expected_methods = {
            0x5C: int(manifest["ported_functions"]["0x00658630"], 0),
            0x64: int(manifest["ported_functions"]["0x0063DD90"], 0),
            0x68: int(manifest["ported_functions"]["0x006586E0"], 0),
            0xA4: int(manifest["ported_functions"]["0x0067B140"], 0),
            0xD0: int(manifest["ported_functions"]["0x0062CA40"], 0),
            0xDC: int(manifest["ported_functions"]["0x0063DED0"], 0),
            0xD8: remote + MANAGER_GET_ROOM_OFFSET,
            0xF8: remote + MANAGER_GET_IDENTITY_OFFSET,
        }
        for offset, expected in expected_methods.items():
            actual = manager_table[offset // 4]
            if not TRACE_MANAGER_CALLS:
                assert actual == expected, f"管理器 +0x{offset:X} 未接真实移植函数"
                continue
            relative = actual - (remote + MANAGER_CODE_OFFSET)
            assert 0 <= relative < len(manager_image), f"管理器 +0x{offset:X} 记录存根越界"
            trace_code = manager_image[relative:relative + 0x40]
            jumps = [ins for ins in Cs(CS_ARCH_X86, CS_MODE_32).disasm(trace_code, actual)
                     if ins.mnemonic == "jmp"]
            assert jumps and jumps[0].op_str == f"0x{expected:x}", f"管理器 +0x{offset:X} 记录目标错误"

    # 入口导出和 46 项虚表写入必须在实机前静态成立。
    for entry in (INIT_ENTRY_OFFSET, PREPARE_ENTRY_OFFSET, DESTROY_ENTRY_OFFSET, ROOM_CTOR_ENTRY_OFFSET):
        assert image[entry] == 0xE9, f"导出入口 0x{entry:X} 不是跳转"
    disassembler = Cs(CS_ARCH_X86, CS_MODE_32)
    disassembler.detail = True
    writes = {}
    for instruction in disassembler.disasm(raw_code, remote):
        if instruction.mnemonic != "mov" or len(instruction.operands) != 2:
            continue
        destination, value = instruction.operands
        if destination.type != X86_OP_MEM or value.type != X86_OP_IMM:
            continue
        memory = destination.mem
        if memory.segment or memory.base or memory.index:
            continue
        offset = memory.disp - (remote + room.VTABLE_OFFSET)
        if not 0 <= offset < len(room.VTABLE_METHODS) * 4 or offset % 4:
            continue
        index = offset // 4
        assert index not in writes, f"虚表第 {index} 项被重复写入"
        assert value.imm != 0, f"虚表第 {index} 项被写为零"
        writes[index] = value.imm
    missing = sorted(set(range(len(room.VTABLE_METHODS))) - set(writes))
    assert not missing, f"虚表缺少初始化写入：{missing}"
    assert len(writes) == len(room.VTABLE_METHODS), "虚表初始化写入数量不是 46"
    assert writes[8] == 0x646910, "房间虚表 +0x20 未接原生初始化函数 0x646910"
    return bytes(image), count


def main():
    probe_base = 0x10000000
    image, instruction_count = build(probe_base)
    (ROOT / "lan_native_room.bin").write_bytes(image)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    lines = [
        f"remote=0x{probe_base:X}",
        f"image_size=0x{len(image):X}",
        f"instructions={instruction_count}",
        f"init=0x{probe_base + INIT_ENTRY_OFFSET:X}",
        f"prepare=0x{probe_base + PREPARE_ENTRY_OFFSET:X}",
        f"destroy=0x{probe_base + DESTROY_ENTRY_OFFSET:X}",
        "room_vtable_entries=46",
        f"manager_adapter={ENABLE_MANAGER_ADAPTER}",
        "manager_vtable_entries=64" if ENABLE_MANAGER_ADAPTER else "manager_vtable_entries=0",
        "original_B01D40_called=false",
        "",
    ]
    for ins in md.disasm(image[:room.RESULT_OFFSET], probe_base):
        lines.append(f"0x{ins.address:X}: {ins.bytes.hex(' '):<24} {ins.mnemonic} {ins.op_str}")
    output = ROOT / "lan_native_room_disassembly.txt"
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"原生主机房间模块静态生成成功：0x{len(image):X} 字节，{instruction_count} 条指令，房间虚表 46 项")
    if ENABLE_MANAGER_ADAPTER:
        print("管理器适配已启用：64 项虚表非空，关键事件与查询函数地址已回读核对。")
    print("未调用原版 B01D40。")
    print(f"反汇编校验：{output}")


if __name__ == "__main__":
    main()
