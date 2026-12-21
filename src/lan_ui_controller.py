# -*- coding: utf-8 -*-
"""生成起义 LAN 最小 UI 状态控制器，保留已验证的返回功能。"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

MESSAGE_REGISTER = 0xA92FF0
MESSAGE_RESUME = MESSAGE_REGISTER + 7
QUERY_REGISTER = 0xA93130
QUERY_RESUME = QUERY_REGISTER + 7
REGISTER_STOLEN = bytes.fromhex("83 ec 18 8b 44 24 20")
QUERY_ENTRY_OFFSET = 0x10

QUERY_NAME_COPY = 0xA90BC0
BOOL_VALUE = 0xA90AD0
STRING_VALUE = 0xA90AF0
APT_VALUE_PUSH = 0xAB2B00
APT_MESSAGE_VTABLE = 0xC90940

MSG_LAN_INIT = 0x87A1F1A5
MSG_LAN_HOST = 0x6850B473
MSG_LAN_JOIN = 0x2DEB1CBB
MSG_LAN_EXIT = 0xED528239
MSG_APT_UPDATE = 0x4E7E6119
QUERY_GAMELIST = 0x34077FC0
QUERY_PLAYERLIST = 0xCA372C44
QUERY_NAMES = 0xF73D8084
QUERY_CAN_HOST_OR_JOIN = 0xAD93B4DE
APT_UPDATE_ARGUMENT = 0x55F5
MAX_ROOTS = 8

DATA_OFFSETS = {
    "root_count": 0x800,
    "return_count": 0x804,
    "last_message": 0x808,
    "init_count": 0x80C,
    "query_count": 0x810,
    "host_count": 0x814,
    "join_count": 0x818,
    "last_query": 0x81C,
    "query_reg_count": 0x820,
    "message_reg_mask": 0x824,
    "query_true_count": 0x828,
    "objects": 0x830,
    "names_string": 0xA30,
    "game_query_count": 0xA38,
    "player_query_count": 0xA3C,
    "names_query_count": 0xA40,
    "all_message_reg_count": 0xA44,
    "all_query_reg_count": 0xA48,
    "message_registrations": 0xA60,
    "query_registrations": 0xB60,
    "native_room": 0xC60,
    "update55f5_result": 0xC64,
    "update55f2_result": 0xC68,
    "last_update_root": 0xC6C,
    "ui_system_result": 0xC70,
    "ui_system_count": 0xC74,
    "ui_system_name": 0xC80,
    "ui_system_argument": 0xCA0,
}
MAX_REGISTRATION_RECORDS = 64
SIZE = 0xCC0

ASSEMBLY = r"""
    mov eax, offset hook_message_register
    jmp eax
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
    nop
query_entry:
    jmp hook_query_register

    ; 两个注册函数均为 thiscall：ecx=原回调对象，
    ; [esp+4]=Apt 根对象，[esp+8]=消息或查询 ID。
hook_message_register:
    pushfd
    pushad
    mov ebx, dword ptr [esp + 0x28]
    mov ebp, dword ptr [esp + 0x2C]
    mov ecx, dword ptr [all_message_reg_count]
    cmp ecx, 64
    jae message_log_done
    mov edx, ecx
    shl edx, 2
    lea edx, dword ptr [message_registrations + edx]
    mov dword ptr [edx], ebp
    inc ecx
    mov dword ptr [all_message_reg_count], ecx
message_log_done:
    test ebx, ebx
    jz message_hook_done
    call ensure_root
    test esi, esi
    jz message_hook_done
    cmp dword ptr [esi + 0x3C], 0
    jne lan_callbacks_installed
    call install_lan_callbacks
lan_callbacks_installed:

    cmp ebp, 0x87A1F1A5
    je message_init
    cmp ebp, 0x6850B473
    je message_host
    cmp ebp, 0x2DEB1CBB
    je message_join
    cmp ebp, 0xED528239
    jne message_hook_done
    or dword ptr [message_reg_mask], 8
    jmp use_message_handler
message_init:
    or dword ptr [message_reg_mask], 1
    jmp use_message_handler
message_host:
    or dword ptr [message_reg_mask], 2
    jmp use_message_handler
message_join:
    or dword ptr [message_reg_mask], 4
use_message_handler:
    lea ecx, dword ptr [esi + 0x24]
    mov dword ptr [esp + 0x18], ecx
message_hook_done:
    popad
    popfd
    jmp original_message_register

hook_query_register:
    pushfd
    pushad
    mov ebx, dword ptr [esp + 0x28]
    mov ebp, dword ptr [esp + 0x2C]
    mov ecx, dword ptr [all_query_reg_count]
    cmp ecx, 64
    jae query_log_done
    mov edx, ecx
    shl edx, 2
    lea edx, dword ptr [query_registrations + edx]
    mov dword ptr [edx], ebp
    inc ecx
    mov dword ptr [all_query_reg_count], ecx
query_log_done:
    test ebx, ebx
    jz query_hook_done
    cmp ebp, 0xAD93B4DE
    je query_supported
    cmp ebp, 0x34077FC0
    je query_supported
    cmp ebp, 0xCA372C44
    je query_supported
    cmp ebp, 0xF73D8084
    jne query_hook_done
query_supported:
    call ensure_root
    test esi, esi
    jz query_hook_done
    inc dword ptr [query_reg_count]
    lea ecx, dword ptr [esi + 0x20]
    mov dword ptr [esp + 0x18], ecx
query_hook_done:
    popad
    popfd
    jmp original_query_register

    ; 起义没有执行原生 LAN 控制器注册；在现有 Apt 根对象上主动补齐。
install_lan_callbacks:
    mov dword ptr [esi + 0x3C], 1
    mov dword ptr [esi + 0x38], 2
    add dword ptr [query_reg_count], 4
    or dword ptr [message_reg_mask], 0xF
    lea ecx, dword ptr [esi + 0x20]
    push 0x34077FC0
    push ebx
    call original_query_register
    lea ecx, dword ptr [esi + 0x20]
    push 0xCA372C44
    push ebx
    call original_query_register
    lea ecx, dword ptr [esi + 0x20]
    push 0xF73D8084
    push ebx
    call original_query_register
    lea ecx, dword ptr [esi + 0x20]
    push 0xAD93B4DE
    push ebx
    call original_query_register
    lea ecx, dword ptr [esi + 0x24]
    push 0x87A1F1A5
    push ebx
    call original_message_register
    lea ecx, dword ptr [esi + 0x24]
    push 0x6850B473
    push ebx
    call original_message_register
    lea ecx, dword ptr [esi + 0x24]
    push 0x2DEB1CBB
    push ebx
    call original_message_register
    lea ecx, dword ptr [esi + 0x24]
    push 0xED528239
    push ebx
    call original_message_register
    ret

    ; 输入 ebx=Apt 根对象；输出 esi=控制器对象，没有空位时为 0。
ensure_root:
    xor esi, esi
    mov edi, dword ptr [root_count]
find_root:
    cmp esi, edi
    jae new_root
    mov eax, esi
    shl eax, 6
    lea eax, dword ptr [objects + eax]
    cmp dword ptr [eax + 4], ebx
    je root_found
    inc esi
    jmp find_root
new_root:
    cmp edi, 8
    jae no_root
    mov eax, edi
    shl eax, 6
    lea esi, dword ptr [objects + eax]
    mov dword ptr [esi + 4], ebx
    mov dword ptr [esi + 0x38], 0
    lea eax, dword ptr [esi + 0x30]
    mov dword ptr [esi + 0x20], eax
    mov dword ptr [esi + 0x30], offset query_handler
    lea eax, dword ptr [esi + 0x34]
    mov dword ptr [esi + 0x24], eax
    mov dword ptr [esi + 0x34], offset message_handler
    inc dword ptr [root_count]
    ret
root_found:
    mov esi, eax
    ret
no_root:
    xor esi, esi
    ret

    ; 与原版 B02010 相同的查询回调约定，ret 0x10。
query_handler:
    mov eax, dword ptr [esp + 4]
    mov dword ptr [last_query], eax
    inc dword ptr [query_count]
    cmp eax, 0xAD93B4DE
    je query_begin
    cmp eax, 0x34077FC0
    je query_game_list
    cmp eax, 0xCA372C44
    je query_player_list
    cmp eax, 0xF73D8084
    jne query_done
    inc dword ptr [names_query_count]
    jmp query_begin
query_game_list:
    inc dword ptr [game_query_count]
    jmp query_begin
query_player_list:
    inc dword ptr [player_query_count]
query_begin:
    sub esp, 0x404
    push esi
    push edi
    mov edi, dword ptr [esp + 0x41C]
    mov esi, ecx
    mov eax, dword ptr [esp + 0x414]
    push eax
    mov ecx, edi
    mov edx, 0xA90BC0
    call edx

    cmp dword ptr [last_query], 0xF73D8084
    je query_string_value
    cmp dword ptr [last_query], 0xAD93B4DE
    jne query_list_value
    xor eax, eax
    cmp dword ptr [esi - 0x20 + 0x38], 2
    sete al
    test al, al
    jz query_bool_value
    inc dword ptr [query_true_count]
query_bool_value:
    lea ecx, dword ptr [esp + 8]
    push eax
    mov edx, 0xA90AD0
    call edx
    jmp query_push_value
query_string_value:
    lea ecx, dword ptr [esp + 8]
    push SESSION_STATUS
    mov edx, 0xA90AF0
    call edx
query_push_value:
    push eax
    mov ecx, edi
    mov edx, 0xAB2B00
    call edx
    jmp query_cleanup

    ; 原版 B01820/B019B0 的核心返回格式：结果对象的 NAMES 数组。
    ; 当前最小实现只返回一行，文本由真实会话控制器维护。
query_list_value:
    push names_string
    mov ecx, edi
    mov edx, 0xAB71C0
    call edx
    mov dword ptr [esp + 4], eax
    lea ecx, dword ptr [esp + 8]
    push SESSION_STATUS
    mov edx, 0xA90AF0
    call edx
    mov ecx, dword ptr [esp + 4]
    push eax
    mov edx, 0xAB2B00
    call edx
query_cleanup:
    pop edi
    pop esi
    add esp, 0x404
query_done:
    ret 0x10

    ; 与原版 B02590 相同的消息回调约定，ret 8。
message_handler:
    mov eax, dword ptr [esp + 4]
    mov dword ptr [last_message], eax
    cmp eax, 0x87A1F1A5
    je handle_init
    cmp eax, 0x6850B473
    je handle_host
    cmp eax, 0x2DEB1CBB
    je handle_join
    cmp eax, 0xED528239
    je handle_exit
    ret 8

handle_init:
    inc dword ptr [init_count]
    cmp dword ptr [ecx + 0x14], 5
    je handle_exit
    cmp dword ptr [ecx + 0x14], 0
    jne message_done
    mov dword ptr [ecx + 0x14], 2
    mov ecx, dword ptr [ecx - 0x20]
    mov eax, 0x55F5
    call send_update_to_root
    jmp message_done

handle_host:
    inc dword ptr [host_count]
    cmp dword ptr [ecx + 0x14], 2
    jne message_done
    push ecx
    mov eax, SESSION_HOST
    call eax
    cmp eax, 2
    jne host_failed

    ; UDP 建房成功后，先准备真实房间和本地主机槽位，再发送原生页面消息。
    ; 入口处的 push ecx 已同时覆盖成功和失败路径，此处不得重复压栈。
    mov eax, ROOM_PREPARE
    call eax
    test eax, eax
    jz host_failed
    mov dword ptr [native_room], eax
    pop ecx
    mov dword ptr [ecx + 0x14], 5

    ; 复刻原版 LAN 建房流程：先刷新大厅，再由 LAN Apt 自身响应 55F2，
    ; 经退出动画进入 FEM_LAN_SETUP；不得在回调内同步卸载当前页面。
    ; send_update_to_root 会沿父链改写 ecx，因此每次调用都保存当前 Apt 节点。
    mov ecx, dword ptr [ecx - 0x20]
    push ecx
    mov eax, 0x55F5
    call send_update_to_root
    pop ecx
    push ecx
    mov eax, 0x55F2
    call send_update_to_root
    pop ecx

    ; 不再补发 UISystemMessage；房间页初始化由原生消息路径完成。
    jmp message_done

host_failed:
    ; 失败时留在大厅，清理可能已创建的房间，并把错误文本写回两个列表。
    pop ecx
    push ecx
    mov eax, ROOM_DESTROY
    call eax
    pop ecx
    mov ecx, dword ptr [ecx - 0x20]
    push ecx
    mov eax, 0x55F1
    call send_update_to_root
    pop ecx
    push ecx
    mov eax, 0x55F0
    call send_update_to_root
    pop ecx
    mov eax, 0x55F5
    call send_update_to_root
    jmp message_done

handle_join:
    inc dword ptr [join_count]
    jmp message_done

handle_exit:
    inc dword ptr [return_count]
    push ecx
    mov eax, SESSION_STOP
    call eax
    mov eax, ROOM_DESTROY
    call eax
    mov dword ptr [native_room], 0
    pop ecx
    mov dword ptr [ecx + 0x14], 2
    mov ecx, dword ptr [ecx - 0x20]
    push ecx
    mov eax, 0x55F1
    call send_update_to_root
    pop ecx
    push ecx
    mov eax, 0x55F0
    call send_update_to_root
    pop ecx
    mov eax, 0x55F5
    call send_update_to_root
message_done:
    ret 8

    ; 输入 ecx=Apt 节点、eax=更新参数，向最上层父对象发送原版 Apt 更新消息。
send_update_to_root:
    mov edx, eax
    test ecx, ecx
    jz update_done
find_parent:
    mov eax, dword ptr [ecx + 4]
    test eax, eax
    jz send_update
    mov ecx, eax
    jmp find_parent
send_update:
    mov dword ptr [last_update_root], ecx
    sub esp, 0x18
    xor eax, eax
    mov dword ptr [esp], 0xC90940
    mov dword ptr [esp + 4], edx
    mov dword ptr [esp + 8], eax
    mov dword ptr [esp + 0xC], eax
    mov dword ptr [esp + 0x10], eax
    mov dword ptr [esp + 0x14], 0x4E7E6119
    mov edx, dword ptr [ecx]
    mov edx, dword ptr [edx + 8]
    lea eax, dword ptr [esp]
    push eax
    call edx
    add esp, 0x18
update_done:
    ret

    ; 0x929C90 的原生约定：ecx=前端管理器，八个栈参数共 0x20 字节，
    ; 其中依次是 0、脚本函数名、参数个数、C 字符串参数及四个保留零值。
    ; 被调用方 ret 0x20 清理参数，这里不得再次 add esp。
send_ui_system_message:
    inc dword ptr [ui_system_count]
    xor eax, eax
    mov ecx, dword ptr [0xCFF820]
    test ecx, ecx
    jz ui_system_done
    push 0
    push 0
    push 0
    push 0
    push ui_system_argument
    push 1
    push ui_system_name
    push 0
    mov edx, 0x929C90
    call edx
ui_system_done:
    mov dword ptr [ui_system_result], eax
    ret

original_message_register:
    sub esp, 0x18
    mov eax, dword ptr [esp + 0x20]
    mov edx, 0xA92FF7
    jmp edx

original_query_register:
    sub esp, 0x18
    mov eax, dword ptr [esp + 0x20]
    mov edx, 0xA93137
    jmp edx
"""


def build(remote_base, session_base=None, room_base=None):
    import lan_session_controller as session
    import lan_native_room as native_room

    if session_base is None:
        session_base = remote_base + 0x2000
    if room_base is None:
        room_base = remote_base + 0x4000
    session_replacements = {
        "SESSION_HOST": f"0x{session_base + session.HOST_ENTRY_OFFSET:X}",
        "SESSION_STOP": f"0x{session_base + session.STOP_ENTRY_OFFSET:X}",
        "SESSION_STATUS": f"0x{session_base + session.DATA['status_text']:X}",
        "ROOM_PREPARE": f"0x{room_base + native_room.PREPARE_ENTRY_OFFSET:X}",
        "ROOM_DESTROY": f"0x{room_base + native_room.DESTROY_ENTRY_OFFSET:X}",
    }
    ks = Ks(KS_ARCH_X86, KS_MODE_32)
    source_lines = []
    for raw_line in ASSEMBLY.splitlines():
        line = raw_line.split(";", 1)[0].strip().replace("offset ", "")
        if not line:
            continue
        for name, value in session_replacements.items():
            line = line.replace(name, value)
        for name in sorted(DATA_OFFSETS, key=len, reverse=True):
            line = line.replace(name, f"0x{remote_base + DATA_OFFSETS[name]:X}")
        source_lines.append(line)
    encoding, count = ks.asm("\n".join(source_lines), remote_base)
    instructions = bytes(encoding)
    assert len(instructions) <= DATA_OFFSETS["root_count"]
    code = bytearray(instructions.ljust(DATA_OFFSETS["root_count"], b"\x90") + bytes(SIZE - DATA_OFFSETS["root_count"]))
    names_offset = DATA_OFFSETS["names_string"]
    code[names_offset:names_offset + 6] = b"NAMES\0"
    ui_name_offset = DATA_OFFSETS["ui_system_name"]
    code[ui_name_offset:ui_name_offset + 16] = b"UISystemMessage\0"
    ui_argument_offset = DATA_OFFSETS["ui_system_argument"]
    code[ui_argument_offset:ui_argument_offset + 17] = b"FE_SHOW_TUTORIAL\0"
    assert code[0] == 0xB8 and code[5:7] == b"\xFF\xE0"
    assert code[QUERY_ENTRY_OFFSET] in (0xE9, 0xEB)
    return bytes(code), count


def main():
    probe_base = 0x10000000
    code, instruction_count = build(probe_base)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    lines = [
        f"probe_base=0x{probe_base:X}",
        f"size={len(code)}",
        f"instructions={instruction_count}",
        f"message_register=0x{MESSAGE_REGISTER:X}",
        f"query_register=0x{QUERY_REGISTER:X}",
        f"query_entry_offset=0x{QUERY_ENTRY_OFFSET:X}",
        f"stolen={REGISTER_STOLEN.hex(' ')}",
        "",
    ]
    for ins in md.disasm(code[:DATA_OFFSETS["root_count"]], probe_base):
        lines.append(f"0x{ins.address:X}: {ins.bytes.hex(' '):<24} {ins.mnemonic} {ins.op_str}")
    output = ROOT / "lan_ui_controller_disassembly.txt"
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    (ROOT / "lan_ui_controller_probe.bin").write_bytes(code)
    print(f"LAN UI 控制器静态生成成功：{len(code)} 字节，{instruction_count} 条指令")
    print(f"反汇编校验：{output}")


if __name__ == "__main__":
    main()
