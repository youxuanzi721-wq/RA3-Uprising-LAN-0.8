# -*- coding: utf-8 -*-
"""真实大厅实验的注册透传控制器：只记录注册，不替换页面回调。"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import lan_ui_controller as baseline

MESSAGE_REGISTER = baseline.MESSAGE_REGISTER
QUERY_REGISTER = baseline.QUERY_REGISTER
REGISTER_STOLEN = baseline.REGISTER_STOLEN
QUERY_ENTRY_OFFSET = baseline.QUERY_ENTRY_OFFSET
DATA_OFFSETS = baseline.DATA_OFFSETS
MAX_REGISTRATION_RECORDS = baseline.MAX_REGISTRATION_RECORDS
MAX_ROOTS = baseline.MAX_ROOTS
SIZE = baseline.SIZE

ASSEMBLY = r"""
    mov eax, message_hook
    jmp eax
    .space 9, 0x90
    jmp query_hook
message_hook:
    pushfd
    pushad
    mov ebp, dword ptr [esp + 0x2c]
    mov dword ptr [last_message], ebp
    mov ecx, dword ptr [all_message_reg_count]
    cmp ecx, 64
    jae message_done
    mov edx, ecx
    shl edx, 2
    mov dword ptr [message_registrations + edx], ebp
    inc ecx
    mov dword ptr [all_message_reg_count], ecx
message_done:
    popad
    popfd
    sub esp, 0x18
    mov eax, dword ptr [esp + 0x20]
    mov edx, 0xA92FF7
    jmp edx
query_hook:
    pushfd
    pushad
    mov ebp, dword ptr [esp + 0x2c]
    mov dword ptr [last_query], ebp
    mov ecx, dword ptr [all_query_reg_count]
    cmp ecx, 64
    jae query_done
    mov edx, ecx
    shl edx, 2
    mov dword ptr [query_registrations + edx], ebp
    inc ecx
    mov dword ptr [all_query_reg_count], ecx
query_done:
    popad
    popfd
    sub esp, 0x18
    mov eax, dword ptr [esp + 0x20]
    mov edx, 0xA93137
    jmp edx
"""


def build(remote_base, session_base=None, room_base=None):
    """与标准注入器保持同签名；会话和房间地址在透传模式中无需使用。"""
    del session_base, room_base
    replacements = {
        name: remote_base + offset
        for name, offset in DATA_OFFSETS.items()
    }
    lines = []
    for raw_line in ASSEMBLY.splitlines():
        line = raw_line.split(";", 1)[0].strip()
        if line.startswith(".space"):
            lines.extend(["nop"] * int(line.split(",")[0].split()[1]))
            continue
        for name, value in sorted(replacements.items(), key=lambda item: -len(item[0])):
            line = line.replace(name, f"0x{value:X}")
        if line:
            lines.append(line)
    encoded, count = Ks(KS_ARCH_X86, KS_MODE_32).asm("\n".join(lines), remote_base)
    code = bytes(encoded)
    if len(code) > DATA_OFFSETS["root_count"]:
        raise RuntimeError("真实大厅透传控制器代码超过数据区")
    if code[QUERY_ENTRY_OFFSET - 1] != 0x90 or code[QUERY_ENTRY_OFFSET] not in (0xE9, 0xEB):
        raise RuntimeError("真实大厅查询入口未精确落在 +0x10")
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    query_entry = next(md.disasm(code[QUERY_ENTRY_OFFSET:QUERY_ENTRY_OFFSET + 5], remote_base + QUERY_ENTRY_OFFSET))
    if query_entry.mnemonic != "jmp" or int(query_entry.op_str, 16) <= remote_base + QUERY_ENTRY_OFFSET:
        raise RuntimeError("真实大厅查询入口未跳向有效查询处理函数")
    image = code.ljust(DATA_OFFSETS["root_count"], b"\x90") + bytes(SIZE - DATA_OFFSETS["root_count"])
    return image, count


def main():
    remote = 0x10200000
    image, count = build(remote)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    lines = [f"remote=0x{remote:X}", f"instructions={count}", "callbacks_replaced=false", ""]
    for ins in md.disasm(image[:DATA_OFFSETS["root_count"]], remote):
        lines.append(f"0x{ins.address:X}: {ins.bytes.hex(' '):<24} {ins.mnemonic} {ins.op_str}")
    (ROOT / "lan_lobby_passthrough_controller.bin").write_bytes(image)
    (ROOT / "lan_lobby_passthrough_controller_disassembly.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"真实大厅透传控制器静态生成成功：{len(image)} 字节，{count} 条指令；不替换回调。")


if __name__ == "__main__":
    main()
