# -*- coding: utf-8 -*-
"""生成起义 LAN 最小返回控制器的 x86 原生代码。"""
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

REGISTER = 0xA92FF0
REGISTER_RESUME = REGISTER + 7
STOLEN = bytes.fromhex("83 ec 18 8b 44 24 20")
APT_MESSAGE_VTABLE = 0xC90940
MSG_LAN_EXIT = 0xED528239
MSG_APT_UPDATE = 0x4E7E6119
APT_UPDATE_ARGUMENT = 0x55F5
MAX_ROOTS = 8

ASSEMBLY = r"""
    ; A92FF0 的 7 字节入口跳板。原调用约定为 thiscall：
    ; ecx=回调对象，[esp+4]=Apt 根对象，[esp+8]=消息 ID。
    jmp hook_register

hook_register:
    pushfd
    pushad
    mov ebx, dword ptr [esp + 0x28]
    test ebx, ebx
    jz hook_done

    xor esi, esi
    mov edi, dword ptr [root_count]
find_root:
    cmp esi, edi
    jae new_root
    mov eax, esi
    shl eax, 6
    lea eax, dword ptr [objects + eax]
    cmp dword ptr [eax + 4], ebx
    je hook_done
    inc esi
    jmp find_root

new_root:
    cmp edi, 8
    jae hook_done
    mov eax, edi
    shl eax, 6
    lea esi, dword ptr [objects + eax]
    mov eax, edi
    shl eax, 2
    lea eax, dword ptr [handler_vtables + eax]
    mov dword ptr [eax], offset return_handler
    lea ecx, dword ptr [esi + 0x24]
    mov dword ptr [ecx], eax
    mov dword ptr [esi + 4], ebx
    mov dword ptr [esi + 0x38], 0
    push 0xED528239
    push ebx
    call original_register
    inc dword ptr [root_count]

hook_done:
    popad
    popfd
    jmp original_register

    ; 与原版 B02590 相同的 thiscall 回调约定，ret 8。
return_handler:
    mov eax, dword ptr [esp + 4]
    mov dword ptr [last_message], eax
    cmp eax, 0xED528239
    jne return_done
    inc dword ptr [return_count]
    mov dword ptr [ecx + 0x14], 0
    mov ecx, dword ptr [ecx - 0x20]
    test ecx, ecx
    jz return_done

find_parent:
    mov eax, dword ptr [ecx + 4]
    test eax, eax
    jz send_update
    mov ecx, eax
    jmp find_parent

send_update:
    sub esp, 0x18
    xor eax, eax
    mov dword ptr [esp], 0xC90940
    mov dword ptr [esp + 4], 0x55F5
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

return_done:
    ret 8

original_register:
    sub esp, 0x18
    mov eax, dword ptr [esp + 0x20]
    mov edx, 0xA92FF7
    jmp edx

    align 4
root_count:
    dd 0
return_count:
    dd 0
last_message:
    dd 0
    align 16
objects:
    ; 每个 0x40 字节；+4=Apt 根对象，+0x24=回调虚表，+0x38=状态。
    times 256 db 0
handler_vtables:
    times 32 db 0
"""


def build(remote_base):
    ks = Ks(KS_ARCH_X86, KS_MODE_32)
    data_offsets = {
        "root_count": 0x400,
        "return_count": 0x404,
        "last_message": 0x408,
        "objects": 0x410,
        "handler_vtables": 0x510,
    }
    source_lines = []
    code_assembly = ASSEMBLY.split("    align 4", 1)[0]
    for raw_line in code_assembly.splitlines():
        line = raw_line.split(";", 1)[0].strip().replace("offset ", "")
        if not line:
            continue
        for name, offset in data_offsets.items():
            line = line.replace(name, f"0x{remote_base + offset:X}")
        source_lines.append(line)
    encoding, count = ks.asm("\n".join(source_lines), remote_base)
    instructions = bytes(encoding)
    assert len(instructions) <= 0x400
    code = instructions.ljust(0x400, b"\x90") + bytes(0x130)
    return code, count


def main():
    probe_base = 0x10000000
    code, instruction_count = build(probe_base)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    lines = [
        f"probe_base=0x{probe_base:X}",
        f"size={len(code)}",
        f"instructions={instruction_count}",
        f"register=0x{REGISTER:X}",
        f"register_resume=0x{REGISTER_RESUME:X}",
        f"stolen={STOLEN.hex(' ')}",
        "",
    ]
    for ins in md.disasm(code[:0x400], probe_base):
        lines.append(f"0x{ins.address:X}: {ins.bytes.hex(' '):<24} {ins.mnemonic} {ins.op_str}")
    output = ROOT / "return_controller_disassembly.txt"
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    (ROOT / "return_controller_probe.bin").write_bytes(code)
    assert len(code) == 0x530
    assert code[0] in (0xE9, 0xEB)
    print(f"原生代码静态生成成功：{len(code)} 字节，{instruction_count} 条指令")
    print(f"反汇编校验：{output}")


if __name__ == "__main__":
    main()
