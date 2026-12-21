# -*- coding: utf-8 -*-
"""生成只记录前端 UI 工厂类型散列的 x86 探针。"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

FACTORY = 0xA88250
FACTORY_RESUME = FACTORY + 7
STOLEN = bytes.fromhex("56 8b 74 24 0c 8b 06")
MAX_HASHES = 64
GAME_SETUP_HASH = 0xFBAA4C52
COUNT_OFFSET = 0x100
TOTAL_COUNT_OFFSET = 0x104
GAME_SETUP_COUNT_OFFSET = 0x108
RECORDS_OFFSET = 0x110
SIZE = RECORDS_OFFSET + MAX_HASHES * 4

ASSEMBLY = r"""
    jmp probe_entry
probe_entry:
    pushfd
    pushad
    inc dword ptr [probe_total_count]
    mov esi, dword ptr [esp + 0x2c]
    test esi, esi
    jz probe_done
    mov ebx, dword ptr [esi]
    cmp ebx, 0xFBAA4C52
    jne probe_not_game_setup
    inc dword ptr [probe_game_setup_count]
probe_not_game_setup:
    mov ecx, dword ptr [probe_count]
    cmp ecx, 64
    jae probe_done
    mov edx, ecx
    shl edx, 2
    lea edx, dword ptr [probe_records + edx]
    mov dword ptr [edx], ebx
    inc ecx
    mov dword ptr [probe_count], ecx
probe_done:
    popad
    popfd
    push esi
    mov esi, dword ptr [esp + 0xc]
    mov eax, dword ptr [esi]
    mov edx, 0xA88257
    jmp edx
"""


def build(remote_base):
    replacements = {
        "probe_count": remote_base + COUNT_OFFSET,
        "probe_total_count": remote_base + TOTAL_COUNT_OFFSET,
        "probe_game_setup_count": remote_base + GAME_SETUP_COUNT_OFFSET,
        "probe_records": remote_base + RECORDS_OFFSET,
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
    assert len(code) <= COUNT_OFFSET
    return code.ljust(COUNT_OFFSET, b"\x90") + bytes(SIZE - COUNT_OFFSET), count


def main():
    base = 0x10000600
    code, count = build(base)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    lines = [f"probe_base=0x{base:X}", f"size={len(code)}", f"instructions={count}", ""]
    for ins in md.disasm(code[:COUNT_OFFSET], base):
        lines.append(f"0x{ins.address:X}: {ins.bytes.hex(' '):<24} {ins.mnemonic} {ins.op_str}")
    (ROOT / "ui_factory_probe_disassembly.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (ROOT / "ui_factory_probe.bin").write_bytes(code)
    print(f"UI 工厂探针静态生成成功：{len(code)} 字节，{count} 条指令")


if __name__ == "__main__":
    main()
