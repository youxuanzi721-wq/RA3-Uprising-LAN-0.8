# -*- coding: utf-8 -*-
"""在 UI 工厂诊断探针上接入原版 LAN 大厅页面构造。"""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import ui_factory_probe as probe

FACTORY = probe.FACTORY
STOLEN = probe.STOLEN
COUNT_OFFSET = probe.COUNT_OFFSET
TOTAL_COUNT_OFFSET = probe.TOTAL_COUNT_OFFSET
GAME_SETUP_COUNT_OFFSET = probe.GAME_SETUP_COUNT_OFFSET
RECORDS_OFFSET = probe.RECORDS_OFFSET
REAL_LOBBY_COUNT_OFFSET = 0x210
REAL_LOBBY_OBJECT_OFFSET = 0x214
SIZE = 0x220
LOBBY_HASH = 0xE785B74D
LOBBY_SIZE = 0x104
NATIVE_ALLOC = 0x416930
SAVED_NAME_NARROW = 0x100121A0  # installer STUB_OFFSET 0x12000 + NAME_OFFSET 0x1A0

PROBE_BODY = probe.ASSEMBLY.replace("    jmp probe_entry\n", "", 1)
ASSEMBLY = "    jmp dispatch\n" + PROBE_BODY + r"""
dispatch:
    mov eax, dword ptr [esp + 8]
    test eax, eax
    jz probe_entry
    mov eax, dword ptr [eax]
    cmp eax, LOBBY_HASH
    jne probe_entry
    inc dword ptr [real_lobby_count]
    push LOBBY_SIZE
    mov edx, NATIVE_ALLOC
    call edx
    add esp, 4
    test eax, eax
    jz lobby_return
    mov dword ptr [real_lobby_object], eax
    mov ecx, eax
    ; 保持原工厂两个参数：先压 arg2，再压 arg1；B02A30 为 thiscall ret 8。
    push dword ptr [esp + 8]
    push dword ptr [esp + 8]
    mov edx, LOBBY_CTOR
    call edx
lobby_return:
    ret 8
"""


def build(remote_base, lobby_ctor):
    replacements = {
        "probe_count": remote_base + COUNT_OFFSET,
        "probe_total_count": remote_base + TOTAL_COUNT_OFFSET,
        "probe_game_setup_count": remote_base + GAME_SETUP_COUNT_OFFSET,
        "probe_records": remote_base + RECORDS_OFFSET,
        "real_lobby_count": remote_base + REAL_LOBBY_COUNT_OFFSET,
        "real_lobby_object": remote_base + REAL_LOBBY_OBJECT_OFFSET,
        "LOBBY_HASH": LOBBY_HASH,
        "LOBBY_SIZE": LOBBY_SIZE,
        "NATIVE_ALLOC": NATIVE_ALLOC,
        "LOBBY_CTOR": lobby_ctor,
        "SAVED_NAME_NARROW": SAVED_NAME_NARROW,
    }
    lines = []
    for raw_line in ASSEMBLY.splitlines():
        line = raw_line.split(";", 1)[0].strip()
        for name, value in sorted(replacements.items(), key=lambda item: -len(item[0])):
            line = line.replace(name, f"0x{value:X}")
        if line:
            lines.append(line)
    encoded, count = Ks(KS_ARCH_X86, KS_MODE_32).asm("\n".join(lines), remote_base)
    code = bytes(encoded)
    if len(code) > REAL_LOBBY_COUNT_OFFSET:
        raise RuntimeError("真实大厅工厂桥接代码与数据区重叠")
    image = code.ljust(REAL_LOBBY_COUNT_OFFSET, b"\x90") + bytes(SIZE - REAL_LOBBY_COUNT_OFFSET)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    instructions = list(md.disasm(code, remote_base))
    returns = [ins for ins in instructions if ins.mnemonic == "ret"]
    if any(ins.operands and ins.op_str != "8" for ins in returns):
        raise RuntimeError("真实大厅工厂桥接出现非 ret 8 返回")
    ctor_loaded = any(ins.mnemonic == "mov" and ins.op_str == f"edx, 0x{lobby_ctor:x}" for ins in instructions)
    ctor_called = any(ins.mnemonic == "call" and ins.op_str == "edx" for ins in instructions)
    if not ctor_loaded or not ctor_called:
        raise RuntimeError("真实大厅工厂桥接未调用移植构造函数")
    return image, count


def main():
    import json
    manifest = json.loads((ROOT / "lan_lobby_port_experiment_manifest.json").read_text(encoding="utf-8"))
    ctor = int(manifest["ported_functions"]["0x00B02A30"], 0)
    remote = 0x10201000
    image, count = build(remote, ctor)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    lines = [f"remote=0x{remote:X}", f"lobby_ctor=0x{ctor:X}", f"instructions={count}", ""]
    for ins in md.disasm(image[:REAL_LOBBY_COUNT_OFFSET], remote):
        lines.append(f"0x{ins.address:X}: {ins.bytes.hex(' '):<24} {ins.mnemonic} {ins.op_str}")
    (ROOT / "lan_lobby_page_bridge.bin").write_bytes(image)
    (ROOT / "lan_lobby_page_bridge_disassembly.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"真实大厅 UI 工厂桥接静态生成成功：{len(image)} 字节，{count} 条指令，构造=0x{ctor:X}。")


if __name__ == "__main__":
    main()
