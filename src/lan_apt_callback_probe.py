# -*- coding: utf-8 -*-
"""MP_MAP_LIST 原生 Apt 回调的只读阶段记录与跳板，不改变原函数参数。"""
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

# 管理器跟踪存根使用 0x2B00–0x3EFF；Apt 探针必须放在其后，不能覆盖虚表跳板。
BASE_OFFSET = 0x4000
SIZE = 0xF00
DATA_OFFSET = 0x800
LAST_STAGE = DATA_OFFSET
LAST_COMPLETE = DATA_OFFSET + 4
ENTRY_STACK = DATA_OFFSET + 0x10
EXIT_STACK = DATA_OFFSET + 0x30
HITS = DATA_OFFSET + 0x40
ARRAY_STRIDE = 0x1A0
ESP_STACK = HITS + ARRAY_STRIDE
AFTER = ESP_STACK + ARRAY_STRIDE

STAGE_NAMES = {
    1: "B369C0 回调入口",
    2: "B36840 地图列表处理入口",
    10: "构造当前地图字符串",
    11: "取得当前地图名",
    12: "转换地图名字符串",
    13: "查询地图缓存",
    14: "构造地图文件对象",
    15: "释放地图文件临时对象",
    16: "取得首张地图信息",
    17: "转换首张地图路径",
    18: "释放地图路径临时对象",
    19: "写入地图下拉框首项",
    20: "写入地图下拉框位置",
    21: "构造地图 Apt 值",
    22: "压入地图 Apt 值",
    23: "构造第二个地图 Apt 值",
    24: "选择地图 Apt 值",
    25: "释放地图路径字符串",
    26: "释放地图名字符串",
    90: "B369C0 回调出口",
    100: "AB7069 回调已返回",
}


def direct_call(site, target):
    return b"\xE8" + struct.pack("<i", target - (site + 5))


# kind=call：记录后调用原目标；kind=entry：记录后执行原入口指令；kind=return：记录并原样返回。
HOOKS = (
    {"stage": 1, "site": 0x00B369C0, "kind": "entry", "resume": 0x00B369C8,
     "original": bytes.fromhex("81 7C 24 04 33 5F 31 09")},
    {"stage": 2, "site": 0x00B36840, "kind": "entry", "resume": 0x00B36846,
     "original": bytes.fromhex("81 EC 10 04 00 00")},
    {"stage": 10, "site": 0x00B36857, "kind": "call", "target": 0x004D1A60, "resume": 0x00B3685C},
    {"stage": 11, "site": 0x00B36861, "kind": "call", "target": 0x00533520, "resume": 0x00B36866},
    {"stage": 12, "site": 0x00B36873, "kind": "call", "target": 0x00533520, "resume": 0x00B36878},
    {"stage": 13, "site": 0x00B3687E, "kind": "call", "target": 0x005334F0, "resume": 0x00B36883},
    {"stage": 14, "site": 0x00B368A4, "kind": "call", "target": 0x004D2E40, "resume": 0x00B368A9},
    {"stage": 15, "site": 0x00B368AD, "kind": "call", "target": 0x004D1840, "resume": 0x00B368B2},
    {"stage": 16, "site": 0x00B368C0, "kind": "call", "target": 0x00537520, "resume": 0x00B368C5},
    {"stage": 17, "site": 0x00B368CA, "kind": "call", "target": 0x004D1F40, "resume": 0x00B368CF},
    {"stage": 18, "site": 0x00B368D3, "kind": "call", "target": 0x004D1EC0, "resume": 0x00B368D8},
    {"stage": 19, "site": 0x00B368F5, "kind": "call", "target": 0x00B364E0, "resume": 0x00B368FA},
    {"stage": 20, "site": 0x00B368FF, "kind": "call", "target": 0x00B36560, "resume": 0x00B36904},
    {"stage": 21, "site": 0x00B3690C, "kind": "call", "target": 0x00A90AD0, "resume": 0x00B36911},
    {"stage": 22, "site": 0x00B3691B, "kind": "call", "target": 0x00AB2B00, "resume": 0x00B36920},
    {"stage": 23, "site": 0x00B36925, "kind": "call", "target": 0x00A90AD0, "resume": 0x00B3692A},
    {"stage": 24, "site": 0x00B3692D, "kind": "call", "target": 0x00A930B0, "resume": 0x00B36932},
    {"stage": 25, "site": 0x00B36936, "kind": "call", "target": 0x004D1EC0, "resume": 0x00B3693B},
    {"stage": 26, "site": 0x00B3693F, "kind": "call", "target": 0x004D1840, "resume": 0x00B36944},
    {"stage": 90, "site": 0x00B369FE, "kind": "return", "original": bytes.fromhex("5F 5E C2 10 00")},
    {"stage": 100, "site": 0x00AB7069, "kind": "call", "target": 0x004166E0, "resume": 0x00AB706E},
)

for hook in HOOKS:
    if hook["kind"] == "call":
        hook["original"] = direct_call(hook["site"], hook["target"])
    hook["name"] = STAGE_NAMES[hook["stage"]]


def build(remote_base):
    replacements = {
        "LAST_STAGE": remote_base + LAST_STAGE,
        "LAST_COMPLETE": remote_base + LAST_COMPLETE,
        "ENTRY_STACK": remote_base + ENTRY_STACK,
        "EXIT_STACK": remote_base + EXIT_STACK,
    }
    for hook in HOOKS:
        stage = hook["stage"]
        lines = [
            f"mov dword ptr [0x{remote_base + LAST_STAGE:X}], {stage}",
            f"mov dword ptr [0x{remote_base + HITS + stage * 4:X}], 1",
            f"mov dword ptr [0x{remote_base + ESP_STACK + stage * 4:X}], esp",
        ]
        if stage in (1, 90):
            stack = ENTRY_STACK if stage == 1 else EXIT_STACK
            lines.append("push eax")
            for index in range(5):
                lines.extend((
                    f"mov eax, dword ptr [esp + {4 + index * 4}]",
                    f"mov dword ptr [0x{remote_base + stack + index * 4:X}], eax",
                ))
            lines.append("pop eax")
        if hook["kind"] == "call":
            lines.append(f"call 0x{hook['target']:X}")
        else:
            lines.append(".byte " + ", ".join(f"0x{value:02X}" for value in hook["original"]))
        if hook["kind"] != "return":
            lines.extend((
                f"mov dword ptr [0x{remote_base + LAST_COMPLETE:X}], {stage}",
                f"mov dword ptr [0x{remote_base + AFTER + stage * 4:X}], 1",
                f"jmp 0x{hook['resume']:X}",
            ))
        source = "\n".join(lines)
        for name, address in replacements.items():
            source = source.replace(name, f"0x{address:X}")
        hook["source"] = source

    code = bytearray()
    destinations = {}
    count = 0
    ks = Ks(KS_ARCH_X86, KS_MODE_32)
    for hook in HOOKS:
        address = remote_base + len(code)
        destinations[hook["site"]] = address
        encoded, instruction_count = ks.asm(hook["source"], address)
        code.extend(encoded)
        count += instruction_count
    assert len(code) <= DATA_OFFSET, f"Apt 回调探针代码越界：0x{len(code):X}"
    image = bytes(code).ljust(DATA_OFFSET, b"\x90") + bytes(SIZE - DATA_OFFSET)
    return image, count, destinations


def main():
    probe_base = 0x10000000
    image, count, destinations = build(probe_base)
    (ROOT / "lan_apt_callback_probe.bin").write_bytes(image)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    lines = [f"probe_base=0x{probe_base:X}", f"size=0x{len(image):X}", f"instructions={count}", ""]
    for ins in md.disasm(image[:DATA_OFFSET], probe_base):
        lines.append(f"0x{ins.address:X}: {ins.bytes.hex(' '):<24} {ins.mnemonic} {ins.op_str}")
    output = ROOT / "lan_apt_callback_probe_disassembly.txt"
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Apt 回调阶段探针静态生成成功：0x{len(image):X} 字节，{count} 条指令，{len(HOOKS)} 个记录点")
    print(f"反汇编校验：{output}")


if __name__ == "__main__":
    main()
