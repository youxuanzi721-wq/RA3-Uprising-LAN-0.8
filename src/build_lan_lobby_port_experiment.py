# -*- coding: utf-8 -*-
"""独立构建原版 LAN 大厅实验模块；不覆盖当前已验证的房间移植产物。"""
from pathlib import Path

import build_lan_manager_port as base

ROOT = Path(__file__).resolve().parent
base.OUTPUT = ROOT / "lan_lobby_port_experiment.bin"
base.MANIFEST = ROOT / "lan_lobby_port_experiment_manifest.json"
base.DISASSEMBLY = ROOT / "lan_lobby_port_experiment_disassembly.txt"
base.FUNCTION_LENGTHS = {
    **base.FUNCTION_LENGTHS,
    # 9FC859 的返回后仍有汇回该返回点的分支；真实末尾为 9FC891。
    0x9FC1F0: 0x6A1,
}

LOBBY_FUNCTIONS = (
    # 原版 LAN 大厅主页面、嵌入式查询／消息／通知回调。
    0xB02A30, 0xB02AD0, 0xB02B50, 0xB015A0, 0xAF51F0, 0xB02E40,
    0xB02010, 0xB02590, 0xB02240, 0xB022A0, 0xB02610, 0xB02640, 0xB02680, 0xB02510, 0xB02FA0,
    0xB017E0, 0xB02530, 0xB02B70, 0xB02C70,
    0xB01630, 0xB01820, 0xB019B0, 0xB01AF0, 0xB020E0, 0xB02090,
    0xB01D40, 0x5FFB60, 0x65A3D0, 0xAA9500,
    # 大厅创建、初始化、周期更新和关闭。
    0xB01BF0, 0x63D8E0, 0x63D9C0, 0x6863D0, 0x658550,
    0x633430, 0x633470, 0x633580,
    0x613C80, 0x62C8F0, 0x63D650, 0x658500, 0x606210, 0x4CB8D0, 0x534F80, 0x61E660,
    0x988660, 0x62E450, 0x636880, 0x6365C0, 0x92C6B0, 0x4CBFB0,
    # 周期更新的 LAN 专属分派。
    0x658F60, 0x682DD0, 0x646680, 0x659290, 0x665A70, 0x63E1A0,
    0x659B60, 0x62CA80, 0x62CAD0, 0x63E210, 0x63E310, 0x62CB30,
    0x66F5D0, 0x62CBB0, 0x63E4D0, 0x659F70, 0x62CC00,
    0x62C940, 0x631C50, 0x63BC20, 0x680170, 0x65CCA0, 0x67FFF0,
    0x601EF0, 0x4CA580, 0x4CA590, 0x4CA770,
)
# 无起义精确匹配或存在多个语义不同候选的函数保留原版实现，不盲选原生地址。
EXTRA_PORTED = (
    0x4181E0, 0x4CA570, 0x4CB370, 0x4CBD80, 0x4CBE40, 0x4CC500,
    0x4CC600, 0x4CC620, 0x4D06F0, 0x4FDF50, 0x52BD00, 0x613BF0,
    0x629E70, 0x629EA0, 0x629F10, 0x629FB0, 0x62C9F0, 0x62CD30,
    0x632610, 0x632C00, 0x63BC00, 0x63D170, 0x63DE80, 0x63E540,
    0x646250, 0x646450, 0x646580, 0x646760, 0x6467B0, 0x646990,
    0x646A90, 0x65E270, 0x6630D0, 0x665CC0, 0x67FA40, 0x839580,
    0xB01680, 0xB01FF0, 0xB026D0, 0xB02850, 0xB028C0,
    # 第二轮展开依赖；多匹配和零匹配同样保留移植。
    0x416A30, 0x4CA940, 0x4CB710, 0x4CC320, 0x4D39A4, 0x548140,
    0x62CC70, 0x6335E0, 0x6453B0, 0x646F60, 0x665A40,
    0xB016D0, 0xB01720, 0xB01780, 0xB01EE0, 0xB01F20, 0xB01F80, 0xB02560,
)
EXACT_NATIVE = {
    # 首轮已列入移植、但复核后确认可复用起义原生的函数。
    # AF51F0 不得映射 B16D90：实测异常进入 B16D7A，证明该匹配位于异函数内部。
    # 保留 LOBBY_FUNCTIONS 中的原版 AF51F0 移植。
    # B02680 不得映射 931290：前者用 4CB6D0 释放共享文本，后者用 5052B0 释放虚表对象。
    # 保留原版 B02680 移植，并将 4CB6D0 重定位到起义原生 4D1EC0。
    0x5FFB60: 0x60B690,
    0xAA9500: 0xABC8C0,
    0x62C8F0: 0x637410,
    0x63D650: 0x6472B0,
    0x658500: 0x65D9E0,
    0x606210: 0x612090,
    0x534F80: 0x53B9F0,
    0x988660: 0x99C130,
    0x6365C0: 0x640340,
    # 0.8：4CBFB0 是窄字符串赋值，必须使用 4D27D0；宽字符串 4CC2D0 仍映射 4D2AF0。
    0x4CBFB0: 0x4D27D0,
    0x680170: 0x680FC0,
    0x65CCA0: 0x6602D0,
    0x67FFF0: 0x680F60,
    # 第二轮缺失控制流中的唯一精确匹配。
    0x4011A0: 0x4011B0,
    0x4169E0: 0x416970,
    0x4CA860: 0x4D1000,
    0x4CAE50: 0x4D1640,
    0x4CBA80: 0x4D22A0,
    0x4CBAD0: 0x4D22F0,
    0x4CBCC0: 0x4D24E0,
    0x4CBF50: 0x4D2540,
    0x571220: 0x579950,
    0x645210: 0x64DEE0,
    0x65C2C0: 0x65F950,
    0x65C6F0: 0x6C8700,
    0x667920: 0x870660,
    0x67B660: 0x628020,
    0x838790: 0x847540,
    0x92F6D0: 0x943290,
}
# 第三轮：全虚表展开后的唯一原生匹配与保留移植项。
EXACT_NATIVE.update({
    0x416720: 0x416780,
    0x45D3C0: 0x45F050,
    0x4CC200: 0x4D2A20,
    0x4CC370: 0x4D2B90,
    0x530A50: 0x537520,
    0x5447D0: 0x54BEC0,
    0x54A990: 0x551FF0,
    0x626C90: 0x631B20,
    0x6272F0: 0x632180,
    0x63A640: 0x6444A0,
    0x660AD0: 0x663FA0,
    0x6EA320: 0x8BFDD0,
    0x839550: 0x848300,
    0x83E250: 0x52C530,
    0x985A50: 0x999520,
    0x9872E0: 0x99ADB0,
    0x98ACB0: 0x99E710,
    0x98BE80: 0x99F8E0,
    0x98FA10: 0x9A3470,
    0x98FAA0: 0x9A3500,
    0x98FC50: 0x9A36D0,
    0x9CE490: 0x9E2170,
    0x9FC1F0: 0xA0BB30,
})
EXTRA_PORTED = (*EXTRA_PORTED,
    0x401120, 0x4CB2B0, 0x4CBEA0, 0x4CC7A0, 0x548610, 0x5FF4F0,
    0x619E80, 0x62C8D0, 0x62CE50, 0x62CE90, 0x62CED0, 0x62CF20,
    0x631C80, 0x6336D0, 0x638580, 0x63CC00, 0x644910, 0x6468F0,
    0x65A060, 0x65A0C0, 0x65A250, 0x65A2B0, 0x65A310, 0x65A370,
    0x664E00, 0x7DF6A0, 0x9FC1F0,
    # small virtual thunks referenced by immediate function pointers
    0x4181D0, 0x85A8A0, 0x85A8B0, 0xAE53C0,
)
# 自动虚表新增函数中的唯一原生匹配；身份语义无充分证据的短函数不在此列。
EXACT_NATIVE.update({
    0x868F00: 0xB7A470,
    0xB0D0C0: 0x87E370,
    0x985090: 0x998B50,
    0x985120: 0x998BE0,
    0x985A00: 0x9994D0,
    0x9853E0: 0x998EA0,
    0x9853A0: 0x998E60,
    0x985360: 0x998E20,
    0x985320: 0x998DE0,
    0x9852E0: 0x998DA0,
    0x985290: 0x998D50,
    0x986E50: 0x99A920,
    0x985250: 0x998D10,
    0x986E00: 0x99A8D0,
    0x985200: 0x998CC0,
    0x986D60: 0x99A830,
    0x9851C0: 0x998C80,
    0x986CF0: 0x99A7C0,
    0x986C90: 0x99A760,
    0x988870: 0x99C340,
    0x988710: 0x99C1E0,
    0x4D43F0: 0x4DAC30,
    0x4D42D0: 0x4DAB10,
    0x4D4300: 0x4DAB40,
    0x4D42A0: 0x4DAAE0,
    0x4D4390: 0x4DABD0,
    0x4D4330: 0x4DAB70,
    0x4D4240: 0x4DAA80,
    0x4D4210: 0x4DAA50,
    0x4D4270: 0x4DAAB0,
    0x985510: 0x998FD0,
    0x986EA0: 0x99A970,
    0x4D4C70: 0x4DB5A0,
    0x6E4C10: 0x6F8CC0,
    0x7DF5F0: 0x6D44E0,
    0x548210: 0x54F960,
    0x632A90: 0x63CC50,
    0x62C540: 0x6370A0,
    0x63CCB0: 0x646910,
    0x662D60: 0x666120,
    0x63CE20: 0x646A80,
    0x6328A0: 0x63CA60,
    0x632860: 0x63CA20,
    0x63D0F0: 0x646D50,
    0x62C490: 0x637010,
    0x656A30: 0x65BF10,
    0x6328D0: 0x63CA90,
    0x632920: 0x63CAE0,
    0x4DDEB0: 0x4E4C30,
    0x656B80: 0x65C060,
    0x62C500: 0x637060,
    0x62C6B0: 0x63A7D0,
})
EXACT_NATIVE.update({
    0x5B2610: 0x5BE440,
    0x6493E0: 0x57EDD0,
    0x8413E0: 0x84FD00,
    0x988690: 0x99C160,
})
EXTRA_PORTED = (*EXTRA_PORTED,
    0x4CAC20, 0x4CBB80, 0x4CBEF0, 0x4CC000, 0x4CC810, 0x4D40E0,
    0x548510, 0x5B0FD0, 0x5B2750, 0x618CD0, 0x649460,
    0x544920, 0x612470,
)
EXACT_NATIVE.update({
    0x416D80: 0x416D40,
    0x4CA900: 0x4D10A0,
    0x4CBB20: 0x4D2340,
    0x4D0720: 0x4D6F00,
    0x50DBA0: 0x515050,
    0x60ADF0: 0x6169C0,
    0xB74A10: 0xB800B0,
    0xB74A50: 0x9E2300,
    # 63CFC0 移植后的唯一新增控制流依赖；与起义 4E08B0 规范化完全一致。
    0xA87E30: 0x4E08B0,
})
EXTRA_PORTED = (*EXTRA_PORTED, 0x60F050, 0x63CFC0)
ORIGINAL_IMAGE = base.core.load(base.core.ORIGINAL)


def read_original_table(address, count):
    offset = base.core.va_to_offset(ORIGINAL_IMAGE, address)
    raw = ORIGINAL_IMAGE["data"][offset:offset + count * 4]
    return tuple(int.from_bytes(raw[index:index + 4], "little") for index in range(0, len(raw), 4))


def read_original_data(address, size):
    offset = base.core.va_to_offset(ORIGINAL_IMAGE, address)
    raw = bytes(ORIGINAL_IMAGE["data"][offset:offset + size])
    if len(raw) != size:
        raise RuntimeError(f"原版数据读取不完整：0x{address:X}")
    return raw


VTABLE_SPECS = {
    0xBE8A78: 222,
    0xBEE868: 9,
    0xC15CC0: 35,
    # +0xFC 起是宽字符串 SYSTEM（首 dword 0x00590053），不是虚表第 64 项。
    0xC15DE0: 63,
    0xC16374: 46,
    0xC16398: 37,
    0xBEE8DC: 4,
    0xC14940: 81,
    0xBEBAA4: 2,
    0xBEE8BC: 4,
    0xC14A30: 21,
    0xC16CE8: 21,
}
JUMP_TABLE_SPECS = {
    0xB02F74: 8,
    0xB024E0: 11,
    0x686B70: 20,
    0x664520: 5,
    0x66454C: 5,
    0x647AC0: 5,
    0x985500: 4,
}
EXTRACTED_VTABLES = {address: read_original_table(address, count) for address, count in VTABLE_SPECS.items()}
EXTRACTED_JUMP_TABLES = {address: read_original_table(address, count) for address, count in JUMP_TABLE_SPECS.items()}
# 6630D0 的两层 switch 先查原版字节映射，再索引上述 664520／66454C 跳转表。
# 起义同地址已是机器码；若不移植，HPlayer 会在 664539 读到 0xC0 并跳入空地址。
# 647AD4 是另一移植函数使用的同类映射，由扩大后的绝对偏移扫描发现。
BYTE_TABLE_SPECS = {
    0x664534: (22, 0x664520),
    0x664560: (12, 0x66454C),
    0x647AD4: (12, 0x647AC0),
}
EXTRACTED_BYTE_TABLES = {}
for address, (size, jump_table) in BYTE_TABLE_SPECS.items():
    raw = read_original_data(address, size)
    target_count = JUMP_TABLE_SPECS[jump_table]
    if any(value >= target_count for value in raw):
        raise RuntimeError(f"switch 字节映射越界：0x{address:X}")
    EXTRACTED_BYTE_TABLES[address] = raw
VTABLE_FUNCTIONS = tuple(dict.fromkeys(
    entry for entries in EXTRACTED_VTABLES.values() for entry in entries if entry
))
# 通过立即数函数指针引用、但不在上述虚表中的函数。
POINTER_FUNCTIONS = (0x402910, 0x4DAD60, 0x609C00, 0x868F00, 0x6458D0)
BASE_PORTED = base.PORTED
BASE_NATIVE = base.NATIVE
FORCE_PORTED = {
    0x61CD40, 0x60EB80, 0x6191C0, 0x6125D0, 0x6157B0, 0x9CE670,
    0x65A130, 0x65A190, 0x65A430, 0x65A4A0,
    0x62EA80, 0x4CEA40, 0x4CEB40, 0x922100,
    # 双机加入简化路径在原生 646C20 内破坏堆；保留原版位置设置及依赖解析。
    0x63CFC0,
}
ALL_PORTED = tuple(dict.fromkeys((*BASE_PORTED, *LOBBY_FUNCTIONS, *EXTRA_PORTED, *POINTER_FUNCTIONS, *VTABLE_FUNCTIONS, *FORCE_PORTED)))
base.PORTED = tuple(
    address for address in ALL_PORTED
    if address not in EXACT_NATIVE and (address in FORCE_PORTED or address not in BASE_NATIVE or address in BASE_PORTED)
)
base.NATIVE = {
    **base.NATIVE,
    **EXACT_NATIVE,
    # 原版 GameSetup 页面基类与起义同名基类的逐槽对应。
    0xA825F0: 0xA92490,
    0xA825C0: 0xA92460,
    0xA824C0: 0xA92360,
    0xA824E0: 0xA92380,
    0xA82500: 0xA923A0,
    0xA82520: 0xA923C0,
    0xA82540: 0xA923E0,
    0xA82560: 0xA92400,
    0xA82580: 0xA92420,
    0xA825A0: 0xA92440,
    0x7EDCC0: 0x7FBF20,
    0x4169A0: 0x416930,
    # 规范化函数体只有唯一精确匹配，且不是导入 thunk 的原生依赖。
    0x4169C0: 0x416950,
    0x4CA2D0: 0x4D0A80,
    0x4CA9A0: 0x4D1340,
    0x4CB020: 0x4D1790,
    0x4CB450: 0x4D1C40,
    0x4CBBC0: 0x4D23E0,
    0x4CC2D0: 0x4D2AF0,
    0x5306B0: 0x537180,
    0x530D10: 0x5379F0,
    0x549EE0: 0x551560,
    0x6139A0: 0x61F6A0,
    0x613A30: 0x61F730,
    0x613AF0: 0x61F7F0,
    0x61CD40: 0x628020,
    0x62C340: 0x636EE0,
    0x62E7D0: 0x638D00,
    0x632730: 0x63C940,
    0x6392C0: 0x6430E0,
    0x65DC00: 0x661160,
    0x662DA0: 0x666160,
    0x668790: 0x66A560,
    0x668BB0: 0x66A610,
    0x668C40: 0x66A660,
    0x671E00: 0x673210,
    0x6C7FB0: 0x660160,
    0x92C640: 0x940250,
    0x92C660: 0x940270,
    0x92C880: 0x940460,
    0x92C930: 0x940510,
    0x93BD50: 0x94F9B0,
    0x9CE430: 0x9E2130,
    0x9CE450: 0x9E2130,
    0x9FCA60: 0xA0C3A0,
    0xA80D60: 0xA90AF0,
    0xA96640: 0xAA7A00,
}
for forced_port in FORCE_PORTED:
    base.NATIVE.pop(forced_port, None)
base.IMPORT_THUNKS = {
    **base.IMPORT_THUNKS,
    0xB9A4E6: ("WS2_32.dll", "setsockopt"),
    0xB9A50A: ("WS2_32.dll", "WSACleanup"),
    0xB9A510: ("WS2_32.dll", "WSAStartup"),
    0xB9A52E: ("WS2_32.dll", "gethostbyname"),
    0xB9A546: ("WS2_32.dll", "ntohl"),
    0xB9A552: ("WS2_32.dll", "gethostname"),
    0xB9A54C: ("WS2_32.dll", "inet_addr"),
    0xB9A540: ("WS2_32.dll", "ntohs"),
}
base.GLOBALS = {
    **base.GLOBALS,
    0xC7E28C: 0xC90948,
    0xBEC0EC: 0xC90948,
    0xCE2F8C: 0xCF688C,
    0xCE2FC8: 0xCF68C8,
    0xCE2FD0: 0xCF68D0,
    0xCE3A74: 0xCF734C,
    0xCE3A78: 0xCF7350,
    0xCDB764: 0xCEF00C,
    # 由唯一原生函数对的同指令操作数推导，或经相邻全局块与交叉引用核实。
    0xBCBDB0: 0xBD6E30,
    0xBE858C: 0xBF42D4,
    0xBEBA9C: 0xBF78D0,
    0xC0D048: 0xC1AA20,
    0xC0D04C: 0xC1AA24,
    0xCACB2C: 0xCBEBCC,
    0xCD7E84: 0xCEB704,
    0xCE2FF4: 0xCF68F4,
    # 原版 30 秒计时器对应起义 CF76DC 的原生计时器；不得覆盖 CF7674 观察者列表头。
    0xCE3E1C: 0xCF76DC,
    0xCE3EF8: 0xCF77B8,
    0xBD1DBC: 0xBDD3E0,
    0xBE8B1C: 0xBF4B9C,
    0xBED77C: 0xBF963C,
    0xC0E4B0: 0xC1BE88,
    0xC0E554: 0xC1BF1C,
    0xC15DBC: 0xC23618,
    0xC16304: 0xC239C0,
    0xC16C1C: 0xC240D4,
    0xC17360: 0xC247A4,
    0xCB1074: 0xCC5110,
    0xCDD308: 0xCF0BE0,
    0xCE8C98: 0xCFC730,
    0xD07338: 0xD1AE08,
    0xCDD30C: 0xCF0BE4,
}
if base.GLOBALS[0xCE3D9C] != 0xCF7674 or base.GLOBALS[0xCE3E1C] != 0xCF76DC:
    raise AssertionError("观察者列表头与 30 秒计时器的全局重定位必须保持已验证映射")
if base.GLOBALS[0xCE3D9C] == base.GLOBALS[0xCE3E1C]:
    raise AssertionError("禁止计时器覆盖观察者列表头")
base.OWN_RAW_DATA = {
    **base.OWN_RAW_DATA,
    **EXTRACTED_BYTE_TABLES,
    0xBE6200: bytes.fromhex("00 00 80 3F"),
    0xC0A4E4: bytes.fromhex("0A D7 A3 3C"),
    0xCB037C: b"\xFF\xFF\xFF\xFF",
    0xCD7E64: b"\0\0",
    0xCB10A4: bytes.fromhex("FF 00 FF FF"),
    0xCB10AC: bytes.fromhex("FF FF 80 FF"),
    0xCB10B0: bytes.fromhex("FF FF FF FF"),
    0xCD8E50: b"\0\0\0\0",
    0xCD8E54: b"\0\0\0\0",
    0xCE3E18: b"\0\0\0\0",
    # 原版 LAN 监听列表是独立对象，不能与起义 CF7610 的其它事件列表混用。
    0xCE3DB8: bytes(16),
    # 起义已删除这些原版 LAN 周期状态引用，实验模块自行保存，不能乱指全局。
    0xCE3A69: b"\0",
    0xCE3A6A: b"\0",
    0xCE3A6B: b"\0",
}
base.DATA_ALIASES = {
    **base.DATA_ALIASES,
    0xCE3DBC: (0xCE3DB8, 4),
    0xCE3DC0: (0xCE3DB8, 8),
    0xCE3DC4: (0xCE3DB8, 12),
}
base.OWN_WIDE_STRINGS = {
    **base.OWN_WIDE_STRINGS,
    0xBE7E00: " \n\r\t",
    0xC87538: "[%.3s] %s",
    0xCAD698: "-_*'\"",
    0xC16218: "GUI:WrongNumberOfPlayers",
    0xC1624C: "GUI:RuleChangeWarning",
    0xC16278: "LAN:GameStartTimerPlural",
    0xC162AC: "LAN:GameStartTimerSingular",
    0xC162E4: "GUI:PlayerNoMap",
    0xC16308: "Type,",
    0xC16CB8: "%8.8X%8.8X",
    0xC16CD0: "] ",
    0xC16CD8: "[",
}
base.OWN_ASCII_STRINGS = {
    **base.OWN_ASCII_STRINGS,
    0xBDE390: "Team",
    0xBE8DF0: "BehaviorModule",
    0xBEE88C: "GameSlot",
    0xBEE12C: "IsAutoSaveOrNot",
    0xBEE364: "SaveFileType",
    0xBEE8EC: "SaveGameInfo",
    0xBEE8CC: "LobbyGameInfo",
    0xC15EEC: "LAN:GameStartTimerPlural",
    0xC15F08: "LAN:GameStartTimerSingular",
    0xC1642C: "LANGameInfo",
    0xC16880: "NAT=%d",
    0xC17314: "GUI:PlayerNoMap",
    0xC17324: "GUI:PlayerNoMapWillTransfer",
    0xC17340: "Handicap",
    0xC1734C: "StartPos",
    0xC17368: "User",
    0xC173A4: "LAN:ErrorUnknown",
    0xBD5FCC: "EASTL",
    0xBD5FD8: "C:\\BF_RA3_QABUILD_EALA-BUILD20\\RA3\\code\\external\\EASTL\\1.06.01\\include\\EASTL/allocator.h",
    0xBE23CC: "\n",
    0xBE5048: "0",
    0xBE50D0: "unknown",
    0xBE50D4: "own",
    0xBE66BC: ":",
    0xBE66C0: ",",
    0xBE72D0: "%x",
    0xBEA4C0: "%d",
    0xC078FC: "PC",
    0xC0D1A0: "=",
    0xC0F690: "Rules",
    0xC0F698: "IPAddress",
    0xC0F6A4: "GameSpyIPAddress",
    0xC0F6B8: "ScrollFactor",
    0xC10068: "UserName",
    0xC11D0C: "RU",
    0xC14A84: "0xfff",
    0xC14A88: "f",
    0xC14A8C: "GUI:Closed",
    0xC14A98: "GUI:BrutalAI",
    0xC14AA8: "GUI:HardAI",
    0xC14AD0: "GUI:Open",
    0xC15DC8: "_EA_RTS_HEADLESS",
    0xC16C94: "%X",
    0xC16CDC: "<Munkee>",
    0xC172AC: "GT",
    0xC172B0: "GSID",
    0xC172B8: "SD",
    0xC172BC: "MS",
    0xC172C0: "MC",
    0xC172C4: "M",
    0xC17358: "HELLO",
    0xC17370: "Host=%s",
    0xC17378: "User=%s",
    0xC186F8: "LAN:PlayerDropped",
    0xC1870C: "LAN:HostNotResponding",
    0xC7F648: "NAMES",
    0xC86F44: "$%s%d",
    0xC8754C: "$%s",
    0xC87550: "GUI:JOINFAILEDGAMEISMOD",
    0xC87568: "GUI:JOINFAILEDMODMISMATCH",
    0xC87584: "%.4s",
    0xC8766C: "GUI:JOINFAILEDCRCMISMATCHDATA",
    0xC8764C: "GUI:JOINFAILEDCRCMISMATCHEXE",
    0xC8762C: "GUI:JOINFAILEDCRCMISMATCHCMD",
    0xC87614: "LAN:ErrorDuplicateName",
    0xC87600: "LAN:ErrorTimeout",
    0xC875EC: "LAN:ErrorGameFull",
    0xC875D4: "LAN:ErrorGameStarted",
    0xC17380: "LAN:ErrorGameExists",
    0xC875C0: "LAN:ErrorGameGone",
    0xC17394: "LAN:ErrorBusy",
    0xC875A8: "LAN:ChatErrorSerialDup",
    0xC8758C: "GUI:JOINFAILEDGENERALERROR",
}

# 原版大厅主页面、查询、消息和通知虚表。未列基类项使用上述原生映射。
base.OWN_VTABLES = {
    **base.OWN_VTABLES,
    **EXTRACTED_VTABLES,
    0xC876C8: (
        0xA825F0, 0xB02B50, 0xA825C0, 0xB015A0, 0xA824E0, 0xAF51F0,
        0xA82520, 0xA82540, 0xB02E40, 0xA82580, 0x7EDCC0, 0xA825A0,
    ),
    0xC876C4: (0xB02010,),
    0xC876C0: (0xB02590,),
    0xC8768C: (
        0xB02240, 0xB022A0, 0x5FF8A0, 0x5FF8A0, 0x5B8550, 0x5FF8A0,
        0xB02610, 0xB02510, 0x5FF8A0, 0xB02FA0, 0x5FF8A0, 0x5B8550,
        0x5FF8A0, 0xB02590, 0xB02010,
    ),
}
base.OWN_JUMP_TABLES = {
    **base.OWN_JUMP_TABLES,
    **EXTRACTED_JUMP_TABLES,
}

if __name__ == "__main__":
    base.main()
