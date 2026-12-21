# -*- coding: utf-8 -*-
"""启动测试副本并注入最小 LAN UI 状态控制器。"""
import argparse
import ctypes
import hashlib
import json
import struct

import lan_return_injector as base
import lan_session_controller as lan_session
import lan_native_room as native_room
import lan_apt_callback_probe as apt_callback_probe
import ui_factory_probe
from lan_ui_controller import (
    DATA_OFFSETS, MAX_REGISTRATION_RECORDS, MAX_ROOTS, MESSAGE_REGISTER,
    QUERY_ENTRY_OFFSET, QUERY_REGISTER, REGISTER_STOLEN, SIZE, build,
)


def prepare(windowed=True, host_name="Host"):
    digest = hashlib.sha256(base.EXE.read_bytes()).hexdigest()
    if digest != base.EXPECTED_SHA256:
        raise RuntimeError(f"测试程序哈希不匹配：{digest}")
    display_arguments = "-win -xres 1024 -yres 768" if windowed else ""
    command = f'"{base.EXE}" {display_arguments} -config "{base.CONFIG}"'
    startup = base.STARTUPINFOW()
    startup.cb = ctypes.sizeof(startup)
    info = base.PROCESS_INFORMATION()
    if not base.kernel32.CreateProcessW(
        str(base.EXE), ctypes.create_unicode_buffer(command), None, None, False,
        base.CREATE_SUSPENDED, None, str(base.TEST_ROOT), ctypes.byref(startup), ctypes.byref(info),
    ):
        base.win_error("创建暂停的 LAN UI 测试进程")
    process = info.hProcess
    try:
        expected_entries = [
            (MESSAGE_REGISTER, REGISTER_STOLEN),
            (QUERY_REGISTER, REGISTER_STOLEN),
            (ui_factory_probe.FACTORY, ui_factory_probe.STOLEN),
        ] + [(hook["site"], hook["original"]) for hook in apt_callback_probe.HOOKS]
        for address, expected in expected_entries:
            original = base.read_memory(process, address, len(expected))
            if original != expected:
                raise RuntimeError(f"挂钩函数 0x{address:X} 入口字节不匹配：{original.hex(' ')}")
        remote = base.kernel32.VirtualAllocEx(
            process, None, 0x2000 + lan_session.REMOTE_SIZE + native_room.REMOTE_SIZE,
            base.MEM_COMMIT | base.MEM_RESERVE, base.PAGE_EXECUTE_READWRITE,
        )
        if not remote:
            base.win_error("分配 LAN UI、会话与原生房间代码页")
        remote = int(remote)
        session_base = remote + 0x2000
        room_base = remote + 0x2000 + lan_session.REMOTE_SIZE
        factory_probe_base = remote + 0x1000
        apt_callback_probe_base = room_base + apt_callback_probe.BASE_OFFSET
        manager_trace_end = room_base + native_room.MANAGER_IMAGE_END
        if apt_callback_probe_base < manager_trace_end:
            raise RuntimeError("Apt 回调探针与管理器跟踪存根地址重叠")
        if apt_callback_probe_base + apt_callback_probe.SIZE > room_base + native_room.REMOTE_SIZE:
            raise RuntimeError("Apt 回调探针超出原生房间模块分配区")
        code, _ = build(remote, session_base, room_base)
        session_image, session_instructions = lan_session.build(session_base)
        room_image, room_instructions = native_room.build(room_base, host_name=host_name)
        factory_image, factory_instructions = ui_factory_probe.build(factory_probe_base)
        apt_image, apt_instructions, apt_targets = apt_callback_probe.build(apt_callback_probe_base)
        base.write_memory(process, remote, code)
        base.write_memory(process, session_base, session_image)
        base.write_memory(process, room_base, room_image)
        base.write_memory(process, factory_probe_base, factory_image)
        base.write_memory(process, apt_callback_probe_base, apt_image)
        base.SESSION.parent.mkdir(parents=True, exist_ok=True)
        (base.SESSION.parent / "lan_session.json").write_text(json.dumps({
            "pid": info.dwProcessId,
            "remote_base": session_base,
            "instructions": session_instructions,
        }, indent=2), encoding="utf-8")
        patch_entries = [
            (MESSAGE_REGISTER, remote, 5),
            (QUERY_REGISTER, remote + QUERY_ENTRY_OFFSET, 5),
            (ui_factory_probe.FACTORY, factory_probe_base, len(ui_factory_probe.STOLEN)),
        ] + [
            (hook["site"], apt_targets[hook["site"]], len(hook["original"]))
            for hook in apt_callback_probe.HOOKS
        ]
        for address, target, patch_size in patch_entries:
            jump = b"\xE9" + struct.pack("<i", target - (address + 5))
            jump = jump.ljust(patch_size, b"\x90")
            old = base.wintypes.DWORD()
            if not base.kernel32.VirtualProtectEx(
                process, base.LPVOID(address), len(jump), base.PAGE_EXECUTE_READWRITE,
                ctypes.byref(old),
            ):
                base.win_error(f"修改挂钩函数 0x{address:X} 保护属性")
            base.write_memory(process, address, jump)
            if not base.kernel32.VirtualProtectEx(
                process, base.LPVOID(address), len(jump), old.value, ctypes.byref(old),
            ):
                base.win_error(f"恢复挂钩函数 0x{address:X} 保护属性")
            if not base.kernel32.FlushInstructionCache(process, base.LPVOID(address), len(jump)):
                base.win_error(f"刷新挂钩函数 0x{address:X} 指令缓存")
        session = {
            "pid": info.dwProcessId,
            "tid": info.dwThreadId,
            "remote_base": remote,
            "root_count": remote + DATA_OFFSETS["root_count"],
            "return_count": remote + DATA_OFFSETS["return_count"],
            "last_message": remote + DATA_OFFSETS["last_message"],
            "controller": "lan_ui",
            "native_room": True,
            "player_name": host_name,
            "factory_probe_base": factory_probe_base,
            "factory_count": factory_probe_base + ui_factory_probe.COUNT_OFFSET,
            "factory_total_count": factory_probe_base + ui_factory_probe.TOTAL_COUNT_OFFSET,
            "factory_game_setup_count": factory_probe_base + ui_factory_probe.GAME_SETUP_COUNT_OFFSET,
            "factory_records": factory_probe_base + ui_factory_probe.RECORDS_OFFSET,
            "apt_callback_probe_base": apt_callback_probe_base,
            "apt_callback_probe_instructions": apt_instructions,
            "exe": str(base.EXE),
            "state": "suspended",
        }
        base.SESSION.parent.mkdir(parents=True, exist_ok=True)
        base.SESSION.write_text(json.dumps(session, ensure_ascii=False, indent=2), encoding="utf-8")
        print("最小 LAN UI 状态控制器与 UI 工厂诊断探针已写入，测试进程仍保持暂停。")
        print(f"PID={info.dwProcessId}，远程代码=0x{remote:X}，工厂探针=0x{factory_probe_base:X}")
        print(f"工厂探针指令={factory_instructions}，会话文件：{base.SESSION}")
    except Exception:
        base.kernel32.TerminateProcess(process, 1)
        raise
    finally:
        base.kernel32.CloseHandle(info.hThread)
        base.kernel32.CloseHandle(process)


def status():
    session, process = base.open_saved_process(base.PROCESS_QUERY_LIMITED_INFORMATION | 0x0010)
    try:
        if session.get("controller") != "lan_ui":
            raise RuntimeError("当前保存会话不是 LAN UI 控制器")
        remote = int(session["remote_base"])
        names = (
            "root_count", "return_count", "last_message", "init_count",
            "query_count", "host_count", "join_count", "last_query",
            "query_reg_count", "message_reg_mask", "query_true_count",
        )
        values = struct.unpack("<11I", base.read_memory(process, remote + DATA_OFFSETS["root_count"], 44))
        stats = dict(zip(names, values))
        print(f"PID={session['pid']}，状态={session['state']}，Apt 根对象={stats['root_count']}")
        print(f"查询注册={stats['query_reg_count']}，消息注册掩码=0x{stats['message_reg_mask']:X}")
        print(f"初始化={stats['init_count']}，查询={stats['query_count']}，返回真={stats['query_true_count']}")
        print(f"建房点击={stats['host_count']}，加入点击={stats['join_count']}，返回={stats['return_count']}")
        print(f"最近消息=0x{stats['last_message']:08X}，最近查询=0x{stats['last_query']:08X}")
        list_queries = struct.unpack(
            "<3I", base.read_memory(process, remote + DATA_OFFSETS["game_query_count"], 12),
        )
        print(f"游戏列表查询={list_queries[0]}，玩家列表查询={list_queries[1]}，名称查询={list_queries[2]}")
        for label, count_name, records_name in (
            ("消息", "all_message_reg_count", "message_registrations"),
            ("查询", "all_query_reg_count", "query_registrations"),
        ):
            count = min(struct.unpack("<I", base.read_memory(process, remote + DATA_OFFSETS[count_name], 4))[0], MAX_REGISTRATION_RECORDS)
            raw = base.read_memory(process, remote + DATA_OFFSETS[records_name], count * 4)
            registrations = struct.unpack(f"<{count}I", raw) if count else ()
            print(f"全部{label}注册={count}：" + "，".join(f"0x{value:08X}" for value in registrations))
        network = lan_session.read_status(process, remote + 0x2000)
        print(f"真实会话={network['state_name']}，网络错误={network['error']}，广播={network['broadcasts_sent']}")
        print(f"房间状态文本={network['status_text']}")
        ui_system_result, ui_system_count = struct.unpack(
            "<2I", base.read_memory(process, remote + DATA_OFFSETS["ui_system_result"], 8),
        )
        print(f"字符串转场调用={ui_system_count}，返回=0x{ui_system_result:08X}")
        if session.get("factory_probe_base"):
            probe_base = int(session["factory_probe_base"])
            factory_count, factory_total, game_setup_count = struct.unpack(
                "<3I", base.read_memory(process, probe_base + ui_factory_probe.COUNT_OFFSET, 12),
            )
            recorded_count = min(factory_count, ui_factory_probe.MAX_HASHES)
            raw = base.read_memory(
                process, probe_base + ui_factory_probe.RECORDS_OFFSET, recorded_count * 4,
            )
            factory_hashes = struct.unpack(f"<{recorded_count}I", raw) if recorded_count else ()
            print(
                f"UI 工厂总调用={factory_total}，GameSetup 调用={game_setup_count}，"
                f"首批记录={factory_count}"
            )
            print("UI 工厂散列：" + "，".join(f"0x{value:08X}" for value in factory_hashes))
        if session.get("native_room"): 
            room_base = remote + 0x2000 + lan_session.REMOTE_SIZE
            room_pointer, prepare_stage, prepare_count, destroy_count = struct.unpack(
                "<4I", base.read_memory(process, room_base + native_room.DATA["room_pointer"], 16),
            )
            native_pointer, update55f5, update55f2, update_root = struct.unpack(
                "<4I", base.read_memory(process, remote + DATA_OFFSETS["native_room"], 16),
            )
            print(
                f"原生房间=0x{room_pointer:08X}，准备阶段=0x{prepare_stage:X}，"
                f"准备={prepare_count}，清理={destroy_count}"
            )
            print(
                f"控制器房间=0x{native_pointer:08X}，更新根=0x{update_root:08X}，"
                f"55F5=0x{update55f5:08X}，55F2=0x{update55f2:08X}"
            )
            if native_room.TRACE_MANAGER_CALLS:
                last_offset, last_caller, call_count = struct.unpack(
                    "<3I", base.read_memory(process, room_base + native_room.MANAGER_TRACE_LAST_OFFSET, 12),
                )
                print(
                    f"管理器最后调用=+0x{last_offset:02X}，调用者返回=0x{last_caller:08X}，"
                    f"总调用={call_count}"
                )
        if session.get("apt_callback_probe_base"):
            probe_base = int(session["apt_callback_probe_base"])
            raw = base.read_memory(
                process, probe_base + apt_callback_probe.DATA_OFFSET,
                apt_callback_probe.AFTER + apt_callback_probe.ARRAY_STRIDE - apt_callback_probe.DATA_OFFSET,
            )

            def probe_dword(offset):
                return struct.unpack_from("<I", raw, offset - apt_callback_probe.DATA_OFFSET)[0]

            last_stage = probe_dword(apt_callback_probe.LAST_STAGE)
            last_complete = probe_dword(apt_callback_probe.LAST_COMPLETE)
            last_name = apt_callback_probe.STAGE_NAMES.get(last_stage, "无")
            complete_name = apt_callback_probe.STAGE_NAMES.get(last_complete, "无")
            print(f"Apt 最后阶段={last_stage}（{last_name}），最后完成={last_complete}（{complete_name}）")
            for hook in apt_callback_probe.HOOKS:
                stage = hook["stage"]
                if not probe_dword(apt_callback_probe.HITS + stage * 4):
                    continue
                entered = probe_dword(apt_callback_probe.ESP_STACK + stage * 4)
                returned = bool(probe_dword(apt_callback_probe.AFTER + stage * 4))
                print(f"  阶段 {stage} {hook['name']}：ESP=0x{entered:08X}，返回={int(returned)}")
                if stage == 1:
                    values = struct.unpack_from("<5I", raw, apt_callback_probe.ENTRY_STACK - apt_callback_probe.DATA_OFFSET)
                    print("    入口栈=" + "，".join(f"0x{value:08X}" for value in values))
                elif stage == 90:
                    values = struct.unpack_from("<5I", raw, apt_callback_probe.EXIT_STACK - apt_callback_probe.DATA_OFFSET)
                    print("    出口栈=" + "，".join(f"0x{value:08X}" for value in values))
        root_count = min(stats["root_count"], MAX_ROOTS)
        if root_count:
            raw = base.read_memory(process, remote + DATA_OFFSETS["objects"], root_count * 0x40)
            for index in range(root_count):
                root, state = struct.unpack_from("<I48xI", raw, index * 0x40 + 4)
                print(f"  对象 {index}: Apt=0x{root:08X}，LAN 状态={state}")
    finally:
        base.kernel32.CloseHandle(process)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "resume", "status", "abort"))
    args = parser.parse_args()
    if args.action == "prepare":
        prepare()
    elif args.action == "status":
        status()
    elif args.action == "resume":
        base.resume()
    else:
        base.abort()


if __name__ == "__main__":
    main()
