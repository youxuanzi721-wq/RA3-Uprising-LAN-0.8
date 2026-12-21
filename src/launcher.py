# -*- coding: utf-8 -*-
"""起义时刻联机补丁 0.8：联机名配置、Apt 备份还原及全屏／窗口启动。"""
from __future__ import annotations

import argparse
import csv
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import threading
import time

import lan_return_injector as base
import lan_ui_injector as ui
import lan_manager_port_installer as manager
import lan_native_room as native
import lan_session_controller as lan_session
import build_lan_team_options_fix as apt_patch
import player_config
import lan_lobby_passthrough_controller as lobby_controller
import lan_lobby_page_bridge as lobby_page
import lan_lobby_port_experiment_installer as lobby

VERSION = "起义时刻联机补丁 0.8"
PRODUCT = "起义联机0.8"
ORIGINAL_APT_SHA256 = "cdc1ac9a55c9c0b616a469693808589db80358590524ad9e455dd2007df7dcdd"
LEGACY_0_5_APT_SHA256 = "6591aa65ba68adbc83403c94af3fc87461ced21cd2858707f9dd81401367fa82"
LEGACY_0_6_APT_SHA256 = "252d7b7231a34a695871ef879fa8a6e7a2f19f5a12d7488c34426e33d69671a1"
PATCHED_APT_SHA256 = "3a4cd06eb9ed23cd0c07b181c47ee9885e5736d8bf73e8bdd8430f29645cae31"
ACTUAL_ORIGINAL_APT_SHA256 = "7a3964765d298e216f5c67eca498e0d0099c99a62a1092d0217cc1572bdd510a"
LEGACY_INCOMPLETE_APT_SHA256 = "a126b4220cc063548798c9f3240c94899215867d9ab4fa3ceb56acf46efc113d"
APT_UPDATE_INPUTS = {
    ORIGINAL_APT_SHA256: (PATCHED_APT_SHA256, ORIGINAL_APT_SHA256),
    ACTUAL_ORIGINAL_APT_SHA256: (PATCHED_APT_SHA256, ACTUAL_ORIGINAL_APT_SHA256),
    LEGACY_INCOMPLETE_APT_SHA256: (PATCHED_APT_SHA256, ACTUAL_ORIGINAL_APT_SHA256),
    LEGACY_0_5_APT_SHA256: (PATCHED_APT_SHA256, None),
    LEGACY_0_6_APT_SHA256: (PATCHED_APT_SHA256, None),
}
ORIGINAL_APT_SHA256S = frozenset({ORIGINAL_APT_SHA256, ACTUAL_ORIGINAL_APT_SHA256})
EXPECTED_EXE_SHA256 = base.EXPECTED_SHA256
EXPECTED_ROOM_SHA256 = "c95663ecccebfcf8f3e692713225d80abadb752ba4d1e8dd5d950df54d4f8987"
EXPECTED_MANAGER_SHA256 = "2ac0462c4c36cf034ec942b5b4a349852afe96655e31dfd50a3486ed3b2e7710"
EXPECTED_LOBBY_LOADABLE_SHA256 = "6ea54cb085aa77878c837c14659e798d61a8acafcfdffd67d469bce7a05b214c"
BASELINE_MANAGER_SHA256 = "6b188528149feef03506d894b615d94ed0f219be8fb942d36c1601ef95a98202"
RUN_DIR = base.TEST_ROOT / "Data" / "UprisingLAN0.7"
LOG_PATH = RUN_DIR / "last_run.log"
PLAYER_CONFIG_PATH = RUN_DIR / "player_config.json"
BACKUP_NAME = "Apt.big.uprising_lan_0.7.backup"
LEGACY_BACKUP_NAMES = (
    "Apt.big.uprising_lan_0.6.backup",
    "Apt.big.uprising_lan_0.5.backup",
    "Apt.big.uprising_lan_0.4.backup",
    "Apt.big.uprising_lan_0.3.backup",
    "Apt.big.uprising_lan_0.2.backup",
    "Apt.big.uprising_lan_1.0.backup",
)


def decode_profile_text(text: str) -> str:
    """解码游戏配置使用的 ASCII／_XX 混合 UTF-16LE 表示。"""
    data = bytearray()
    index = 0
    while index < len(text):
        if text[index] == "_" and index + 2 < len(text):
            digits = text[index + 1:index + 3]
            try:
                data.append(int(digits, 16))
                index += 3
                continue
            except ValueError:
                pass
        data.extend(text[index].encode("utf-8"))
        index += 1
    if len(data) % 2:
        return text.strip()
    try:
        return data.decode("utf-16-le").rstrip("\0").strip()
    except UnicodeDecodeError:
        return text.strip()


def load_player_profile() -> tuple[str, dict]:
    """首次默认名读取起义当前档案目录；后续始终以保存联机名为准。"""
    appdata = os.environ.get("APPDATA")
    if not appdata:
        raise RuntimeError("未找到 APPDATA，无法读取当前玩家档案。")
    profiles = Path(appdata) / "紅色警戒3 - 起義時刻" / "Profiles"
    directory = profiles / "directory.ini"
    if not directory.is_file():
        raise RuntimeError(f"未找到起义玩家档案索引：{directory}")
    current_profile = None
    for raw_line in directory.read_text(encoding="ascii").splitlines():
        decoded = decode_profile_text(raw_line)
        key, separator, value = decoded.partition("=")
        if separator and key.strip().casefold() == "currentprofile":
            current_profile = value.strip()
    if not current_profile or current_profile in {".", ".."} or any(c in current_profile for c in "/\\"):
        raise RuntimeError("起义玩家档案索引中没有有效的 CurrentProfile。")
    player_name = current_profile.strip()
    if not player_name or len(player_name) > 24 or any(ord(char) < 32 for char in player_name):
        raise RuntimeError("当前起义档案名为空、过长或含控制字符。")
    native.build(0x10000000, host_name=player_name)
    return player_name, {
        "current_profile": current_profile,
        "player_name": player_name,
        "player_name_source": str(directory),
    }


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def log(message: str) -> None:
    if sys.stdout is not None:
        print(message, flush=True)
    if RUN_DIR.is_dir():
        with LOG_PATH.open("a", encoding="utf-8") as stream:
            stream.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}\n")


def validate_root() -> None:
    root = base.TEST_ROOT
    if getattr(sys, "frozen", False):
        executable_root = Path(sys.executable).resolve().parent
        if executable_root != root.resolve():
            raise RuntimeError("独立补丁必须从自身所在的起义根目录运行。")
    required = (
        base.EXE,
        base.CONFIG,
        root / "Data" / "Apt.big",
    )
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        raise RuntimeError(
            "未找到完整的起义文件。必须把本程序放在起义根目录，"
            "使 Data\\ra3ep1_1.0.game 与 RA3EP1_chinese_t_1.0.SkuDef 同时存在。\n"
            + "\n".join(missing)
        )
    actual = file_sha256(base.EXE)
    if actual != EXPECTED_EXE_SHA256:
        raise RuntimeError(
            "起义主程序版本或文件内容不受支持，已停止且未修改任何文件。\n"
            f"期望 SHA-256：{EXPECTED_EXE_SHA256}\n实际 SHA-256：{actual}"
        )
    RUN_DIR.mkdir(parents=True, exist_ok=True)


def process_ids(image_name: str) -> list[int]:
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    raw = subprocess.check_output(
        ["tasklist", "/FI", f"IMAGENAME eq {image_name}", "/FO", "CSV", "/NH"],
        creationflags=creation_flags,
    )
    result = []
    for row in csv.reader(io.StringIO(raw.decode("mbcs", errors="replace"))):
        if len(row) >= 2 and row[1].isdigit():
            result.append(int(row[1]))
    return result


def ensure_target_not_running() -> None:
    expected = str(base.EXE.resolve()).casefold()
    for pid in process_ids(base.EXE.name):
        process = base.kernel32.OpenProcess(base.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not process:
            continue
        try:
            try:
                actual = base.process_path(process)
            except RuntimeError:
                continue
            if actual.casefold() == expected:
                raise RuntimeError(f"当前起义仍在运行（PID={pid}）。请先正常退出游戏，再执行此操作。")
        finally:
            base.kernel32.CloseHandle(process)


def ensure_apt(apply_patch: bool = True) -> None:
    apt_path = base.TEST_ROOT / "Data" / "Apt.big"
    current = file_sha256(apt_path)
    if current == PATCHED_APT_SHA256:
        log("Apt 已是联机 0.7 验证版本（含 LAN 结算黑屏修复），无需重复修改。")
        return
    if current not in APT_UPDATE_INPUTS:
        raise RuntimeError(
            "Apt.big 不是本补丁支持的原始版本，也不是已验证的联机版本。\n"
            "为避免破坏其他 Mod 或游戏版本，已停止且未修改 Apt.big。\n"
            f"实际 SHA-256：{current}"
        )
    expected_patched, expected_backup = APT_UPDATE_INPUTS[current]
    if not apply_patch:
        log("Apt 是受支持的待更新版本；仅校验模式不会修改文件。")
        return

    backup = apt_path.with_name(BACKUP_NAME)
    if not backup.exists():
        for legacy_name in LEGACY_BACKUP_NAMES:
            legacy_backup = apt_path.with_name(legacy_name)
            if legacy_backup.exists():
                # 旧版升级时复用真实单机备份，绝不能把旧联机 Apt 当成单机备份。
                backup = legacy_backup
                break
    if backup.exists():
        actual_backup = file_sha256(backup)
        backup_valid = (
            actual_backup in ORIGINAL_APT_SHA256S
            if expected_backup is None else actual_backup == expected_backup
        )
        if not backup_valid:
            raise RuntimeError(f"现有备份内容异常，已停止：{backup}")
    elif expected_backup is None:
        raise RuntimeError("从 0.5／0.6 升级时必须保留旧版本保存的单机原始 Apt 备份，已停止。")
    temporary = apt_path.with_name("Apt.big.lan0.7.tmp")
    if temporary.exists():
        temporary.unlink()
    log("检测到受支持的 Apt，正在生成联机入口、房间资源、结算返回与连续对局修复……")
    try:
        apt_patch.SOURCE = apt_path
        apt_patch.OUTPUT = temporary
        apt_patch.MANIFEST = RUN_DIR / "apt_patch_manifest.json"
        apt_patch.main()
        actual = file_sha256(temporary)
        if actual != expected_patched:
            raise RuntimeError(f"Apt 补丁回读哈希不一致：{actual}")
        if not backup.exists():
            shutil.copy2(apt_path, backup)
            if file_sha256(backup) != expected_backup:
                raise RuntimeError("原始 Apt 备份回读失败，未替换当前 Apt。")
        os.replace(temporary, apt_path)
        if file_sha256(apt_path) != expected_patched:
            raise RuntimeError("Apt 替换后的回读校验失败。")
    finally:
        if temporary.exists():
            temporary.unlink()
    log(f"Apt 联机资源已完成；原始备份：{backup}")


def restore_single_player() -> None:
    """仅还原持久化的 Apt 修改；联网内存补丁随游戏退出自然消失。"""
    validate_root()
    ensure_target_not_running()
    apt_path = base.TEST_ROOT / "Data" / "Apt.big"
    current = file_sha256(apt_path)
    if current in ORIGINAL_APT_SHA256S:
        log("当前 Apt 已是受支持的单机原始版本，无需还原。")
        return
    if current != PATCHED_APT_SHA256:
        raise RuntimeError(
            "当前 Apt.big 不是本补丁生成的联机版本，也不是受支持的单机原始版本。\n"
            "为避免覆盖其他 Mod 或游戏版本，未执行还原。\n"
            f"实际 SHA-256：{current}"
        )
    backup = None
    backup_hash = None
    for name in (BACKUP_NAME, *LEGACY_BACKUP_NAMES):
        candidate = apt_path.with_name(name)
        if not candidate.is_file():
            continue
        digest = file_sha256(candidate)
        if digest not in ORIGINAL_APT_SHA256S:
            raise RuntimeError(f"单机原始备份校验失败，未修改当前 Apt：{candidate}")
        backup = candidate
        backup_hash = digest
        break
    if backup is None:
        raise RuntimeError(
            "没有找到本补丁保存的 Apt 原始备份，未修改当前文件。\n"
            f"需要文件：Data\\{BACKUP_NAME}，或 0.2／1.0 的兼容备份"
        )
    temporary = apt_path.with_name("Apt.big.lan0.7.restore.tmp")
    if temporary.exists():
        temporary.unlink()
    try:
        log(f"正在从原始备份还原单机 Apt：{backup.name}")
        shutil.copy2(backup, temporary)
        if file_sha256(temporary) != backup_hash:
            raise RuntimeError("待还原 Apt 的复制回读校验失败，未替换当前文件。")
        os.replace(temporary, apt_path)
        if file_sha256(apt_path) != backup_hash:
            raise RuntimeError("单机 Apt 替换后的回读校验失败。")
    finally:
        if temporary.exists():
            temporary.unlink()
    log("已还原单机起义的 Apt.big；游戏 EXE 从未被本补丁改写。可使用原游戏方式启动单机。")


def configure_real_lobby() -> None:
    """只替换 LAN 大厅页面与注册透传，其余 UI 工厂和房间路径保持原样。"""
    constructor = int(lobby.manifest_data()["ported_functions"]["0x00B02A30"], 0)
    ui.build = lobby_controller.build
    ui.ui_factory_probe.build = lambda remote: lobby_page.build(remote, constructor)


def verify_suspended_deployment(windowed: bool, player_name: str, profile: dict) -> None:
    """在恢复主线程前逐字节回读房间与管理器，失败则不进入游戏。"""
    session, process = base.open_saved_process(base.PROCESS_QUERY_LIMITED_INFORMATION | 0x0010)
    try:
        remote = int(session["remote_base"])
        expected_controller = lobby_controller.build(remote)[0]
        if base.read_memory(process, remote, len(expected_controller)) != expected_controller:
            raise RuntimeError("真实大厅透传控制器回读不一致，已取消启动。")
        constructor = int(lobby.manifest_data()["ported_functions"]["0x00B02A30"], 0)
        factory_base = int(session["factory_probe_base"])
        expected_factory = lobby_page.build(factory_base, constructor)[0]
        if base.read_memory(process, factory_base, len(expected_factory)) != expected_factory:
            raise RuntimeError("真实大厅页面桥接回读不一致，已取消启动。")
        room_base = remote + 0x2000 + lan_session.REMOTE_SIZE
        expected_room, _ = native.build(room_base, host_name=player_name)
        room_size = native.MANAGER_IMAGE_END
        actual_room = base.read_memory(process, room_base, room_size)
        if actual_room != expected_room[:room_size]:
            raise RuntimeError("原生房间部署回读不一致，已取消启动。")
        port_image, manifest, lan_constructor, lan_host_test = manager.load_port()
        expected_port = lobby.transform_port_image(port_image, manager.PORT_BASE + manager.STUB_OFFSET)
        actual_port = base.read_memory(process, manager.PORT_BASE, len(expected_port))
        if actual_port != expected_port:
            raise RuntimeError("真实大厅移植镜像回读不一致，已取消启动。")
        expected_stub = lobby.build_experiment_stub(
            manager.PORT_BASE + manager.STUB_OFFSET,
            remote + 0xC60,
            lan_constructor,
            lan_host_test,
            player_name,
        )[0]
        actual_stub = base.read_memory(process, manager.PORT_BASE + manager.STUB_OFFSET, len(expected_stub))
        if actual_stub != expected_stub:
            raise RuntimeError("真实大厅安装器与保存联机名回读不一致，已取消启动。")
        verification = {
            "schema": 1,
            "version": VERSION,
            "pid": session["pid"],
            **profile,
            "display_mode": "windowed_1024x768" if windowed else "fullscreen",
            "real_lobby_page": True,
            "callbacks_replaced": False,
            "room_name_override": True,
            "lobby_name_override": False,
            "controller_bytes_verified": len(expected_controller),
            "factory_bytes_verified": len(expected_factory),
            "room_base": f"0x{room_base:X}",
            "room_bytes_verified": room_size,
            "manager_base": f"0x{manager.PORT_BASE:X}",
            "manager_bytes_verified": len(expected_port),
            "manager_sha256": manifest["sha256"],
            "stub_bytes_verified": len(expected_stub),
            "native_room_probe_sha256": hashlib.sha256(native.build(0x10000000, host_name=player_name)[0]).hexdigest(),
            "default_faction_from_native_manager_90": True,
            "two_machine_full_match_tested": False,
            "writes_during_verification": False,
        }
        (RUN_DIR / "deployment_verification.json").write_text(
            json.dumps(verification, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
        )
        log(f"部署回读通过：真实大厅 {len(expected_port)} 字节，安装器 {len(expected_stub)} 字节，玩家名={player_name}。")
    finally:
        base.kernel32.CloseHandle(process)


def load_player_name() -> tuple[str, dict]:
    return player_config.load(PLAYER_CONFIG_PATH, load_player_profile)


def save_player_name(player_name: str, current_profile: str = "") -> tuple[str, dict]:
    return player_config.save(PLAYER_CONFIG_PATH, player_name, current_profile)


def launch(windowed: bool, player_name: str | None = None, current_profile: str = "") -> None:
    validate_root()
    ensure_target_not_running()
    if player_name is None:
        player_name, profile = load_player_name()
        current_profile = profile.get("current_profile", "")
    else:
        profile = {}
    player_name, saved_profile = save_player_name(player_name, current_profile)
    for warning_key in ("config_read_error", "profile_read_error"):
        if profile.get(warning_key):
            log(f"WARNING {profile[warning_key]}")
    log(f"联机名已保存并用于本次启动：{player_name}；配置={PLAYER_CONFIG_PATH}。")
    profile = saved_profile
    ensure_apt()
    configure_real_lobby()
    ui.prepare(windowed=windowed, host_name=player_name)
    session = json.loads(base.SESSION.read_text(encoding="utf-8"))
    session["real_lobby_page"] = True
    base.SESSION.write_text(json.dumps(session, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        lobby.prepare()
        verify_suspended_deployment(windowed, player_name, profile)
        base.resume()
    except Exception:
        try:
            session = json.loads(base.SESSION.read_text(encoding="utf-8"))
            if session.get("state") == "suspended":
                base.abort()
        except Exception as cleanup_error:
            if sys.stderr is not None:
                print(f"补充清理失败：{cleanup_error}", file=sys.stderr)
        raise
    session = json.loads(base.SESSION.read_text(encoding="utf-8"))
    mode = "窗口 1024×768" if windowed else "全屏"
    log(f"{VERSION} 部署成功，玩家名={player_name}，显示模式={mode}，游戏 PID={session['pid']}。请进入 LAN 大厅创建或加入游戏。")


def self_test() -> None:
    """不启动游戏，验证内嵌数据、已保存联机名和受支持文件。"""
    validate_root()
    ensure_apt(apply_patch=False)
    baseline_image, _ = native.build(0x10000000)
    baseline_sha256 = hashlib.sha256(baseline_image).hexdigest()
    if baseline_sha256 != EXPECTED_ROOM_SHA256:
        raise RuntimeError(f"房间基线模块自检哈希不一致：{baseline_sha256}")
    player_name, profile = load_player_name()
    room_image, room_instructions = native.build(0x10000000, host_name=player_name)
    room_sha256 = hashlib.sha256(room_image).hexdigest()
    _, manifest, _, _ = manager.load_port()
    manager_sha256 = hashlib.sha256(manager.PORT_IMAGE.read_bytes()).hexdigest()
    if manager_sha256 != EXPECTED_MANAGER_SHA256:
        raise RuntimeError(f"管理器模块自检哈希不一致：{manager_sha256}")
    report = {
        "schema": 1,
        "version": VERSION,
        "result": "passed",
        "game_started": False,
        "apt_modified": False,
        **profile,
        "room_sha256": room_sha256,
        "baseline_host_room_sha256": baseline_sha256,
        "room_main_instructions": room_instructions,
        "manager_sha256": manager_sha256,
        "manager_image_size": manifest["image_size"],
        "display_modes": ["fullscreen", "windowed_1024x768"],
        "restore_supported": True,
        "two_machine_full_match_tested": False,
    }
    (RUN_DIR / "self_test.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
    )
    log(
        f"完整自检通过：主房间汇编计数 {room_instructions}，玩家名={player_name}，"
        "房间与管理器镜像哈希一致；未修改 Apt，未启动游戏。"
    )


def show_error(error: Exception, dialog: bool = True) -> None:
    text = f"{VERSION} 操作失败：\n\n{error}"
    if sys.stderr is not None:
        print(text, file=sys.stderr, flush=True)
    try:
        if RUN_DIR.is_dir():
            with LOG_PATH.open("a", encoding="utf-8") as stream:
                stream.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] ERROR {error}\n")
        if dialog:
            ctypes.windll.user32.MessageBoxW(None, text, VERSION, 0x10)
    except Exception:
        pass


def run_gui() -> int:
    try:
        validate_root()
        player_name, profile = load_player_name()
    except Exception as error:
        show_error(error, dialog=True)
        return 1

    import tkinter as tk
    from tkinter import messagebox, ttk

    window = tk.Tk()
    window.title(VERSION)
    window.geometry("700x900")
    window.minsize(700, 860)
    window.configure(bg="#F4F5F7")

    style = ttk.Style()
    if "vista" in style.theme_names():
        style.theme_use("vista")
    style.configure("Title.TLabel", font=("Microsoft YaHei UI", 20, "bold"), background="#F4F5F7", foreground="#8C1D18")
    style.configure("Subtitle.TLabel", font=("Microsoft YaHei UI", 9), background="#F4F5F7", foreground="#555B63")
    style.configure("Status.TLabel", font=("Microsoft YaHei UI", 9), background="#F4F5F7", foreground="#343A40", wraplength=600)
    style.configure("Primary.TButton", font=("Microsoft YaHei UI", 11, "bold"), padding=(16, 10))
    style.configure("Restore.TButton", font=("Microsoft YaHei UI", 10), padding=(16, 9))
    style.configure("Mode.TRadiobutton", font=("Microsoft YaHei UI", 10), padding=6)

    outer = ttk.Frame(window, padding=24)
    outer.pack(fill="both", expand=True)
    ttk.Label(outer, text="起义时刻联机补丁 0.7", style="Title.TLabel").pack(anchor="w")
    ttk.Label(outer, text="独立联机启动窗口｜无需 Python、IDA 或 x32dbg", style="Subtitle.TLabel").pack(anchor="w", pady=(4, 8))
    ttk.Label(outer, text=f"游戏目录：{base.TEST_ROOT}", style="Status.TLabel", justify="left").pack(anchor="w", pady=(0, 12))

    identity = ttk.LabelFrame(outer, text="  我的联机名  ", padding=16)
    identity.pack(fill="x")
    ttk.Label(identity, text="以后启动均使用这里保存的名字；两台电脑请设置不同的联机名。", font=("Microsoft YaHei UI", 9), foreground="#60666D").pack(anchor="w", pady=(0, 8))
    name_var = tk.StringVar(value=player_name)
    name_entry = ttk.Entry(identity, textvariable=name_var, font=("Microsoft YaHei UI", 12))
    name_entry.pack(fill="x")
    ttk.Label(identity, text="1—24 个字符，UTF-8 不超过 31 字节；首尾空格会自动去除。", font=("Microsoft YaHei UI", 9), foreground="#60666D").pack(anchor="w", pady=(6, 8))

    def source_text() -> str:
        source = f"名称来源：{profile.get('player_name_source', '未记录')}"
        warnings = [profile[key] for key in ("config_read_error", "profile_read_error") if profile.get(key)]
        if warnings:
            source += "\n已回退到临时默认名；重新保存即可覆盖。\n" + "\n".join(warnings)
        return source

    config_source = ttk.Label(identity, text=source_text(), font=("Microsoft YaHei UI", 8), foreground="#60666D", wraplength=560, justify="left")
    config_source.pack(anchor="w", pady=(0, 8))

    online = ttk.LabelFrame(outer, text="  启动联网起义  ", padding=16)
    online.pack(fill="x", pady=(12, 0))
    display_mode = tk.StringVar(value="fullscreen")
    fullscreen_radio = ttk.Radiobutton(online, text="全屏启动", value="fullscreen", variable=display_mode, style="Mode.TRadiobutton")
    windowed_radio = ttk.Radiobutton(online, text="窗口启动（1024×768）", value="windowed", variable=display_mode, style="Mode.TRadiobutton")
    fullscreen_radio.pack(anchor="w")
    windowed_radio.pack(anchor="w")
    ttk.Label(online, text="启动前自动保存联机名，并校验、备份和更新 Apt.big。", font=("Microsoft YaHei UI", 9), foreground="#60666D").pack(anchor="w", pady=(8, 10))

    restore = ttk.LabelFrame(outer, text="  还原单机起义  ", padding=16)
    restore.pack(fill="x", pady=(12, 0))
    ttk.Label(restore, text="恢复原始 Apt.big；不会删除存档，也不会改写游戏 EXE。", font=("Microsoft YaHei UI", 9), foreground="#60666D").pack(anchor="w", pady=(0, 10))

    initial_status = "请确认联机名，再选择联网启动方式。"
    if profile.get("config_read_error") or profile.get("profile_read_error"):
        initial_status = "档案或旧配置读取失败，但不妨碍使用：请输入联机名并保存。"
    status = ttk.Label(outer, text=initial_status, style="Status.TLabel")
    progress = ttk.Progressbar(outer, mode="indeterminate")
    events: queue.Queue = queue.Queue()

    def set_busy(busy: bool) -> None:
        state = "disabled" if busy else "normal"
        for widget in (launch_button, restore_button, save_button, name_entry, fullscreen_radio, windowed_radio):
            widget.configure(state=state)
        if busy:
            progress.pack(fill="x", pady=(10, 0))
            progress.start(12)
        else:
            progress.stop()
            progress.pack_forget()

    def worker(action: str, windowed: bool = False, requested_name: str = "", current_profile: str = "") -> None:
        try:
            if action == "launch":
                launch(windowed=windowed, player_name=requested_name, current_profile=current_profile)
                events.put(("launch", True, f"联网起义已启动，联机名：{requested_name.strip()}。\n请进入 LAN 大厅创建或加入游戏。"))
            else:
                restore_single_player()
                events.put(("restore", True, "单机原始 Apt.big 已还原。现在可按原方式启动单机起义。"))
        except Exception as error:
            log(f"ERROR {error}")
            events.put((action, False, str(error)))

    def start(action: str) -> None:
        set_busy(True)
        windowed = display_mode.get() == "windowed"
        requested_name = name_var.get()
        current_profile = profile.get("current_profile", "")
        if action == "launch":
            status.configure(text="正在保存联机名、校验文件并部署联机功能，请稍候……")
        else:
            status.configure(text="正在校验并还原单机原始 Apt.big，请稍候……")
        threading.Thread(
            target=worker,
            args=(action, windowed, requested_name, current_profile),
            daemon=True,
        ).start()

    def request_save() -> None:
        nonlocal profile
        try:
            saved_name, saved_profile = save_player_name(name_var.get(), profile.get("current_profile", ""))
            name_var.set(saved_name)
            profile = saved_profile
            config_source.configure(text=source_text())
            status.configure(text=f"联机名已保存：{saved_name}\n配置文件：{PLAYER_CONFIG_PATH}")
            messagebox.showinfo(VERSION, f"联机名已保存：{saved_name}\n\n以后启动将使用这个名字。", parent=window)
        except Exception as error:
            messagebox.showerror(VERSION, f"联机名保存失败：\n\n{error}", parent=window)

    def request_launch() -> None:
        start("launch")

    def request_restore() -> None:
        if messagebox.askyesno(VERSION, "确定还原单机起义吗？\n\n本操作会恢复 Data\\Apt.big 的原始备份，不会删除存档。", parent=window):
            start("restore")

    def poll() -> None:
        try:
            while True:
                action, success, text = events.get_nowait()
                set_busy(False)
                status.configure(text=text)
                if success:
                    if action == "launch":
                        config_source.configure(text=f"名称来源：{PLAYER_CONFIG_PATH}")
                    messagebox.showinfo(VERSION, text, parent=window)
                else:
                    messagebox.showerror(VERSION, f"操作失败：\n\n{text}", parent=window)
        except queue.Empty:
            pass
        window.after(100, poll)

    def request_close() -> None:
        if launch_button.instate(["disabled"]):
            messagebox.showwarning(VERSION, "正在执行文件或部署操作，请等待完成后再关闭。", parent=window)
        else:
            window.destroy()

    save_button = ttk.Button(identity, text="保存联机名", style="Restore.TButton", command=request_save)
    save_button.pack(fill="x")
    launch_button = ttk.Button(online, text="启动联网起义", style="Primary.TButton", command=request_launch)
    launch_button.pack(fill="x")
    restore_button = ttk.Button(restore, text="还原单机起义", style="Restore.TButton", command=request_restore)
    restore_button.pack(fill="x")
    status.pack(fill="x", pady=(12, 0))
    ttk.Label(
        outer,
        text="状态说明：保留 0.6 双机联机与玩家名显示；0.7 已验证结算继续返回大厅及连续两局再次开局。录像问题不在本版修复范围。",
        style="Subtitle.TLabel",
        wraplength=600,
    ).pack(side="bottom", fill="x", pady=(10, 0))
    window.protocol("WM_DELETE_WINDOW", request_close)
    name_entry.focus_set()
    name_entry.selection_range(0, "end")
    poll()
    window.mainloop()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="只校验根目录、游戏 EXE 和 Apt，不修改文件")
    parser.add_argument("--self-test", action="store_true", help="完整校验内嵌汇编与数据，不修改 Apt、不启动游戏")
    parser.add_argument("--prepare-apt", action="store_true", help="只备份并更新 Apt，不启动游戏")
    parser.add_argument("--restore", action="store_true", help="只还原单机原始 Apt，不启动游戏")
    parser.add_argument("--launch-fullscreen", action="store_true", help="直接全屏启动联网起义")
    parser.add_argument("--launch-windowed", action="store_true", help="直接以 1024×768 窗口启动联网起义")
    args = parser.parse_args()
    try:
        if args.self_test:
            self_test()
        elif args.check:
            validate_root()
            ensure_apt(apply_patch=False)
            log("根目录、主程序和 Apt 校验通过；未修改 Apt，未启动游戏。")
        elif args.prepare_apt:
            validate_root()
            ensure_target_not_running()
            ensure_apt(apply_patch=True)
            log("Apt 备份与更新完成；未启动游戏。")
        elif args.restore:
            restore_single_player()
        elif args.launch_fullscreen:
            launch(windowed=False)
        elif args.launch_windowed:
            launch(windowed=True)
        else:
            return run_gui()
        return 0
    except Exception as error:
        cli_action = args.check or args.self_test or args.prepare_apt or args.restore
        show_error(error, dialog=not cli_action)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
