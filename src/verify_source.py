# -*- coding: utf-8 -*-
"""验证便携源码、联机名配置和内嵌数据；不启动游戏，不修改 Apt.big。"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile

import launcher
import lan_manager_port_installer as manager
import lan_native_room as native
import player_config
import lan_lobby_port_experiment_installer as lobby
import lan_lobby_passthrough_controller as lobby_controller
import lan_lobby_page_bridge as lobby_page

ROOT = Path(__file__).resolve().parent


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_player_config() -> dict:
    """覆盖保存、重开、编码、非法输入、档案失败和双机不同名。"""
    checks = []

    def profile_loader():
        checks.append("profile_loader_called")
        return "档案默认名", {
            "current_profile": "测试档案",
            "player_name": "档案默认名",
            "player_name_source": "测试档案",
        }

    def broken_profile():
        raise RuntimeError("模拟档案缺失")

    with tempfile.TemporaryDirectory(prefix="player_config_test_", dir=ROOT) as directory:
        root = Path(directory)
        config_path = root / "Data" / "UprisingLAN0.7" / "player_config.json"
        name, profile = player_config.load(config_path, profile_loader)
        assert name == "档案默认名" and profile["current_profile"] == "测试档案"
        assert not config_path.exists(), "仅打开窗口不应提前写配置"

        name, profile = player_config.save(config_path, "  主机甲  ", "测试档案")
        assert name == "主机甲" and profile["player_config_saved"]
        assert config_path.is_file() and not (config_path.with_name(config_path.name + ".tmp")).exists()
        loaded_name, loaded_profile = player_config.load(config_path, broken_profile)
        assert loaded_name == "主机甲" and loaded_profile["player_config_loaded"]
        assert json.loads(config_path.read_text(encoding="utf-8"))["player_name"] == "主机甲"

        chinese_image, _ = native.build(0x10000000, host_name=loaded_name)
        narrow_offset = native.room.SCRATCH_OFFSET + 0x40
        wide_offset = native.room.SCRATCH_OFFSET + 0x60
        assert chinese_image[narrow_offset:narrow_offset + 10] == "主机甲\0".encode("utf-8")
        assert chinese_image[wide_offset:wide_offset + 8] == "主机甲\0".encode("utf-16-le")

        second_path = root / "second" / "player_config.json"
        player_config.save(second_path, "Client_B")
        first_name, _ = player_config.load(config_path, broken_profile)
        second_name, _ = player_config.load(second_path, broken_profile)
        assert first_name == "主机甲" and second_name == "Client_B" and first_name != second_name
        second_image, _ = native.build(0x10000000, host_name=second_name)
        assert chinese_image != second_image, "两台电脑的不同联机名未进入不同房间镜像"

        assert player_config.normalize("界" * 10) == "界" * 10  # UTF-8 正好 30 字节。
        assert player_config.normalize("A" * 24) == "A" * 24
        for invalid in ("", "   ", "A" * 25, "界" * 11, "坏\n名", "坏\0名"):
            try:
                player_config.normalize(invalid)
            except (TypeError, ValueError, UnicodeEncodeError):
                pass
            else:
                raise AssertionError(f"非法联机名未被拒绝：{invalid!r}")

        fallback_path = root / "missing_profile" / "player_config.json"
        fallback_name, fallback_profile = player_config.load(fallback_path, broken_profile)
        assert fallback_name == player_config.DEFAULT_PLAYER_NAME
        assert fallback_profile.get("profile_read_error") and not fallback_path.exists()

        corrupt_path = root / "corrupt" / "player_config.json"
        corrupt_path.parent.mkdir(parents=True)
        corrupt_path.write_text("{broken", encoding="utf-8")
        corrupt_name, corrupt_profile = player_config.load(corrupt_path, broken_profile)
        assert corrupt_name == player_config.DEFAULT_PLAYER_NAME
        assert corrupt_profile.get("config_read_error")
        repaired_name, _ = player_config.save(corrupt_path, "Repaired")
        assert repaired_name == "Repaired"
        assert player_config.load(corrupt_path, broken_profile)[0] == "Repaired"

    return {
        "result": "passed",
        "cases": [
            "首次无配置使用档案默认值",
            "保存时去除首尾空格并原子回读",
            "重开后已保存名称优先于档案",
            "中文 UTF-8 与 UTF-16LE 字节正确",
            "两台电脑可保存不同联机名",
            "空名、控制字符、超长及 UTF-8 超限均被拒绝",
            "档案读取失败回退 Player 且不阻止后续启动",
            "损坏配置可回退并在窗口重新保存",
        ],
        "saved_name_test": "主机甲",
        "second_machine_name_test": "Client_B",
        "config_schema": player_config.SCHEMA,
    }


def main() -> int:
    import lan_return_constant_inline_fix as postgame

    room_image, room_instructions = native.build(0x10000000)
    room_hash = sha256(room_image)
    assert room_hash == launcher.EXPECTED_ROOM_SHA256, room_hash
    assert room_image == (ROOT / "lan_native_room.bin").read_bytes(), "房间源码与 BIN 不一致"
    profile_image, _ = native.build(0x10000000, host_name="as1")
    narrow_offset = native.room.SCRATCH_OFFSET + 0x40
    wide_offset = native.room.SCRATCH_OFFSET + 0x60
    assert profile_image[narrow_offset:narrow_offset + 4] == b"as1\0"
    assert profile_image[wide_offset:wide_offset + 8] == "as1\0".encode("utf-16-le")
    assert profile_image != room_image, "动态联机名未进入房间镜像"
    _, manifest, _, _ = manager.load_port()
    manager_bytes = manager.PORT_IMAGE.read_bytes()
    manager_hash = sha256(manager_bytes)
    assert manager_hash == launcher.EXPECTED_MANAGER_SHA256, manager_hash
    assert manifest["globals"]["0x00CE3D9C"] == "0x00CF7674"
    assert manifest["globals"]["0x00CE3E1C"] == "0x00CF76DC"
    assert int.from_bytes(manager_bytes[0x56C7:0x56CB], "little") == 0xCF76DC
    assert int.from_bytes(manager_bytes[0x56E3:0x56E7], "little") == 0xCF76DC
    assert int.from_bytes(manager_bytes[0x1245:0x1249], "little") == 0xCF7674
    assert int.from_bytes(manager_bytes[0x1255:0x1259], "little") == 0xCF7674
    baseline_manager_hash = sha256((ROOT / "lan_manager_port.bin").read_bytes())
    assert baseline_manager_hash == launcher.BASELINE_MANAGER_SHA256
    loadable, lobby_report = lobby.build_loadable("主机甲")
    assert loadable == (ROOT / "lan_lobby_port_experiment_loadable.bin").read_bytes(), "真实大厅冻结镜像不能重建"
    assert sha256(loadable) == launcher.EXPECTED_LOBBY_LOADABLE_SHA256
    controller_image, _ = lobby_controller.build(0x10200000)
    assert controller_image == (ROOT / "lan_lobby_passthrough_controller.bin").read_bytes()
    constructor = int(manifest["ported_functions"]["0x00B02A30"], 0)
    page_image, _ = lobby_page.build(0x10201000, constructor)
    assert page_image == (ROOT / "lan_lobby_page_bridge.bin").read_bytes()
    assert launcher.PATCHED_APT_SHA256 == postgame.PATCHED_APT_SHA256
    assert launcher.LEGACY_0_6_APT_SHA256 in launcher.APT_UPDATE_INPUTS
    config_report = verify_player_config()
    report = {
        "result": "passed",
        "version": launcher.VERSION,
        "game_started": False,
        "apt_modified": False,
        "room_main_instructions": room_instructions,
        "room_sha256": room_hash,
        "profile_name_test": "as1",
        "profile_room_sha256": sha256(profile_image),
        "manager_sha256": manager_hash,
        "manager_image_size": manifest["image_size"],
        "baseline_manager_sha256": baseline_manager_hash,
        "observer_timer_mapping": {
            "observer_head": "0x00CE3D9C -> 0x00CF7674",
            "independent_timer": "0x00CE3E1C -> 0x00CF76DC",
        },
        "postgame_continue_apt_sha256": postgame.PATCHED_APT_SHA256,
        "research_two_complete_match_cycles_tested": True,
        "real_lobby": lobby_report,
        "real_lobby_page": True,
        "player_config": config_report,
        "supported_exe_sha256": launcher.EXPECTED_EXE_SHA256,
        "supported_apt_update_inputs": launcher.APT_UPDATE_INPUTS,
        "two_machine_full_match_tested": False,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
