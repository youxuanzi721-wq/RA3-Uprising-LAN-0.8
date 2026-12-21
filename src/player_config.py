# -*- coding: utf-8 -*-
"""联机名的校验、持久化与档案名回退；不依赖游戏进程。"""
from __future__ import annotations

from datetime import datetime
import json
import os
from pathlib import Path
from typing import Callable

import lan_native_room as native

SCHEMA = 1
DEFAULT_PLAYER_NAME = "Player"


def normalize(player_name: str) -> str:
    """使用房间构建器执行同一套字符、长度和编码校验。"""
    if not isinstance(player_name, str):
        raise TypeError("联机名必须是字符串")
    player_name = player_name.strip()
    native.build(0x10000000, host_name=player_name)
    return player_name


def _profile_default(profile_loader: Callable[[], tuple[str, dict]]) -> tuple[str, dict]:
    """档案不可用只影响默认名，不阻止窗口打开或联网启动。"""
    try:
        return profile_loader()
    except Exception as error:
        player_name = normalize(DEFAULT_PLAYER_NAME)
        return player_name, {
            "current_profile": "",
            "player_name": player_name,
            "player_name_source": "内置默认联机名",
            "profile_read_error": str(error),
        }


def load(config_path: Path, profile_loader: Callable[[], tuple[str, dict]]) -> tuple[str, dict]:
    """优先读取已保存联机名；没有配置时才以当前档案名作为默认值。"""
    if not config_path.is_file():
        return _profile_default(profile_loader)
    try:
        data = json.loads(config_path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or data.get("schema") != SCHEMA:
            raise ValueError("配置结构或版本不受支持")
        player_name = normalize(data.get("player_name"))
        current_profile = data.get("current_profile", "")
        if not isinstance(current_profile, str):
            current_profile = ""
        return player_name, {
            "current_profile": current_profile,
            "player_name": player_name,
            "player_name_source": str(config_path),
            "player_config_loaded": True,
        }
    except Exception as error:
        # 损坏配置不锁死图形窗口；用户重新保存时会原子替换它。
        player_name, profile = _profile_default(profile_loader)
        profile["config_read_error"] = f"{config_path}: {error}"
        profile["player_config_loaded"] = False
        return player_name, profile


def save(config_path: Path, player_name: str, current_profile: str = "") -> tuple[str, dict]:
    """原子保存并回读联机名，后续 GUI 与命令行启动共用此配置。"""
    player_name = normalize(player_name)
    if not isinstance(current_profile, str):
        current_profile = ""
    config_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": SCHEMA,
        "player_name": player_name,
        "current_profile": current_profile,
        "updated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    temporary = config_path.with_name(config_path.name + ".tmp")
    try:
        temporary.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, config_path)
        verified = json.loads(config_path.read_text(encoding="utf-8"))
        if verified != payload:
            raise RuntimeError("联机名配置回读内容不一致")
    finally:
        if temporary.exists():
            temporary.unlink()
    return player_name, {
        "current_profile": current_profile,
        "player_name": player_name,
        "player_name_source": str(config_path),
        "player_config_loaded": True,
        "player_config_saved": True,
    }
