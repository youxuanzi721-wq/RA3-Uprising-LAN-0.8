# -*- coding: utf-8 -*-
"""从本目录构建单文件起义时刻联机补丁 0.8；不访问或修改游戏文件。"""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
DIST = ROOT.parent
WORK = ROOT / "build" / "pyinstaller"
SPEC = ROOT / "build"


def main() -> int:
    separator = ";" if os.name == "nt" else ":"
    command = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name",
        "起义联机0.8",
        "--distpath",
        str(DIST),
        "--workpath",
        str(WORK),
        "--specpath",
        str(SPEC),
        "--paths",
        str(ROOT),
        "--paths",
        str(ROOT / "vendor"),
        "--paths",
        str(ROOT / "analysis"),
        "--collect-all",
        "capstone",
        "--add-binary",
        f"{ROOT / 'vendor' / 'keystone' / 'keystone.dll'}{separator}keystone",
        "--add-data",
        f"{ROOT / 'lan_manager_port.bin'}{separator}.",
        "--add-data",
        f"{ROOT / 'lan_manager_port_manifest.json'}{separator}.",
        "--add-data",
        f"{ROOT / 'lan_lobby_port_experiment.bin'}{separator}.",
        "--add-data",
        f"{ROOT / 'lan_lobby_port_experiment_manifest.json'}{separator}.",
        "--add-data",
        f"{ROOT / 'data'}{separator}data",
        str(ROOT / "launcher.py"),
    ]
    print("正在构建单文件补丁；此过程不启动游戏，也不修改 Apt.big。", flush=True)
    return subprocess.run(command, cwd=ROOT).returncode


if __name__ == "__main__":
    raise SystemExit(main())
