# -*- coding: utf-8 -*-
"""以暂停方式准备起义测试副本，注入最小 LAN 返回控制器。"""
from pathlib import Path
import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
import struct
import sys
import time

ROOT = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from return_controller import REGISTER, STOLEN, build

# 独立补丁以自身所在目录为起义根目录；源码模式仍使用研究测试副本。
TEST_ROOT = ROOT if getattr(sys, "frozen", False) else ROOT / "RA3.DLC"
EXE = TEST_ROOT / "Data" / "ra3ep1_1.0.game"
CONFIG = TEST_ROOT / "RA3EP1_chinese_t_1.0.SkuDef"
SESSION = TEST_ROOT / "Data" / "UprisingLAN0.7" / "session.json"
EXPECTED_SHA256 = "19b3542a7d2f7a050b16b2ea5e4ba0231b13c3fb7fcdb2c3e89767d4d354430b"
CREATE_SUSPENDED = 0x00000004
PROCESS_ALL_ACCESS = 0x001F0FFF
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
THREAD_SUSPEND_RESUME = 0x0002
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_READ = 0x20

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
LPVOID = ctypes.c_void_p
SIZE_T = ctypes.c_size_t


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD),
    ]


kernel32.CreateProcessW.argtypes = [
    wintypes.LPCWSTR, wintypes.LPWSTR, LPVOID, LPVOID, wintypes.BOOL,
    wintypes.DWORD, LPVOID, wintypes.LPCWSTR, ctypes.POINTER(STARTUPINFOW),
    ctypes.POINTER(PROCESS_INFORMATION),
]
kernel32.CreateProcessW.restype = wintypes.BOOL
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenThread.restype = wintypes.HANDLE
kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
kernel32.ResumeThread.restype = wintypes.DWORD
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.VirtualAllocEx.argtypes = [wintypes.HANDLE, LPVOID, SIZE_T, wintypes.DWORD, wintypes.DWORD]
kernel32.VirtualAllocEx.restype = LPVOID
kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, LPVOID, LPVOID, SIZE_T, ctypes.POINTER(SIZE_T)]
kernel32.ReadProcessMemory.restype = wintypes.BOOL
kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, LPVOID, LPVOID, SIZE_T, ctypes.POINTER(SIZE_T)]
kernel32.WriteProcessMemory.restype = wintypes.BOOL
kernel32.VirtualProtectEx.argtypes = [wintypes.HANDLE, LPVOID, SIZE_T, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
kernel32.VirtualProtectEx.restype = wintypes.BOOL
kernel32.FlushInstructionCache.argtypes = [wintypes.HANDLE, LPVOID, SIZE_T]
kernel32.FlushInstructionCache.restype = wintypes.BOOL
kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.TerminateProcess.restype = wintypes.BOOL


def win_error(action):
    code = ctypes.get_last_error()
    raise RuntimeError(f"{action}失败，Win32 错误 {code}: {ctypes.FormatError(code)}")


def read_memory(process, address, size):
    buffer = ctypes.create_string_buffer(size)
    done = SIZE_T()
    if not kernel32.ReadProcessMemory(process, LPVOID(address), buffer, size, ctypes.byref(done)) or done.value != size:
        win_error(f"读取进程内存 0x{address:X}")
    return buffer.raw


def write_memory(process, address, data):
    done = SIZE_T()
    buffer = ctypes.create_string_buffer(data, len(data))
    if not kernel32.WriteProcessMemory(process, LPVOID(address), buffer, len(data), ctypes.byref(done)) or done.value != len(data):
        win_error(f"写入进程内存 0x{address:X}")


def process_path(process):
    size = wintypes.DWORD(32768)
    buffer = ctypes.create_unicode_buffer(size.value)
    if not kernel32.QueryFullProcessImageNameW(process, 0, buffer, ctypes.byref(size)):
        win_error("查询进程路径")
    return str(Path(buffer.value).resolve())


def verify_test_process(process, expected_pid=None):
    if expected_pid is not None and SESSION.exists():
        expected = json.loads(SESSION.read_text(encoding="utf-8"))
        if int(expected["pid"]) != int(expected_pid):
            raise RuntimeError("进程 PID 与保存的测试会话不一致")
    actual = process_path(process)
    if actual.lower() != str(EXE.resolve()).lower():
        raise RuntimeError(f"安全拦截：目标不是工作区测试副本：{actual}")


def prepare():
    digest = hashlib.sha256(EXE.read_bytes()).hexdigest()
    if digest != EXPECTED_SHA256:
        raise RuntimeError(f"测试程序哈希不匹配：{digest}")
    command = f'"{EXE}" -win -xres 1024 -yres 768 -config "{CONFIG}"'
    startup = STARTUPINFOW()
    startup.cb = ctypes.sizeof(startup)
    info = PROCESS_INFORMATION()
    if not kernel32.CreateProcessW(
        str(EXE), ctypes.create_unicode_buffer(command), None, None, False,
        CREATE_SUSPENDED, None, str(TEST_ROOT), ctypes.byref(startup), ctypes.byref(info),
    ):
        win_error("创建暂停的测试进程")
    process = info.hProcess
    try:
        # CreateProcessW 已使用固定测试路径；加载前暂停时 Windows 可能尚不能查询路径。
        original = read_memory(process, REGISTER, len(STOLEN))
        if original != STOLEN:
            raise RuntimeError(f"注册函数入口字节不匹配：{original.hex(' ')}")
        remote_base = kernel32.VirtualAllocEx(process, None, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        if not remote_base:
            win_error("分配远程原生代码页")
        remote_base = int(remote_base)
        code, _ = build(remote_base)
        write_memory(process, remote_base, code)
        relative = remote_base - (REGISTER + 5)
        jump = b"\xE9" + struct.pack("<i", relative)
        old_protect = wintypes.DWORD()
        if not kernel32.VirtualProtectEx(process, LPVOID(REGISTER), len(jump), PAGE_EXECUTE_READWRITE, ctypes.byref(old_protect)):
            win_error("修改注册函数保护属性")
        write_memory(process, REGISTER, jump)
        if not kernel32.VirtualProtectEx(process, LPVOID(REGISTER), len(jump), old_protect.value, ctypes.byref(old_protect)):
            win_error("恢复注册函数保护属性")
        if not kernel32.FlushInstructionCache(process, LPVOID(REGISTER), len(jump)):
            win_error("刷新指令缓存")
        session = {
            "pid": info.dwProcessId,
            "tid": info.dwThreadId,
            "remote_base": remote_base,
            "root_count": remote_base + 0x400,
            "return_count": remote_base + 0x404,
            "last_message": remote_base + 0x408,
            "exe": str(EXE),
            "state": "suspended",
            "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        SESSION.parent.mkdir(parents=True, exist_ok=True)
        SESSION.write_text(json.dumps(session, ensure_ascii=False, indent=2), encoding="utf-8")
        print("最小返回控制器已写入，测试进程仍保持暂停。")
        print(f"PID={info.dwProcessId}，远程代码=0x{remote_base:X}")
        print(f"会话文件：{SESSION}")
    except Exception:
        kernel32.TerminateProcess(process, 1)
        raise
    finally:
        kernel32.CloseHandle(info.hThread)
        kernel32.CloseHandle(process)


def open_saved_process(access=PROCESS_ALL_ACCESS):
    session = json.loads(SESSION.read_text(encoding="utf-8"))
    process = kernel32.OpenProcess(access, False, session["pid"])
    if not process:
        win_error("打开测试进程")
    try:
        if session.get("state") != "suspended":
            verify_test_process(process, session["pid"])
        elif int(session.get("pid", -1)) <= 0 or Path(session.get("exe", "")).resolve() != EXE.resolve():
            raise RuntimeError("暂停会话的 PID 或固定测试路径校验失败")
    except Exception:
        kernel32.CloseHandle(process)
        raise
    return session, process


def resume():
    session, process = open_saved_process()
    try:
        if session.get("state") != "suspended":
            raise RuntimeError(f"当前会话不是暂停状态：{session.get('state')}")
        thread = kernel32.OpenThread(THREAD_SUSPEND_RESUME, False, session["tid"])
        if not thread:
            win_error("打开测试主线程")
        try:
            result = kernel32.ResumeThread(thread)
            if result == 0xFFFFFFFF:
                win_error("恢复测试主线程")
            print(f"测试主线程已恢复，之前的挂起计数为 {result}。PID={session['pid']}")
        finally:
            kernel32.CloseHandle(thread)
        session["state"] = "resumed"
        SESSION.write_text(json.dumps(session, ensure_ascii=False, indent=2), encoding="utf-8")
    finally:
        kernel32.CloseHandle(process)


def status():
    session, process = open_saved_process(PROCESS_QUERY_LIMITED_INFORMATION | 0x0010)
    try:
        roots, returns, last = struct.unpack("<3I", read_memory(process, session["root_count"], 12))
        print(f"PID={session['pid']}，状态={session['state']}")
        print(f"已注册 Apt 根对象={roots}，返回回调次数={returns}，最近消息=0x{last:08X}")
    finally:
        kernel32.CloseHandle(process)


def abort():
    session, process = open_saved_process()
    try:
        if not kernel32.TerminateProcess(process, 1):
            win_error("终止暂停的测试进程")
        session["state"] = "aborted"
        SESSION.write_text(json.dumps(session, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"已终止测试副本 PID={session['pid']}，正式目录未受影响。")
    finally:
        kernel32.CloseHandle(process)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "resume", "status", "abort"))
    args = parser.parse_args()
    {"prepare": prepare, "resume": resume, "status": status, "abort": abort}[args.action]()


if __name__ == "__main__":
    main()
