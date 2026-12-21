# -*- coding: utf-8 -*-
"""起义轻量 LAN UDP 会话：真实建房、广播、状态与停止，仅用于工作区测试副本。"""
import argparse
import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import struct
import sys
import time

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "vendor"))
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
import lan_return_injector as base

REMOTE_SIZE = 0x2000
HOST_ENTRY_OFFSET = 0
STOP_ENTRY_OFFSET = 2
THREAD_ENTRY_OFFSET = 7
PORT = 45872

DATA = {
    "state": 0x800,
    "error": 0x804,
    "socket": 0x808,
    "thread_id": 0x80C,
    "session_id": 0x810,
    "sent_count": 0x814,
    "recv_count": 0x818,
    "stop": 0x81C,
    "wsa_ready": 0x820,
    "last_peer": 0x824,
    "port": 0x828,
    "stage": 0x82C,
    "status_text": 0x840,
    "packet": 0x880,
    "wsa_data": 0x900,
    "bind_address": 0xA80,
    "broadcast_address": 0xA90,
    "from_address": 0xAA0,
    "from_length": 0xAB0,
    "receive_buffer": 0xAC0,
    "timeout": 0xB00,
    "one": 0xB04,
    "text_idle": 0xB10,
    "text_creating": 0xB50,
    "text_hosting": 0xB90,
    "text_failed": 0xBD0,
    "text_closed": 0xC10,
}

IAT = {
    "WSAStartup": 0xBD2728,
    "WSAGetLastError": 0xBD2714,
    "socket": 0xBD2738,
    "setsockopt": 0xBD2744,
    "bind": 0xBD274C,
    "sendto": 0xBD26D8,
    "recvfrom": 0xBD2718,
    "closesocket": 0xBD2748,
    "CreateThread": 0xBD2274,
    "CloseHandle": 0xBD2144,
    "GetTickCount": 0xBD2204,
    "GetCurrentProcessId": 0xBD2250,
    "GetLastError": 0xBD215C,
    "Sleep": 0xBD2224,
}

ASSEMBLY = r"""
host_entry:
    jmp session_host
stop_entry:
    jmp session_stop
thread_entry:
    jmp session_thread

session_host:
    push ebp
    mov ebp, esp
    push ebx
    push esi
    push edi
    cmp dword ptr [state], 2
    je host_done
    cmp dword ptr [state], 4
    je host_done
    mov dword ptr [state], 1
    mov dword ptr [error], 0
    mov dword ptr [stop], 0
    mov dword ptr [sent_count], 0
    mov dword ptr [recv_count], 0
    mov ecx, text_creating
    call copy_status
    cmp dword ptr [wsa_ready], 1
    je wsa_initialized
    mov dword ptr [stage], 1
    push wsa_data
    push 0x202
    call dword ptr [IAT_WSAStartup]
    test eax, eax
    jne host_failed_eax
    mov dword ptr [wsa_ready], 1
wsa_initialized:
    mov dword ptr [stage], 2
    push 17
    push 2
    push 2
    call dword ptr [IAT_socket]
    cmp eax, 0xFFFFFFFF
    je host_failed_wsa
    mov dword ptr [socket], eax

    mov dword ptr [stage], 3
    push 4
    push one
    push 4
    mov ecx, 0x0000FFFF
    push ecx
    push eax
    call dword ptr [IAT_setsockopt]
    cmp eax, 0xFFFFFFFF
    je host_failed_wsa

    mov dword ptr [stage], 4
    push 4
    push one
    push 0x20
    mov ecx, 0x0000FFFF
    push ecx
    push dword ptr [socket]
    call dword ptr [IAT_setsockopt]
    cmp eax, 0xFFFFFFFF
    je host_failed_wsa

    mov dword ptr [stage], 5
    push 4
    push timeout
    push 0x1006
    mov ecx, 0x0000FFFF
    push ecx
    push dword ptr [socket]
    call dword ptr [IAT_setsockopt]
    cmp eax, 0xFFFFFFFF
    je host_failed_wsa

    mov dword ptr [stage], 6
    mov word ptr [bind_address], 2
    mov word ptr [bind_address + 2], 0xF0B2
    mov dword ptr [bind_address + 4], 0
    push 16
    push bind_address
    push dword ptr [socket]
    call dword ptr [IAT_bind]
    cmp eax, 0xFFFFFFFF
    je host_failed_wsa

    mov word ptr [broadcast_address], 2
    mov word ptr [broadcast_address + 2], 0xF0B2
    mov dword ptr [broadcast_address + 4], 0xFFFFFFFF
    call dword ptr [IAT_GetTickCount]
    mov ebx, eax
    call dword ptr [IAT_GetCurrentProcessId]
    xor ebx, eax
    mov dword ptr [session_id], ebx
    mov dword ptr [packet + 8], ebx
    mov dword ptr [packet + 12], eax

    mov dword ptr [stage], 7
    push thread_id
    push 0
    push 0
    mov eax, thread_entry
    push eax
    push 0
    push 0
    call dword ptr [IAT_CreateThread]
    test eax, eax
    jz host_failed_kernel
    push eax
    call dword ptr [IAT_CloseHandle]
    mov dword ptr [state], 2
    mov ecx, text_hosting
    call copy_status
    jmp host_done

host_failed_kernel:
    call dword ptr [IAT_GetLastError]
    jmp host_failed_code
host_failed_wsa:
    call dword ptr [IAT_WSAGetLastError]
    jmp host_failed_code
host_failed_eax:
    ; WSAStartup 直接返回错误码。
host_failed_code:
    mov dword ptr [error], eax
    mov ebx, dword ptr [socket]
    cmp ebx, 0xFFFFFFFF
    je host_no_socket
    push ebx
    call dword ptr [IAT_closesocket]
    mov dword ptr [socket], 0xFFFFFFFF
host_no_socket:
    mov dword ptr [state], 3
    call set_error_status
host_done:
    mov eax, dword ptr [state]
    pop edi
    pop esi
    pop ebx
    mov esp, ebp
    pop ebp
    ret

session_stop:
    push ebp
    mov ebp, esp
    mov eax, dword ptr [state]
    cmp eax, 2
    je stop_active
    cmp eax, 1
    jne stop_done
stop_active:
    mov dword ptr [stop], 1
    mov dword ptr [state], 4
    mov ecx, text_closed
    call copy_status
stop_done:
    xor eax, eax
    mov esp, ebp
    pop ebp
    ret

session_thread:
    push ebp
    mov ebp, esp
    push ebx
    push esi
    push edi
thread_loop:
    cmp dword ptr [stop], 0
    jne thread_shutdown
    push 16
    push broadcast_address
    push 0
    push 32
    push packet
    push dword ptr [socket]
    call dword ptr [IAT_sendto]
    cmp eax, 32
    jne thread_receive
    inc dword ptr [sent_count]
thread_receive:
    mov dword ptr [from_length], 16
    push from_length
    push from_address
    push 0
    push 64
    push receive_buffer
    push dword ptr [socket]
    call dword ptr [IAT_recvfrom]
    cmp eax, 0xFFFFFFFF
    je receive_failed
    inc dword ptr [recv_count]
    mov eax, dword ptr [from_address + 4]
    mov dword ptr [last_peer], eax
    jmp thread_delay
receive_failed:
    call dword ptr [IAT_WSAGetLastError]
    cmp eax, 10060
    je thread_delay
    cmp eax, 10054
    je thread_delay
    cmp dword ptr [stop], 0
    jne thread_shutdown
thread_delay:
    push 1000
    call dword ptr [IAT_Sleep]
    jmp thread_loop
thread_shutdown:
    mov eax, dword ptr [socket]
    cmp eax, 0xFFFFFFFF
    je thread_no_socket
    push eax
    call dword ptr [IAT_closesocket]
    mov dword ptr [socket], 0xFFFFFFFF
thread_no_socket:
    mov dword ptr [state], 0
    mov ecx, text_idle
    call copy_status
    xor eax, eax
    pop edi
    pop esi
    pop ebx
    mov esp, ebp
    pop ebp
    ret

    ; ecx=以零结尾的 ASCII 状态文本。
copy_status:
    push esi
    push edi
    mov esi, ecx
    mov edi, status_text
copy_status_loop:
    mov al, byte ptr [esi]
    mov byte ptr [edi], al
    inc esi
    inc edi
    test al, al
    jne copy_status_loop
    pop edi
    pop esi
    ret

set_error_status:
    mov ecx, text_failed
    call copy_status
    mov edi, status_text
find_status_end:
    cmp byte ptr [edi], 0
    je append_error_number
    inc edi
    jmp find_status_end
append_error_number:
    mov eax, dword ptr [error]
    mov ebx, 10
    xor ecx, ecx
error_digits:
    xor edx, edx
    div ebx
    add dl, 0x30
    push edx
    inc ecx
    test eax, eax
    jne error_digits
error_write:
    pop edx
    mov byte ptr [edi], dl
    inc edi
    dec ecx
    jnz error_write
    mov byte ptr [edi], 0
    ret
"""


def build(remote):
    import re

    replacements = {name: f"0x{remote + offset:X}" for name, offset in DATA.items()}
    replacements.update({f"IAT_{name}": f"0x{address:X}" for name, address in IAT.items()})
    lines = []
    for raw in ASSEMBLY.splitlines():
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        for name, value in replacements.items():
            line = re.sub(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", value, line)
        lines.append(line)
    encoding, count = Ks(KS_ARCH_X86, KS_MODE_32).asm("\n".join(lines), remote)
    code = bytes(encoding)
    assert len(code) < DATA["state"], f"会话代码过大：0x{len(code):X}"
    assert code[HOST_ENTRY_OFFSET] in (0xE9, 0xEB)
    assert code[STOP_ENTRY_OFFSET] in (0xE9, 0xEB)
    assert code[THREAD_ENTRY_OFFSET] in (0xE9, 0xEB)
    image = bytearray(REMOTE_SIZE)
    image[:len(code)] = code

    def put_u32(name, value):
        struct.pack_into("<I", image, DATA[name], value)

    put_u32("state", 0)
    put_u32("socket", 0xFFFFFFFF)
    put_u32("port", PORT)
    put_u32("timeout", 1000)
    put_u32("one", 1)
    put_u32("from_length", 16)
    packet = bytearray(32)
    packet[:8] = b"RA3ULAN1"
    struct.pack_into("<I", packet, 16, 1)
    struct.pack_into("<I", packet, 20, PORT)
    image[DATA["packet"]:DATA["packet"] + 32] = packet
    texts = {
        "text_idle": b"No LAN room",
        "text_creating": b"Creating LAN session...",
        "text_hosting": b"Room created | Host 1/6 | UDP 45872",
        "text_failed": b"Creation failed | Network error ",
        "text_closed": b"LAN room closed",
    }
    for name, text in texts.items():
        assert len(text) < 0x40
        start = DATA[name]
        image[start:start + len(text) + 1] = text + b"\0"
    image[DATA["status_text"]:DATA["status_text"] + len(texts["text_idle"]) + 1] = texts["text_idle"] + b"\0"
    return bytes(image), count


def create_remote_thread(process, address):
    thread_id = wintypes.DWORD()
    thread = base.kernel32.CreateRemoteThread(
        process, None, 0, base.LPVOID(address), None, 0, ctypes.byref(thread_id),
    )
    if not thread:
        base.win_error("创建 LAN 会话线程")
    return thread, thread_id


def wait_thread(thread, timeout=5000):
    wait = base.kernel32.WaitForSingleObject(thread, timeout)
    if wait != 0:
        raise RuntimeError(f"LAN 会话调用未返回，等待结果=0x{wait:X}")
    exit_code = wintypes.DWORD()
    if not base.kernel32.GetExitCodeThread(thread, ctypes.byref(exit_code)):
        base.win_error("读取 LAN 会话线程返回值")
    return exit_code.value


def read_status(process, remote):
    raw = base.read_memory(process, remote + DATA["state"], 0x30)
    state, error, socket, thread_id, session_id, sent, received, stop, wsa, peer, port, stage = struct.unpack("<12I", raw)
    text = base.read_memory(process, remote + DATA["status_text"], 128).split(b"\0", 1)[0].decode("ascii", "replace")
    return {
        "state": state,
        "state_name": {0: "idle", 1: "creating", 2: "hosting", 3: "failed", 4: "stopping"}.get(state, "unknown"),
        "error": error,
        "failed_stage": stage if state == 3 else None,
        "failed_operation": {1: "WSAStartup", 2: "socket", 3: "SO_REUSEADDR", 4: "SO_BROADCAST", 5: "SO_RCVTIMEO", 6: "bind", 7: "CreateThread"}.get(stage) if state == 3 else None,
        "socket": "0xFFFFFFFF" if socket == 0xFFFFFFFF else f"0x{socket:X}",
        "thread_id": thread_id,
        "session_id": f"0x{session_id:08X}",
        "broadcasts_sent": sent,
        "datagrams_received": received,
        "stop_requested": stop,
        "wsa_ready": wsa,
        "last_peer": f"{peer & 255}.{(peer >> 8) & 255}.{(peer >> 16) & 255}.{(peer >> 24) & 255}" if peer else None,
        "udp_port": port,
        "status_text": text,
    }


def run_host():
    session, process = base.open_saved_process()
    remote = 0
    thread = None
    try:
        remote = base.kernel32.VirtualAllocEx(
            process, None, REMOTE_SIZE, base.MEM_COMMIT | base.MEM_RESERVE,
            base.PAGE_EXECUTE_READWRITE,
        )
        if not remote:
            base.win_error("分配 LAN 会话页")
        remote = int(remote)
        image, count = build(remote)
        base.write_memory(process, remote, image)
        request = {"pid": session["pid"], "remote_base": remote, "instructions": count}
        (ROOT / "capture" / "lan_session.json").write_text(json.dumps(request, indent=2), encoding="utf-8")
        thread, _ = create_remote_thread(process, remote + HOST_ENTRY_OFFSET)
        returned = wait_thread(thread)
        time.sleep(0.15)
        report = read_status(process, remote)
        report.update(request)
        (ROOT / "capture" / "lan_session_status.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(json.dumps(report, ensure_ascii=False, indent=2))
        if returned != 2 or report["state"] != 2 or report["broadcasts_sent"] < 1:
            raise RuntimeError("真实 LAN 会话创建或首次广播失败")
    finally:
        if thread:
            base.kernel32.CloseHandle(thread)
        base.kernel32.CloseHandle(process)


def saved_status():
    request = json.loads((ROOT / "capture" / "lan_session.json").read_text(encoding="utf-8"))
    _, process = base.open_saved_process(base.PROCESS_QUERY_LIMITED_INFORMATION | 0x10)
    try:
        print(json.dumps(read_status(process, int(request["remote_base"])), ensure_ascii=False, indent=2))
    finally:
        base.kernel32.CloseHandle(process)


def stop_saved():
    request = json.loads((ROOT / "capture" / "lan_session.json").read_text(encoding="utf-8"))
    _, process = base.open_saved_process()
    thread = None
    try:
        remote = int(request["remote_base"])
        thread, _ = create_remote_thread(process, remote + STOP_ENTRY_OFFSET)
        wait_thread(thread)
        time.sleep(1.2)
        print(json.dumps(read_status(process, remote), ensure_ascii=False, indent=2))
    finally:
        if thread:
            base.kernel32.CloseHandle(thread)
        base.kernel32.CloseHandle(process)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "host", "status", "stop"))
    args = parser.parse_args()
    if args.action == "build":
        image, count = build(0x10000000)
        (ROOT / "lan_session_controller.bin").write_bytes(image)
        print(f"LAN 会话静态生成成功：{len(image)} 字节，{count} 条指令，UDP {PORT}")
    elif args.action == "host":
        run_host()
    elif args.action == "status":
        saved_status()
    else:
        stop_saved()


if __name__ == "__main__":
    main()
