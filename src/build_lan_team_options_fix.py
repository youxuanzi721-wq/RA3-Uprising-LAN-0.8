# -*- coding: utf-8 -*-
"""Build an Apt.big variant whose LAN team refresh reads TEAM_OPTIONS_VALUES.

Only the three LAN GameSetup Apt resources are changed. Their shared native query
already returns TEAM_OPTIONS_VALUES; skirmish and native query code are untouched.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "analysis"))
from decompress_refpack import decompress_refpack
from lan_results_fix import MAIN_MOUSE_TARGETS, patch_main_mouse
from lan_return_constant_inline_fix import POSTGAME_TARGETS, patch_postgame_resource

SOURCE = ROOT / "backups/Apt.before_team_options_fix_20261114_135457.big"
OUTPUT = ROOT / "Apt.lan_team_options_fix_v2.big"
MANIFEST = ROOT / "lan_team_options_fix_v2_manifest.json"
TARGETS = {
    b"data\\aptui\\fem_m_langamesetup.bin",
    b"data\\aptui\\fem_m_langamesetup_l.bin",
    b"data\\aptui\\fem_m_langamesetup_m.bin",
}
CONSTANT_INDEX = 261
DONOR_CONSTANT_INDEX = 259
DONOR_STRING = b"GameSetupBase::refreshTeamControls()"
OLD_MEMBER = b"TEAM_OPTIONS"
NEW_MEMBER = b"TEAM_OPTIONS_VALUES"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_big(path: Path):
    raw = path.read_bytes()
    if len(raw) < 16 or raw[:4] not in (b"BIG4", b"BIGF"):
        raise ValueError("not a BIG4/BIGF archive")
    magic = raw[:4]
    declared_size = struct.unpack("<I", raw[4:8])[0]
    count, header_size = struct.unpack(">II", raw[8:16])
    if declared_size != len(raw):
        raise ValueError(f"archive size mismatch: header={declared_size}, actual={len(raw)}")
    cursor = 16
    entries = []
    for _ in range(count):
        if cursor + 8 > len(raw):
            raise ValueError("truncated BIG directory")
        offset, size = struct.unpack(">II", raw[cursor:cursor + 8])
        cursor += 8
        end = raw.index(0, cursor)
        name = raw[cursor:end]
        cursor = end + 1
        if offset + size > len(raw):
            raise ValueError(f"entry outside archive: {name!r}")
        entries.append({"name": name, "data": raw[offset:offset + size],
                        "old_offset": offset, "old_size": size})
    if cursor + 8 != header_size:
        raise ValueError(f"header size mismatch: parsed={cursor}, declared={header_size}")
    return magic, header_size, entries


def compress_refpack_literals(data: bytes, original_header: bytes) -> bytes:
    """Emit a simple valid RefPack stream using literal runs only."""
    if len(original_header) < 5 or original_header[1] != 0xFB:
        raise ValueError("unsupported original RefPack header")
    wide_size = bool(original_header[0] & 0x80)
    size_bytes = 4 if wide_size else 3
    header_size = 2 + size_bytes
    output = bytearray(original_header[:2])
    output.extend(len(data).to_bytes(size_bytes, "big"))
    cursor = 0
    while len(data) - cursor >= 4:
        count = min(112, (len(data) - cursor) & ~3)
        output.append(0xE0 | ((count - 4) // 4))
        output.extend(data[cursor:cursor + count])
        cursor += count
    remaining = len(data) - cursor
    if remaining > 3:
        raise AssertionError("invalid literal remainder")
    output.append(0xFC | remaining)
    output.extend(data[cursor:])
    return bytes(output)


def patch_lan_apt(packed: bytes):
    unpacked, consumed = decompress_refpack(packed)
    trailing = packed[consumed:]
    const_signature = unpacked.find(b"Apt constant file\x1a")
    if const_signature < 0:
        raise ValueError("Apt constant file not found")
    count = struct.unpack_from("<I", unpacked, const_signature + 24)[0]
    if max(CONSTANT_INDEX, DONOR_CONSTANT_INDEX) >= count:
        raise ValueError("LAN constant index outside table")
    entry = const_signature + 32 + CONSTANT_INDEX * 8
    kind, old_offset = struct.unpack_from("<II", unpacked, entry)
    if kind != 1:
        raise ValueError(f"constant {CONSTANT_INDEX} is not a string")
    old_start = const_signature + old_offset
    old_end = unpacked.index(0, old_start)
    if unpacked[old_start:old_end] != OLD_MEMBER:
        raise ValueError(f"unexpected constant {CONSTANT_INDEX}: {unpacked[old_start:old_end]!r}")
    if NEW_MEMBER in unpacked:
        raise ValueError("unexpected pre-existing TEAM_OPTIONS_VALUES in LAN Apt")

    donor_entry = const_signature + 32 + DONOR_CONSTANT_INDEX * 8
    donor_kind, donor_offset = struct.unpack_from("<II", unpacked, donor_entry)
    if donor_kind != 1:
        raise ValueError(f"donor constant {DONOR_CONSTANT_INDEX} is not a string")
    donor_start = const_signature + donor_offset
    donor_end = unpacked.index(0, donor_start)
    if unpacked[donor_start:donor_end] != DONOR_STRING:
        raise ValueError(f"unexpected donor constant: {unpacked[donor_start:donor_end]!r}")
    replacement = NEW_MEMBER + b"\0"
    if len(replacement) > len(DONOR_STRING) + 1:
        raise ValueError("donor string is too short")

    # Reuse the function's one-off trace string storage. The unpacked resource size
    # and every Apt-internal data boundary remain unchanged.
    patched = bytearray(unpacked)
    patched[donor_start:donor_end + 1] = replacement.ljust(len(DONOR_STRING) + 1, b"\0")
    struct.pack_into("<I", patched, entry + 4, donor_offset)

    check_constants = patched[const_signature:]
    check_end = check_constants.index(0, donor_offset)
    if check_constants[donor_offset:check_end] != NEW_MEMBER:
        raise AssertionError("patched constant does not resolve")
    repacked = compress_refpack_literals(bytes(patched), packed[:header_size_for(packed)])
    decoded, decoded_size = decompress_refpack(repacked)
    if decoded != bytes(patched) or decoded_size != len(repacked):
        raise AssertionError("RefPack round trip failed")
    return bytes(patched), repacked + trailing, {
        "constant_index": CONSTANT_INDEX,
        "donor_constant_index": DONOR_CONSTANT_INDEX,
        "constant_signature": f"0x{const_signature:X}",
        "old_string_offset": f"0x{old_offset:X}",
        "new_string_offset": f"0x{donor_offset:X}",
        "donor_string": DONOR_STRING.decode("ascii"),
        "unpacked_size_before": len(unpacked),
        "unpacked_size_after": len(patched),
        "unpacked_sha256_before": sha256(unpacked),
        "unpacked_sha256_after": sha256(patched),
        "packed_sha256_before": sha256(packed),
        "packed_size_before": len(packed),
        "packed_size_after": len(repacked) + len(trailing),
    }


def header_size_for(packed: bytes) -> int:
    return 2 + (4 if packed[0] & 0x80 else 3)


def load_entry_resources() -> dict[bytes, bytes]:
    """读取随补丁携带的 12 项遭遇战页面与 1 项 LAN 入口资源。"""
    raw = (ROOT / "data" / "lan_entry_resources.bin").read_bytes()
    magic = b"RA3LANENTRY1\0"
    if not raw.startswith(magic) or len(raw) < len(magic) + 4:
        raise ValueError("LAN 入口资源包格式错误")
    count = struct.unpack_from("<I", raw, len(magic))[0]
    cursor = len(magic) + 4
    resources = {}
    for _ in range(count):
        name_size, data_size = struct.unpack_from("<HI", raw, cursor)
        cursor += 6
        name = raw[cursor:cursor + name_size]
        cursor += name_size
        data = raw[cursor:cursor + data_size]
        cursor += data_size
        if len(name) != name_size or len(data) != data_size or name in resources:
            raise ValueError("LAN 入口资源包条目损坏或重复")
        resources[name] = data
    if cursor != len(raw) or count != 13:
        raise ValueError("LAN 入口资源包长度或条目数错误")
    if sha256(raw) != "4d1c965981683e00b4b0667ad8182a00e490fec6893929470b17bf29e7db0e9b":
        raise ValueError("LAN 入口资源包 SHA-256 不匹配")
    return resources


def read_lan_constant(packed: bytes):
    unpacked, _ = decompress_refpack(packed)
    signature = unpacked.find(b"Apt constant file\x1a")
    if signature < 0:
        raise ValueError("Apt constant file not found")
    count = struct.unpack_from("<I", unpacked, signature + 24)[0]
    if CONSTANT_INDEX >= count:
        raise ValueError("LAN constant index outside table")
    kind, offset = struct.unpack_from("<II", unpacked, signature + 32 + CONSTANT_INDEX * 8)
    if kind != 1:
        raise ValueError(f"constant {CONSTANT_INDEX} is not a string")
    start = signature + offset
    end = unpacked.index(0, start)
    return unpacked, unpacked[start:end]


def main():
    magic, old_header_size, entries = read_big(SOURCE)
    names = [entry["name"] for entry in entries]
    if len(names) != len(set(names)):
        raise ValueError("duplicate BIG entry names")
    entry_resources = load_entry_resources()
    if not (TARGETS | MAIN_MOUSE_TARGETS | POSTGAME_TARGETS | entry_resources.keys()).issubset(set(names)):
        raise ValueError("missing LAN GameSetup, main_mouse, postgame or entry resources")

    directory = bytearray()
    payload = bytearray()
    new_header_size = old_header_size
    data_start = entries[0]["old_offset"]
    cursor = data_start
    reports = []
    results_reports = []
    postgame_reports = []
    transition_reports = []
    patched_unpacked = []
    for entry in entries:
        name = entry["name"]
        data = entry["data"]
        if name in entry_resources and data != entry_resources[name]:
            transition_reports.append({
                "name": name.decode("ascii"),
                "packed_sha256_before": sha256(data),
                "packed_sha256_after": sha256(entry_resources[name]),
                "packed_size_before": len(data),
                "packed_size_after": len(entry_resources[name]),
            })
            data = entry_resources[name]
        if name in TARGETS:
            unpacked, constant = read_lan_constant(data)
            if constant == NEW_MEMBER:
                report = {
                    "already_patched": True,
                    "unpacked_sha256_after": sha256(unpacked),
                    "packed_sha256_before": sha256(data),
                    "packed_size_before": len(data),
                    "packed_size_after": len(data),
                }
            else:
                unpacked, data, report = patch_lan_apt(data)
                report["already_patched"] = False
            report["name"] = name.decode("ascii")
            report["packed_sha256_after"] = sha256(data)
            report["new_offset"] = f"0x{cursor:X}"
            reports.append(report)
            patched_unpacked.append(unpacked)
        if name in MAIN_MOUSE_TARGETS:
            data, result_report = patch_main_mouse(data, name)
            result_report["new_offset"] = f"0x{cursor:X}"
            results_reports.append(result_report)
        if name in POSTGAME_TARGETS:
            data, postgame_report, _ = patch_postgame_resource(data, name)
            postgame_report["new_offset"] = f"0x{cursor:X}"
            postgame_reports.append(postgame_report)
        directory.extend(struct.pack(">II", cursor, len(data)))
        directory.extend(name + b"\0")
        payload.extend(data)
        cursor += len(data)
    directory_end = 16 + len(directory)
    if directory_end != new_header_size - 8 or directory_end > data_start:
        raise AssertionError("directory size changed")
    if len(reports) != 3 or any(x != patched_unpacked[0] for x in patched_unpacked[1:]):
        raise AssertionError("LAN variants are not identical after patching")
    if len(results_reports) != 3 or not all(item["patched"] for item in results_reports):
        raise AssertionError("三个 main_mouse 资源没有全部通过 LAN 结算修复")
    if len(postgame_reports) != 3 or not all(item["patched"] for item in postgame_reports):
        raise AssertionError("三个 postgameRoundup 资源没有全部通过 LAN 返回常量修复")

    prefix_padding = SOURCE.read_bytes()[directory_end:data_start]
    output = (magic + struct.pack("<I", cursor) + struct.pack(">II", len(entries), new_header_size)
              + directory + prefix_padding + payload)
    OUTPUT.write_bytes(output)
    _, _, check_entries = read_big(OUTPUT)
    original_by_name = {entry["name"]: entry["data"] for entry in entries}
    for entry in check_entries:
        name = entry["name"]
        if name not in TARGETS | MAIN_MOUSE_TARGETS | POSTGAME_TARGETS and name not in entry_resources and entry["data"] != original_by_name[name]:
            raise AssertionError(f"unmodified entry changed: {name!r}")
        if name in entry_resources and name not in MAIN_MOUSE_TARGETS and entry["data"] != entry_resources[name]:
            raise AssertionError(f"LAN entry resource mismatch: {name!r}")

    manifest = {
        "source": str(SOURCE),
        "output": str(OUTPUT),
        "source_sha256": sha256(SOURCE.read_bytes()),
        "output_sha256": sha256(output),
        "entry_count": len(entries),
        "modified_entries": reports,
        "lan_results_fix": {
            "resources": results_reports,
            "new_condition": "(messageCode | 2) == 20202",
            "accepted_message_codes": [20200, 20202],
            "changed_bytes_per_resource": 6,
        },
        "lan_return_constant_inline_fix": {
            "resources": postgame_reports,
            "page_path": "screens/fem_m_lanLobby",
            "donor_offset": "0xCB1C",
            "unpacked_resource_size_changed": False,
            "runtime_two_match_cycles_tested": True,
        },
        "entry_resource_changes": transition_reports,
        "validated_entry_resource_count": len(entry_resources),
        "unmodified_entries_byte_identical": True,
        "native_query_unchanged": True,
        "skirmish_apt_unchanged": not transition_reports,
        "change": "LAN entry + TEAM_OPTIONS_VALUES + LAN results recovery + LAN postgame continue + second-match observer timer fix",
        "observed_native_result": "TEAM_OPTIONS_VALUES=0,-1,0,1,2&TEAM_OPTIONS_ENABLE=1",
    }
    MANIFEST.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"OUTPUT={OUTPUT}")
    print(f"SHA256={manifest['output_sha256']}")
    print(f"SIZE={len(output)} ENTRIES={len(entries)}")
    print(f"LAN entry resources changed={len(transition_reports)}")
    print(f"LAN postgame continue resources changed={len(postgame_reports)}")
    for report in reports:
        print(f"{report['name']}: packed {report['packed_size_before']} -> {report['packed_size_after']}")


if __name__ == "__main__":
    main()
