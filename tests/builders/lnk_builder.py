"""Build MS-SHLLINK shortcut files with known contents."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from .common import dt, to_filetime, u16, u32, u64, utf16z

CREATED = dt(2026, 1, 15, 9, 0, 0)
ACCESSED = dt(2026, 3, 1, 17, 45, 0)
MODIFIED = dt(2026, 2, 28, 16, 20, 0)
FILE_SIZE = 48213
LOCAL_PATH = "C:\\Users\\alice\\Documents\\report.docx"
SHARE = "\\\\FILESRV\\share"
STRINGS = {"name": "Quarterly report", "relative_path": "..\\Documents\\report.docx",
           "working_dir": "C:\\Users\\alice\\Documents", "arguments": "/safe"}
MACHINE = "alice-pc"
MAC = "02:00:00:aa:bb:cc"
DROID_TIME = dt(2026, 1, 15, 9, 0, 0)
DOCUMENTS_FOLDER = "fdd39ad0-238f-46af-adb4-6c85480369c7"
MY_COMPUTER = "20d04fe0-3aea-1069-a2d8-08002b30309d"
VOLUME_GUID = uuid.UUID("11111111-2222-3333-4444-555555555555")


def _v1_uuid(when: datetime, node: int) -> uuid.UUID:
    delta = when - datetime(1582, 10, 15, tzinfo=UTC)
    t = (delta.days * 86400 + delta.seconds) * 10_000_000 + delta.microseconds * 10
    return uuid.UUID(fields=(t & 0xFFFFFFFF, (t >> 32) & 0xFFFF, ((t >> 48) & 0x0FFF) | 0x1000,
                             0x80 | 0x12, 0x34, node))


DROID_FILE = _v1_uuid(DROID_TIME, int(MAC.replace(":", ""), 16))


def _item(body: bytes) -> bytes:
    return u16(len(body) + 2) + body


def _file_item(name: str, is_dir: bool) -> bytes:
    short = name.upper()[:12].encode("ascii") + b"\0"
    if len(short) % 2:
        short += b"\0"
    long_name = utf16z(name)
    ext_len = 46 + len(long_name) + 2
    ext = (u16(ext_len) + u16(9) + u32(0xBEEF0004) + u32(0x5C215A31) + u32(0x5C215A31)
           + u16(0x2E) + u16(0) + u64(0x0001000000001234) + u64(0) + u16(0) + u32(0) + u32(0)
           + long_name + u16(20))
    dos = 0x5C215A31  # 2026-01-01 11:25:34 local, FAT date low word
    body = (bytes([0x31 if is_dir else 0x32, 0]) + u32(0 if is_dir else FILE_SIZE) + u32(dos)
            + u16(0x10 if is_dir else 0x20) + short + ext)
    return _item(body)


def id_list() -> bytes:
    items = _item(bytes([0x1F, 0x50]) + uuid.UUID(MY_COMPUTER).bytes_le)
    items += _item(bytes([0x2F]) + b"C:\\".ljust(22, b"\0"))
    parts = LOCAL_PATH.split("\\")[1:]
    for i, part in enumerate(parts):
        items += _file_item(part, i < len(parts) - 1)
    items += u16(0)
    return u16(len(items)) + items


def link_info_local() -> bytes:
    label = b"OS\0"
    volume = u32(16 + len(label)) + u32(3) + u32(0x1234ABCD) + u32(16) + label
    base = LOCAL_PATH.encode("ascii") + b"\0"
    vol_off = 0x1C
    base_off = vol_off + len(volume)
    suffix_off = base_off + len(base)
    size = suffix_off + 1
    return (u32(size) + u32(0x1C) + u32(1) + u32(vol_off) + u32(base_off) + u32(0)
            + u32(suffix_off) + volume + base + b"\0")


def link_info_network() -> bytes:
    net_name = SHARE.encode("ascii") + b"\0"
    device = b"Z:\0"
    net = u32(0x14 + len(net_name) + len(device)) + u32(1) + u32(0x14) + u32(
        0x14 + len(net_name)) + u32(0x00020000) + net_name + device
    suffix = b"report.docx\0"
    net_off = 0x1C
    suffix_off = net_off + len(net)
    size = suffix_off + len(suffix)
    return (u32(size) + u32(0x1C) + u32(2) + u32(0) + u32(0) + u32(net_off)
            + u32(suffix_off) + net + suffix)


def extra_data() -> bytes:
    env_target = "%USERPROFILE%\\Documents\\report.docx"
    env = (u32(0x314) + u32(0xA0000001) + env_target.encode("ascii").ljust(260, b"\0")
           + env_target.encode("utf-16-le").ljust(520, b"\0"))
    known = u32(0x1C) + u32(0xA000000B) + uuid.UUID(DOCUMENTS_FOLDER).bytes_le + u32(0x6C)
    tracker = (u32(0x60) + u32(0xA0000003) + u32(0x58) + u32(0)
               + MACHINE.encode("ascii").ljust(16, b"\0")
               + VOLUME_GUID.bytes_le + DROID_FILE.bytes_le
               + VOLUME_GUID.bytes_le + DROID_FILE.bytes_le)
    return env + known + tracker + u32(0)


def build_lnk(network: bool = False) -> bytes:
    flags = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x80
    header = (u32(0x4C) + uuid.UUID("00021401-0000-0000-c000-000000000046").bytes_le
              + u32(flags) + u32(0x20) + u64(to_filetime(CREATED)) + u64(to_filetime(ACCESSED))
              + u64(to_filetime(MODIFIED)) + u32(FILE_SIZE) + u32(0) + u32(1) + u16(0)
              + bytes(10))
    strings = b"".join(u16(len(s)) + s.encode("utf-16-le") for s in STRINGS.values())
    li = link_info_network() if network else link_info_local()
    return header + id_list() + li + strings + extra_data()
