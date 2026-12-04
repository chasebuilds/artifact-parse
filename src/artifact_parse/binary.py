"""Bounds-checked little-endian readers and time conversions."""

from __future__ import annotations

import struct
from datetime import UTC, datetime, timedelta

from .errors import ParseError

_EPOCH_1601 = datetime(1601, 1, 1, tzinfo=UTC)
_EPOCH_1970 = datetime(1970, 1, 1, tzinfo=UTC)
_MAX_DT = datetime(9999, 12, 31, tzinfo=UTC)


def need(data: bytes, off: int, size: int, what: str = "field") -> None:
    if off < 0 or size < 0 or off + size > len(data):
        raise ParseError(f"{what}: read of {size} bytes at offset {off} exceeds {len(data)} bytes")


def u8(data: bytes, off: int, what: str = "u8") -> int:
    need(data, off, 1, what)
    return data[off]


def u16(data: bytes, off: int, what: str = "u16") -> int:
    need(data, off, 2, what)
    return struct.unpack_from("<H", data, off)[0]


def u32(data: bytes, off: int, what: str = "u32") -> int:
    need(data, off, 4, what)
    return struct.unpack_from("<I", data, off)[0]


def i32(data: bytes, off: int, what: str = "i32") -> int:
    need(data, off, 4, what)
    return struct.unpack_from("<i", data, off)[0]


def u64(data: bytes, off: int, what: str = "u64") -> int:
    need(data, off, 8, what)
    return struct.unpack_from("<Q", data, off)[0]


def raw(data: bytes, off: int, size: int, what: str = "bytes") -> bytes:
    need(data, off, size, what)
    return bytes(data[off : off + size])


def utf16z(buf: bytes) -> str:
    """Decode UTF-16LE up to the first NUL code unit."""
    for i in range(0, len(buf) - 1, 2):
        if buf[i] == 0 and buf[i + 1] == 0:
            buf = buf[:i]
            break
    else:
        buf = buf[: len(buf) & ~1]
    return buf.decode("utf-16-le", errors="replace")


def asciiz(buf: bytes) -> str:
    end = buf.find(b"\x00")
    return (buf if end < 0 else buf[:end]).decode("latin-1")


def filetime(value: int) -> datetime | None:
    """FILETIME (100 ns ticks since 1601) to aware UTC datetime; None for 0 or out of range."""
    if value == 0:
        return None
    try:
        dt = _EPOCH_1601 + timedelta(microseconds=value // 10)
    except OverflowError:
        return None
    return dt if dt <= _MAX_DT else None


def webkit_time(value: int | None) -> datetime | None:
    """Chromium time: microseconds since 1601."""
    if not value:
        return None
    try:
        return _EPOCH_1601 + timedelta(microseconds=int(value))
    except (OverflowError, ValueError):
        return None


def prtime(value: int | None) -> datetime | None:
    """Firefox PRTime: microseconds since 1970."""
    if not value:
        return None
    try:
        return _EPOCH_1970 + timedelta(microseconds=int(value))
    except (OverflowError, ValueError):
        return None


def iso(dt: datetime | None) -> str | None:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if dt else None


def dos_datetime(value: int) -> datetime | None:
    """FAT date (low word) and time (high word) as stored in shell items; local time, no zone."""
    date, time = value & 0xFFFF, value >> 16
    if date == 0:
        return None
    try:
        return datetime(
            1980 + (date >> 9), (date >> 5) & 0xF, date & 0x1F,
            time >> 11, (time >> 5) & 0x3F, (time & 0x1F) * 2,
        )
    except ValueError:
        return None
