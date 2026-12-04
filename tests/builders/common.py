from __future__ import annotations

import struct
from datetime import UTC, datetime

EPOCH_1601 = datetime(1601, 1, 1, tzinfo=UTC)


def dt(*args: int) -> datetime:
    return datetime(*args, tzinfo=UTC)


def to_filetime(value: datetime) -> int:
    delta = value - EPOCH_1601
    return (delta.days * 86400 + delta.seconds) * 10_000_000 + delta.microseconds * 10


def iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def u16(v: int) -> bytes:
    return struct.pack("<H", v)


def u32(v: int) -> bytes:
    return struct.pack("<I", v)


def u64(v: int) -> bytes:
    return struct.pack("<Q", v)


def utf16z(s: str) -> bytes:
    return s.encode("utf-16-le") + b"\x00\x00"
