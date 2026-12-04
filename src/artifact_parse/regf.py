"""Windows registry hive (regf) parser.

Covers the base block, hive bins, nk/vk/lf/lh/li/ri/sk/db cells and value decoding.
Offsets in cells are relative to the first hive bin (file offset 4096).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

from .binary import filetime, i32, iso, raw, u16, u32, u64, utf16z
from .errors import ParseError

HBIN_START = 4096
BIG_DATA_SEGMENT = 16344
MAX_DEPTH = 512

REG_TYPES = {
    0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD",
    5: "REG_DWORD_BIG_ENDIAN", 6: "REG_LINK", 7: "REG_MULTI_SZ", 8: "REG_RESOURCE_LIST",
    9: "REG_FULL_RESOURCE_DESCRIPTOR", 10: "REG_RESOURCE_REQUIREMENTS_LIST", 11: "REG_QWORD",
}


@dataclass
class RegValue:
    name: str
    type: int
    data: Any
    size: int

    def to_dict(self) -> dict:
        data = self.data.hex() if isinstance(self.data, bytes) else self.data
        return {"name": self.name, "type": REG_TYPES.get(self.type, f"0x{self.type:x}"),
                "size": self.size, "data": data}


@dataclass
class RegKey:
    path: str
    name: str
    last_written: Any
    values: list[RegValue] = field(default_factory=list)
    subkey_count: int = 0
    owner_sid: str | None = None
    class_name: str | None = None

    def to_dict(self) -> dict:
        return {"path": self.path, "last_written": iso(self.last_written),
                "subkey_count": self.subkey_count, "owner_sid": self.owner_sid,
                "class_name": self.class_name, "values": [v.to_dict() for v in self.values]}


@dataclass
class Hive:
    primary_seq: int
    secondary_seq: int
    last_written: Any
    version: str
    file_name: str
    checksum_ok: bool
    hbin_count: int
    keys: list[RegKey]
    warnings: list[str]

    @property
    def dirty(self) -> bool:
        return self.primary_seq != self.secondary_seq

    def to_dict(self) -> dict:
        return {"format": "regf", "version": self.version, "file_name": self.file_name,
                "primary_seq": self.primary_seq, "secondary_seq": self.secondary_seq,
                "dirty": self.dirty, "checksum_ok": self.checksum_ok,
                "last_written": iso(self.last_written), "hbin_count": self.hbin_count,
                "key_count": len(self.keys), "warnings": self.warnings,
                "keys": [k.to_dict() for k in self.keys]}


def base_block_checksum(block: bytes) -> int:
    x = 0
    for (d,) in struct.iter_unpack("<I", block[:508]):
        x ^= d
    return {0xFFFFFFFF: 0xFFFFFFFE, 0: 1}.get(x, x)


def sid_to_str(b: bytes) -> str:
    if len(b) < 8:
        raise ParseError("SID too short")
    count = b[1]
    if len(b) < 8 + 4 * count:
        raise ParseError("SID truncated")
    auth = int.from_bytes(b[2:8], "big")
    subs = struct.unpack_from(f"<{count}I", b, 8)
    return f"S-{b[0]}-{auth}" + "".join(f"-{s}" for s in subs)


class _Reader:
    def __init__(self, data: bytes, minor: int):
        self.data = data
        self.minor = minor
        self.warnings: list[str] = []

    def cell(self, off: int, what: str) -> bytes:
        """Return the data of the cell at hive offset `off` (without the size field)."""
        if off in (0xFFFFFFFF, 0) and what != "root":
            raise ParseError(f"{what}: null cell offset")
        start = HBIN_START + off
        size = i32(self.data, start, what)
        if size == 0 or size == -0x80000000:
            raise ParseError(f"{what}: zero-size cell at 0x{off:x}")
        if size > 0:
            self.warnings.append(f"{what}: cell 0x{off:x} is marked free")
        length = abs(size)
        if length < 4:
            raise ParseError(f"{what}: cell at 0x{off:x} too small")
        return raw(self.data, start + 4, length - 4, what)

    def subkey_offsets(self, off: int, seen: set[int], depth: int = 0) -> list[int]:
        if depth > 8:
            raise ParseError("subkey list nesting too deep")
        if off in seen:
            raise ParseError(f"subkey list loop at 0x{off:x}")
        seen.add(off)
        c = self.cell(off, "subkey list")
        sig, count = raw(c, 0, 2, "list sig"), u16(c, 2, "list count")
        if sig in (b"lf", b"lh"):
            raw(c, 4, count * 8, "lf/lh entries")
            return [u32(c, 4 + 8 * i) for i in range(count)]
        if sig == b"li":
            raw(c, 4, count * 4, "li entries")
            return [u32(c, 4 + 4 * i) for i in range(count)]
        if sig == b"ri":
            raw(c, 4, count * 4, "ri entries")
            out: list[int] = []
            for i in range(count):
                out.extend(self.subkey_offsets(u32(c, 4 + 4 * i), seen, depth + 1))
            return out
        raise ParseError(f"unknown subkey list signature {sig!r} at 0x{off:x}")

    def owner_sid(self, off: int) -> str | None:
        if off in (0, 0xFFFFFFFF):
            return None
        c = self.cell(off, "sk")
        if raw(c, 0, 2, "sk sig") != b"sk":
            raise ParseError(f"bad sk signature at 0x{off:x}")
        size = u32(c, 16, "sk descriptor size")
        sd = raw(c, 20, size, "security descriptor")
        owner = u32(sd, 4, "owner offset")
        if owner == 0:
            return None
        return sid_to_str(sd[owner:])

    def value(self, off: int) -> RegValue:
        c = self.cell(off, "vk")
        if raw(c, 0, 2, "vk sig") != b"vk":
            raise ParseError(f"bad vk signature at 0x{off:x}")
        name_len, size, data_off, vtype, flags = (
            u16(c, 2), u32(c, 4), u32(c, 8), u32(c, 12), u16(c, 16))
        name_raw = raw(c, 20, name_len, "vk name")
        name = name_raw.decode("latin-1") if flags & 1 else name_raw.decode("utf-16-le", "replace")
        resident = bool(size & 0x80000000)
        size &= 0x7FFFFFFF
        if resident:
            if size > 4:
                raise ParseError(f"resident value larger than 4 bytes at 0x{off:x}")
            blob = struct.pack("<I", data_off)[:size]
        elif size > BIG_DATA_SEGMENT and self.minor > 3:
            blob = self.big_data(data_off, size)
        elif size == 0:
            blob = b""
        else:
            blob = raw(self.cell(data_off, "value data"), 0, size, "value data")
        return RegValue(name or "(default)", vtype, decode_value(vtype, blob), size)

    def big_data(self, off: int, size: int) -> bytes:
        c = self.cell(off, "db")
        if raw(c, 0, 2, "db sig") != b"db":
            # Older layout: plain cell holding everything.
            return raw(c, 0, size, "value data")
        count, list_off = u16(c, 2), u32(c, 4)
        lst = self.cell(list_off, "db segment list")
        raw(lst, 0, count * 4, "db segment list")
        out = bytearray()
        for i in range(count):
            seg = self.cell(u32(lst, 4 * i), "db segment")
            out += seg[: min(BIG_DATA_SEGMENT, size - len(out))]
            if len(out) >= size:
                break
        if len(out) < size:
            raise ParseError("big data shorter than declared size")
        return bytes(out)


def decode_value(vtype: int, blob: bytes) -> Any:
    if vtype in (1, 2, 6):
        return utf16z(blob)
    if vtype == 7:
        text = blob[: len(blob) & ~1].decode("utf-16-le", "replace")
        return [s for s in text.split("\x00") if s]
    if vtype == 4 and len(blob) == 4:
        return struct.unpack("<I", blob)[0]
    if vtype == 5 and len(blob) == 4:
        return struct.unpack(">I", blob)[0]
    if vtype == 11 and len(blob) == 8:
        return struct.unpack("<Q", blob)[0]
    return blob


def _walk_hbins(data: bytes, warnings: list[str]) -> int:
    off, count = HBIN_START, 0
    while off + 32 <= len(data):
        if data[off : off + 4] != b"hbin":
            warnings.append(f"no hbin signature at file offset 0x{off:x}; stopping bin walk")
            break
        size = u32(data, off + 8, "hbin size")
        if size < 32 or size % 4096:
            raise ParseError(f"bad hbin size {size} at 0x{off:x}")
        count += 1
        off += size
    return count


def parse_regf(data: bytes) -> Hive:
    if len(data) < HBIN_START:
        raise ParseError("file smaller than the 4096-byte base block")
    if data[:4] != b"regf":
        raise ParseError("missing regf signature")
    seq1, seq2 = u32(data, 4), u32(data, 8)
    major, minor = u32(data, 20), u32(data, 24)
    root_off = u32(data, 36)
    checksum_ok = base_block_checksum(data[:512]) == u32(data, 508)
    r = _Reader(data, minor)
    if seq1 != seq2:
        r.warnings.append(f"dirty hive: primary sequence {seq1} != secondary {seq2}; "
                          "transaction logs not replayed")
    if not checksum_ok:
        r.warnings.append("base block checksum mismatch")
    hbins = _walk_hbins(data, r.warnings)
    keys: list[RegKey] = []
    seen: set[int] = set()
    stack: list[tuple[int, str, int]] = [(root_off, "", 0)]
    while stack:
        off, parent, depth = stack.pop()
        if off in seen:
            raise ParseError(f"key cell 0x{off:x} reached twice (loop)")
        if depth > MAX_DEPTH:
            raise ParseError("key tree too deep")
        seen.add(off)
        c = r.cell(off, "root" if depth == 0 else "nk")
        if raw(c, 0, 2, "nk sig") != b"nk":
            raise ParseError(f"bad nk signature at 0x{off:x}")
        flags = u16(c, 2)
        name_raw = raw(c, 76, u16(c, 72), "key name")
        name = name_raw.decode("latin-1") if flags & 0x20 else name_raw.decode("utf-16-le", "replace")
        path = f"{parent}\\{name}" if parent else name
        key = RegKey(path, name, filetime(u64(c, 4)), subkey_count=u32(c, 20))
        class_len, class_off = u16(c, 74), u32(c, 48)
        if class_len and class_off != 0xFFFFFFFF:
            key.class_name = utf16z(raw(r.cell(class_off, "class name"), 0, class_len))
        key.owner_sid = r.owner_sid(u32(c, 44))
        nvalues, vlist = u32(c, 36), u32(c, 40)
        if nvalues and vlist != 0xFFFFFFFF:
            lst = r.cell(vlist, "value list")
            raw(lst, 0, nvalues * 4, "value list")
            vseen: set[int] = set()
            for i in range(nvalues):
                voff = u32(lst, 4 * i)
                if voff in vseen:
                    raise ParseError("duplicate value offset in list")
                vseen.add(voff)
                key.values.append(r.value(voff))
        keys.append(key)
        if key.subkey_count and u32(c, 28) != 0xFFFFFFFF:
            children = r.subkey_offsets(u32(c, 28), set())
            stack.extend((k, path, depth + 1) for k in reversed(children))
    return Hive(seq1, seq2, filetime(u64(data, 12)), f"{major}.{minor}",
                utf16z(data[48:112]), checksum_ok, hbins, keys, r.warnings)


__all__ = ["Hive", "RegKey", "RegValue", "parse_regf", "base_block_checksum"]
