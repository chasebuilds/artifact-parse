"""Build a regf hive byte by byte (base block, hbins, nk/vk/lf/lh/li/ri/sk/db cells)."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .common import dt, to_filetime, u16, u32, u64, utf16z

NONE = 0xFFFFFFFF
OWNER_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
BIG = bytes(range(256)) * 80  # 20480 bytes, forces a db (big data) record


@dataclass
class Key:
    name: str
    ts: object
    values: list[tuple[str, int, bytes, object]] = field(default_factory=list)
    subkeys: list[Key] = field(default_factory=list)
    list_kind: str = "lf"
    class_name: str | None = None


def sample_tree() -> Key:
    """Known hive contents. Each value is (name, type, raw bytes, expected parsed data)."""
    run = Key("Run", dt(2026, 3, 1, 9, 30, 0), values=[
        ("Updater", 1, utf16z(r"C:\Users\alice\Tools\updater.exe"),
         r"C:\Users\alice\Tools\updater.exe"),
    ])
    alice = Key("Alice", dt(2026, 2, 14, 12, 0, 0), list_kind="li", values=[
        ("Greeting", 1, utf16z("hello"), "hello"),
        ("Home", 2, utf16z("%USERPROFILE%\\Documents"), "%USERPROFILE%\\Documents"),
        ("Servers", 7, utf16z("alpha.example.com") + utf16z("beta.example.com") + b"\x00\x00",
         ["alpha.example.com", "beta.example.com"]),
        ("Count", 4, struct.pack("<I", 0x12345678), 0x12345678),
        ("CountBE", 5, struct.pack(">I", 0xCAFEBABE), 0xCAFEBABE),
        ("Big", 11, struct.pack("<Q", 0x0102030405060708), 0x0102030405060708),
        ("Blob", 3, bytes.fromhex("deadbeef00ff"), bytes.fromhex("deadbeef00ff")),
        ("Large", 3, BIG, BIG),
        ("", 1, utf16z("default value"), "default value"),
    ], subkeys=[Key("Snowman\u2603", dt(2026, 2, 15, 8, 0, 0), values=[
        ("Caf\u00e9\u2603", 4, struct.pack("<I", 7), 7)])])
    many = Key("Many", dt(2026, 1, 20, 0, 0, 0), list_kind="ri",
               subkeys=[Key(f"Item{i:02d}", dt(2026, 1, 20, 0, i, 0)) for i in range(6)])
    software = Key("Software", dt(2026, 1, 10, 7, 45, 0), list_kind="lh", class_name="SoftClass",
                   subkeys=[alice, many, Key("Microsoft", dt(2026, 1, 5, 0, 0, 0), subkeys=[
                       Key("Windows", dt(2026, 1, 5, 0, 0, 1), subkeys=[
                           Key("CurrentVersion", dt(2026, 1, 5, 0, 0, 2), subkeys=[run])])])])
    return Key("ROOT", dt(2026, 3, 2, 10, 0, 0), subkeys=[
        software, Key("Environment", dt(2026, 1, 2, 3, 4, 5), values=[
            ("TEMP", 2, utf16z("%USERPROFILE%\\Temp"), "%USERPROFILE%\\Temp")])])


def expected(tree: Key) -> dict[str, tuple[object, dict[str, object]]]:
    out: dict[str, tuple[object, dict[str, object]]] = {}

    def walk(k: Key, parent: str) -> None:
        path = f"{parent}\\{k.name}" if parent else k.name
        out[path] = (k.ts, {(n or "(default)"): v for n, _t, _r, v in k.values})
        for c in k.subkeys:
            walk(c, path)

    walk(tree, "")
    return out


def _sid(s: str) -> bytes:
    parts = s.split("-")
    subs = [int(x) for x in parts[3:]]
    return bytes([int(parts[1]), len(subs)]) + int(parts[2]).to_bytes(6, "big") + b"".join(
        u32(x) for x in subs)


def _lh_hash(name: str) -> int:
    h = 0
    for ch in name.upper():
        h = (h * 37 + ord(ch)) & 0xFFFFFFFF
    return h


class HiveBuilder:
    def __init__(self) -> None:
        self.bins = bytearray()
        self.bin_end = 0
        self.pos = 0

    def _close_bin(self) -> None:
        rest = self.bin_end - self.pos
        if rest > 0:
            self.bins[self.pos : self.pos + 4] = struct.pack("<i", rest)  # free cell
        self.pos = self.bin_end

    def alloc(self, data_size: int) -> int:
        size = (data_size + 4 + 7) & ~7
        if self.pos + size > self.bin_end:
            self._close_bin()
            bin_size = max(4096, (size + 32 + 4095) // 4096 * 4096)
            start = len(self.bins)
            self.bins += b"hbin" + u32(start) + u32(bin_size) + bytes(8) + u64(
                to_filetime(dt(2026, 3, 2))) + bytes(4) + bytes(bin_size - 32)
            self.bin_end = start + bin_size
            self.pos = start + 32
        off = self.pos
        self.bins[off : off + 4] = struct.pack("<i", -size)
        self.pos += size
        return off

    def put(self, off: int, data: bytes) -> None:
        self.bins[off + 4 : off + 4 + len(data)] = data

    def cell(self, data: bytes) -> int:
        off = self.alloc(len(data))
        self.put(off, data)
        return off

    def value(self, name: str, vtype: int, data: bytes) -> int:
        try:
            nb, flags = name.encode("ascii"), 1
        except UnicodeEncodeError:
            nb, flags = name.encode("utf-16-le"), 0
        if len(data) <= 4:
            size, doff = len(data) | 0x80000000, struct.unpack("<I", data.ljust(4, b"\0"))[0]
        elif len(data) > 16344:
            segs = [self.cell(data[i : i + 16344]) for i in range(0, len(data), 16344)]
            seg_list = self.cell(b"".join(u32(s) for s in segs))
            size, doff = len(data), self.cell(b"db" + u16(len(segs)) + u32(seg_list))
        else:
            size, doff = len(data), self.cell(data)
        return self.cell(b"vk" + u16(len(nb)) + u32(size) + u32(doff) + u32(vtype)
                         + u16(flags) + u16(0) + nb)

    def subkey_list(self, kind: str, kids: list[tuple[str, int]]) -> int:
        if kind == "li":
            return self.cell(b"li" + u16(len(kids)) + b"".join(u32(o) for _, o in kids))
        if kind == "ri":
            half = len(kids) // 2
            parts = [self.subkey_list("li", kids[:half]), self.subkey_list("lh", kids[half:])]
            return self.cell(b"ri" + u16(2) + b"".join(u32(p) for p in parts))
        body = b""
        for name, off in kids:
            hint = (u32(_lh_hash(name)) if kind == "lh"
                    else name.encode("ascii", "replace")[:4].ljust(4, b"\0"))
            body += u32(off) + hint
        return self.cell(kind.encode() + u16(len(kids)) + body)

    def key(self, k: Key, parent: int, sk: int, root: bool = False) -> int:
        try:
            nb, flags = k.name.encode("ascii"), 0x20
        except UnicodeEncodeError:
            nb, flags = k.name.encode("utf-16-le"), 0
        if root:
            flags |= 0x0C
        off = self.alloc(76 + len(nb))
        kids = sorted(k.subkeys, key=lambda c: c.name.upper())
        kid_offs = [(c.name, self.key(c, off, sk)) for c in kids]
        slist = self.subkey_list(k.list_kind, kid_offs) if kids else NONE
        voffs = [self.value(n, t, r) for n, t, r, _ in k.values]
        vlist = self.cell(b"".join(u32(v) for v in voffs)) if voffs else NONE
        cls = k.class_name.encode("utf-16-le") if k.class_name else b""
        cls_off = self.cell(cls) if cls else NONE
        self.put(off, b"nk" + u16(flags) + u64(to_filetime(k.ts)) + u32(0) + u32(parent)
                 + u32(len(kids)) + u32(0) + u32(slist) + u32(NONE) + u32(len(voffs))
                 + u32(vlist) + u32(sk) + u32(cls_off) + bytes(16) + u32(0)
                 + u16(len(nb)) + u16(len(cls)) + nb)
        return off

    def security(self) -> int:
        owner = _sid(OWNER_SID)
        sd = bytes([1, 0]) + u16(0x8000) + u32(20) + u32(0) + u32(0) + u32(0) + owner
        off = self.alloc(20 + len(sd))
        self.put(off, b"sk" + u16(0) + u32(off) + u32(off) + u32(99) + u32(len(sd)) + sd)
        return off


def build_hive(tree: Key | None = None, dirty: bool = False) -> bytes:
    hb = HiveBuilder()
    sk = hb.security()
    root = hb.key(tree or sample_tree(), NONE, sk, root=True)
    hb._close_bin()
    seq = 42
    base = bytearray(4096)
    base[0:4] = b"regf"
    base[4:8] = u32(seq)
    base[8:12] = u32(seq - 1 if dirty else seq)
    base[12:20] = u64(to_filetime(dt(2026, 3, 2, 10, 0, 5)))
    base[20:36] = u32(1) + u32(5) + u32(0) + u32(1)
    base[36:48] = u32(root) + u32(len(hb.bins)) + u32(1)
    name = "\\??\\C:\\Users\\alice\\ntuser.dat".encode("utf-16-le")[:64]
    base[48 : 48 + len(name)] = name
    x = 0
    for (d,) in struct.iter_unpack("<I", bytes(base[:508])):
        x ^= d
    base[508:512] = u32({0xFFFFFFFF: 0xFFFFFFFE, 0: 1}.get(x, x))
    return bytes(base) + bytes(hb.bins)
