"""Windows Prefetch (SCCA) parser, versions 17, 23, 26 and 30 (plus MAM-compressed files)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import xpress
from .binary import filetime, iso, raw, u16, u32, u64, utf16z
from .errors import ParseError

# version -> (offset of last-run times, number of run times, run count offset, volume entry size)
LAYOUT = {
    17: (120, 1, 144, 40),
    23: (128, 1, 152, 104),
    26: (128, 8, 208, 104),
    30: (128, 8, 208, 96),
}
MAX_PREFETCH = 16 * 1024 * 1024


@dataclass
class Volume:
    device_path: str
    serial: str
    created: Any
    directories: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"device_path": self.device_path, "serial": self.serial,
                "created": iso(self.created), "directories": self.directories}


@dataclass
class Prefetch:
    version: int
    compressed: bool
    executable: str
    hash: str
    run_count: int
    last_run_times: list[Any]
    filenames: list[str]
    volumes: list[Volume]
    metrics_count: int

    def to_dict(self) -> dict:
        return {"format": "prefetch", "version": self.version, "compressed": self.compressed,
                "executable": self.executable, "hash": self.hash, "run_count": self.run_count,
                "last_run_times": [iso(t) for t in self.last_run_times],
                "metrics_count": self.metrics_count, "filenames": self.filenames,
                "volumes": [v.to_dict() for v in self.volumes]}


def decompress_mam(data: bytes) -> bytes:
    if len(data) < 8 or data[:3] != b"MAM":
        raise ParseError("not a MAM-compressed prefetch file")
    fmt = data[3]
    if fmt & 0x0F != 4:
        raise ParseError(f"compressed, unsupported (MAM format {fmt & 0x0F}, only Xpress Huffman)")
    size = u32(data, 4)
    if size > MAX_PREFETCH:
        raise ParseError(f"MAM uncompressed size {size} is implausible")
    start = 12 if fmt & 0x80 else 8  # high bit: a CRC32 follows the size (not verified)
    return xpress.decompress(data[start:], size)


def _strings(block: bytes) -> list[str]:
    text = block[: len(block) & ~1].decode("utf-16-le", "replace")
    return [s for s in text.split("\x00") if s]


def parse_prefetch(data: bytes) -> Prefetch:
    compressed = data[:3] == b"MAM"
    if compressed:
        data = decompress_mam(data)
    if len(data) < 84 or data[4:8] != b"SCCA":
        raise ParseError("missing SCCA signature")
    version = u32(data, 0)
    if version not in LAYOUT:
        raise ParseError(f"unsupported prefetch version {version}")
    times_off, ntimes, run_off, vol_size = LAYOUT[version]
    exe = utf16z(raw(data, 16, 60, "executable name"))
    metrics_off, metrics_n = u32(data, 84), u32(data, 88)
    names_off, names_size = u32(data, 100), u32(data, 104)
    vol_off, vol_n, vol_total = u32(data, 108), u32(data, 112), u32(data, 116)
    if version == 30 and metrics_off == 0x128:
        run_off = 200  # version 30 variant with a 212-byte file information block
    run_count = u32(data, run_off, "run count")
    times = [filetime(u64(data, times_off + 8 * i, "last run time")) for i in range(ntimes)]
    filenames = _strings(raw(data, names_off, names_size, "filename strings"))
    raw(data, vol_off, vol_total, "volume information")
    if vol_n * vol_size > vol_total:
        raise ParseError("volume count does not fit volume information size")
    volumes = []
    for i in range(vol_n):
        base = vol_off + i * vol_size
        path_off, path_chars = u32(data, base), u32(data, base + 4)
        path = utf16z(raw(data, vol_off + path_off, path_chars * 2, "volume device path"))
        created = filetime(u64(data, base + 8))
        serial = u32(data, base + 16)
        dir_off, dir_n = u32(data, base + 28), u32(data, base + 32)
        dirs: list[str] = []
        p = vol_off + dir_off
        for _ in range(dir_n):
            nchars = u16(data, p, "directory string length")
            dirs.append(raw(data, p + 2, nchars * 2, "directory string").decode("utf-16-le", "replace"))
            p += 2 + nchars * 2 + 2
        volumes.append(Volume(path, f"{serial:08X}", created, dirs))
    return Prefetch(version, compressed, exe, f"{u32(data, 76):08X}", run_count,
                    [t for t in times if t], filenames, volumes, metrics_n)
