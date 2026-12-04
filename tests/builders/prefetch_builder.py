"""Build SCCA prefetch files (versions 17, 23, 26, 30) and MAM-compressed wrappers."""

from __future__ import annotations

from .common import dt, to_filetime, u16, u32, u64, utf16z
from .xpress_encoder import compress

EXE = "NOTEPAD.EXE"
HASH = 0x1A2B3C4D
RUN_COUNT = 17
RUN_TIMES = [dt(2026, 3, 1, 22, 15, 0), dt(2026, 3, 1, 9, 0, 30), dt(2026, 2, 28, 18, 5, 0),
             dt(2026, 2, 27, 7, 0, 0), dt(2026, 2, 25, 12, 0, 0), dt(2026, 2, 20, 12, 0, 0),
             dt(2026, 2, 10, 12, 0, 0), dt(2026, 2, 1, 12, 0, 0)]
VOLUME_PATH = "\\VOLUME{01d9a1b2c3d4e5f6-1234abcd}"
VOLUME_SERIAL = 0x1234ABCD
VOLUME_CREATED = dt(2025, 6, 1, 8, 0, 0)
DIRECTORIES = [VOLUME_PATH + "\\WINDOWS", VOLUME_PATH + "\\WINDOWS\\SYSTEM32",
               VOLUME_PATH + "\\USERS\\ALICE\\DOCUMENTS"]
FILENAMES = [VOLUME_PATH + "\\WINDOWS\\SYSTEM32\\NTDLL.DLL",
             VOLUME_PATH + "\\WINDOWS\\SYSTEM32\\KERNEL32.DLL",
             VOLUME_PATH + "\\WINDOWS\\SYSTEM32\\NOTEPAD.EXE",
             VOLUME_PATH + "\\USERS\\ALICE\\DOCUMENTS\\NOTES.TXT"]

# version -> (file info size, times offset, number of times, run count offset, volume entry size)
SPEC = {17: (68, 120, 1, 144, 40), 23: (156, 128, 1, 152, 104),
        26: (224, 128, 8, 208, 104), 30: (220, 128, 8, 208, 96)}


def expected_times(version: int) -> list:
    return RUN_TIMES[: SPEC[version][2]]


def build_prefetch(version: int, variant2: bool = False, filenames: list[str] | None = None) -> bytes:
    info_size, times_off, ntimes, run_off, vol_size = SPEC[version]
    if version == 30 and variant2:
        info_size, run_off = 212, 200
    names = filenames or FILENAMES
    metrics_off = 84 + info_size
    metric_size = 20 if version == 17 else 32
    strings = b""
    metrics = b""
    for name in names:
        rel = len(strings)
        strings += utf16z(name)
        if version == 17:
            metrics += u32(0) + u32(1) + u32(rel) + u32(len(name)) + u32(0x200)
        else:
            metrics += u32(0) + u32(1) + u32(0) + u32(rel) + u32(len(name)) + u32(0x200) + u64(0)
    names_off = metrics_off + metric_size * len(names)
    vol_off = names_off + len(strings)
    vol_off += (-vol_off) % 8
    # volume block: entry, then device path, then directory strings
    path_rel = vol_size
    path_bytes = utf16z(VOLUME_PATH)
    dirs_rel = path_rel + len(path_bytes)
    dirs = b"".join(u16(len(d)) + utf16z(d) for d in DIRECTORIES)
    entry = (u32(path_rel) + u32(len(VOLUME_PATH)) + u64(to_filetime(VOLUME_CREATED))
             + u32(VOLUME_SERIAL) + u32(0) + u32(0) + u32(dirs_rel) + u32(len(DIRECTORIES))
             + u32(0)).ljust(vol_size, b"\0")
    vol_block = entry + path_bytes + dirs
    total = vol_off + len(vol_block)
    buf = bytearray(total)
    buf[0:8] = u32(version) + b"SCCA"
    buf[8:16] = u32(0x0F if version == 17 else 0x11) + u32(total)
    exe = EXE.encode("utf-16-le")
    buf[16 : 16 + len(exe)] = exe
    buf[76:84] = u32(HASH) + u32(0)
    buf[84:120] = (u32(metrics_off) + u32(len(names)) + u32(names_off) + u32(0)
                   + u32(names_off) + u32(len(strings)) + u32(vol_off) + u32(1) + u32(len(vol_block)))
    for i, t in enumerate(RUN_TIMES[:ntimes]):
        buf[times_off + 8 * i : times_off + 8 * i + 8] = u64(to_filetime(t))
    buf[run_off : run_off + 4] = u32(RUN_COUNT)
    buf[metrics_off:names_off] = metrics
    buf[names_off : names_off + len(strings)] = strings
    buf[vol_off:total] = vol_block
    return bytes(buf)


def mam_wrap(scca: bytes, with_crc: bool = False) -> bytes:
    body = compress(scca)
    if with_crc:
        return b"MAM\x84" + u32(len(scca)) + u32(0) + body
    return b"MAM\x04" + u32(len(scca)) + body
