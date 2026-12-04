"""Shell Link (.lnk) parser following [MS-SHLLINK]."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from .binary import asciiz, dos_datetime, filetime, iso, raw, u16, u32, u64, utf16z
from .errors import ParseError

LINK_CLSID = uuid.UUID("00021401-0000-0000-c000-000000000046")
FLAG_NAMES = [
    "HasLinkTargetIDList", "HasLinkInfo", "HasName", "HasRelativePath", "HasWorkingDir",
    "HasArguments", "HasIconLocation", "IsUnicode", "ForceNoLinkInfo", "HasExpString",
    "RunInSeparateProcess", "Unused1", "HasDarwinID", "RunAsUser", "HasExpIcon", "NoPidlAlias",
    "Unused2", "RunWithShimLayer", "ForceNoLinkTrack", "EnableTargetMetadata",
    "DisableLinkPathTracking", "DisableKnownFolderTracking", "DisableKnownFolderAlias",
    "AllowLinkToLink", "UnaliasOnSave", "PreferEnvironmentPath", "KeepLocalIDListForUNCTarget",
]
DRIVE_TYPES = {0: "UNKNOWN", 1: "NO_ROOT_DIR", 2: "REMOVABLE", 3: "FIXED", 4: "REMOTE",
               5: "CDROM", 6: "RAMDISK"}
KNOWN_ROOT_GUIDS = {
    "20d04fe0-3aea-1069-a2d8-08002b30309d": "My Computer",
    "59031a47-3f72-44a7-89c5-5595fe6b30ee": "Users Files",
    "450d8fba-ad25-11d0-98a8-0800361b1103": "My Documents",
    "208d2c60-3aea-1069-a2d7-08002b30309d": "My Network Places",
}
_UUID_EPOCH = datetime(1582, 10, 15, tzinfo=UTC)
STRING_FIELDS = [(0x4, "name"), (0x8, "relative_path"), (0x10, "working_dir"),
                 (0x20, "arguments"), (0x40, "icon_location")]


@dataclass
class Lnk:
    flags: list[str]
    attributes: int
    created: Any
    accessed: Any
    modified: Any
    file_size: int
    show_command: int
    shell_items: list[dict] = field(default_factory=list)
    id_list_path: str | None = None
    link_info: dict | None = None
    strings: dict = field(default_factory=dict)
    extra: list[dict] = field(default_factory=list)

    @property
    def target_path(self) -> str | None:
        li = self.link_info or {}
        return li.get("local_path") or li.get("network_path") or self.id_list_path

    def to_dict(self) -> dict:
        return {"format": "lnk", "target_path": self.target_path, "flags": self.flags,
                "file_attributes": f"0x{self.attributes:08x}", "target_created": iso(self.created),
                "target_accessed": iso(self.accessed), "target_modified": iso(self.modified),
                "file_size": self.file_size, "show_command": self.show_command,
                "id_list_path": self.id_list_path, "shell_items": self.shell_items,
                "link_info": self.link_info, "strings": self.strings, "extra_data": self.extra}


def _guid(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=b))


def _file_entry(item: bytes) -> dict:
    # item excludes the 2-byte size: [0]=class type, [1]=unknown, [2:6]=size, [6:10]=DOS time
    ctype = item[0]
    out: dict = {"type": "file_entry", "is_dir": bool(ctype & 0x1),
                 "file_size": u32(item, 2, "shell item size"),
                 "modified_local": None, "attributes": u16(item, 10, "shell item attrs")}
    dt = dos_datetime(u32(item, 6))
    out["modified_local"] = dt.isoformat() if dt else None
    rest = item[12:]
    if ctype & 0x4:
        name = utf16z(rest)
        consumed = (len(name.encode("utf-16-le")) + 2)
    else:
        name = asciiz(rest)
        consumed = len(name) + 1
        consumed += consumed & 1
    out["name"] = name
    ext = rest[consumed:]
    if len(ext) >= 8 and u32(ext, 4) == 0xBEEF0004:
        version = u16(ext, 2)
        name_at = {3: 18, 7: 38, 8: 42}.get(version, 46 if version >= 9 else None)
        if name_at is not None and name_at < len(ext):
            long_name = utf16z(ext[name_at : u16(ext, 0)])
            if long_name:
                out["long_name"] = long_name
    return out


def parse_shell_item(item: bytes) -> dict:
    if not item:
        raise ParseError("empty shell item")
    ctype = item[0]
    if ctype == 0x1F:
        g = _guid(raw(item, 2, 16, "root folder guid"))
        return {"type": "root_folder", "guid": g, "name": KNOWN_ROOT_GUIDS.get(g, g)}
    if ctype & 0x70 == 0x20:
        return {"type": "volume", "name": asciiz(item[1:])}
    if ctype & 0x70 == 0x30:
        return _file_entry(item)
    return {"type": f"unknown_0x{ctype:02x}", "size": len(item)}


def _id_list(data: bytes, off: int) -> tuple[list[dict], str | None, int]:
    size = u16(data, off, "IDListSize")
    end = off + 2 + size
    raw(data, off + 2, size, "IDList")
    items: list[dict] = []
    p = off + 2
    while True:
        isize = u16(data, p, "ItemIDSize")
        if isize == 0:
            break
        if isize < 3 or p + isize > end:
            raise ParseError(f"bad ItemID size {isize} at {p}")
        items.append(parse_shell_item(data[p + 2 : p + isize]))
        p += isize
    parts = []
    for it in items:
        if it["type"] == "volume":
            parts.append(it["name"].rstrip("\\"))
        elif it["type"] == "file_entry":
            parts.append(it.get("long_name") or it["name"])
    return items, ("\\".join(parts) or None), end


def _link_info(data: bytes, off: int) -> tuple[dict, int]:
    size, hsize, flags = u32(data, off), u32(data, off + 4), u32(data, off + 8)
    if size < 0x1C or hsize < 0x1C or hsize > size:
        raise ParseError("bad LinkInfo sizes")
    li = raw(data, off, size, "LinkInfo")
    vol_off, base_off, net_off, suffix_off = (u32(li, 12), u32(li, 16), u32(li, 20), u32(li, 24))
    out: dict = {"flags": flags}
    unicode = hsize >= 0x24
    suffix = ""
    if flags & 3:
        suffix = asciiz(raw(li, suffix_off, size - suffix_off, "CommonPathSuffix"))
        if unicode and u32(li, 32):
            suffix = utf16z(li[u32(li, 32) :])
    if flags & 1:
        vsize, dtype, serial, label_off = (u32(li, vol_off), u32(li, vol_off + 4),
                                           u32(li, vol_off + 8), u32(li, vol_off + 12))
        vol = raw(li, vol_off, vsize, "VolumeID")
        label = (utf16z(vol[u32(vol, 16):]) if label_off == 0x14
                 else asciiz(raw(vol, label_off, vsize - label_off, "volume label")))
        base = asciiz(raw(li, base_off, size - base_off, "LocalBasePath"))
        if unicode and u32(li, 28):
            base = utf16z(li[u32(li, 28) :])
        out.update(drive_type=DRIVE_TYPES.get(dtype, str(dtype)), drive_serial=f"{serial:08X}",
                   volume_label=label, local_path=base + suffix)
    if flags & 2:
        nsize, nflags, name_off, dev_off = (u32(li, net_off), u32(li, net_off + 4),
                                            u32(li, net_off + 8), u32(li, net_off + 12))
        net = raw(li, net_off, nsize, "CommonNetworkRelativeLink")
        share = asciiz(raw(net, name_off, nsize - name_off, "NetName"))
        if name_off > 0x14:
            share = utf16z(net[u32(net, 20):])
        out["net_name"] = share
        if nflags & 1:
            out["device_name"] = asciiz(raw(net, dev_off, nsize - dev_off, "DeviceName"))
        out["network_path"] = share.rstrip("\\") + ("\\" + suffix if suffix else "")
    return out, off + size


def _tracker(block: bytes) -> dict:
    machine = asciiz(raw(block, 16, 16, "MachineID"))
    vol, obj = _guid(raw(block, 32, 16)), uuid.UUID(bytes_le=raw(block, 48, 16))
    out = {"type": "TrackerDataBlock", "machine_id": machine, "droid_volume": vol,
           "droid_file": str(obj), "birth_volume": _guid(raw(block, 64, 16)),
           "birth_file": _guid(raw(block, 80, 16))}
    if obj.version == 1:
        out["mac_address"] = ":".join(f"{(obj.node >> s) & 0xFF:02x}" for s in range(40, -8, -8))
        try:
            out["droid_time"] = iso(_UUID_EPOCH + timedelta(microseconds=obj.time // 10))
        except OverflowError:
            pass
    return out


def _extra(data: bytes, off: int) -> list[dict]:
    blocks = []
    while True:
        size = u32(data, off, "ExtraData BlockSize")
        if size < 4:
            break
        if size < 8:
            raise ParseError(f"ExtraData block too small ({size})")
        block = raw(data, off, size, "ExtraData block")
        sig = u32(block, 4)
        if sig == 0xA0000003 and size >= 0x60:
            blocks.append(_tracker(block))
        elif sig == 0xA0000001 and size >= 0x314:
            blocks.append({"type": "EnvironmentVariablesDataBlock",
                           "target_ansi": asciiz(block[8:268]),
                           "target_unicode": utf16z(block[268:788])})
        elif sig == 0xA000000B and size >= 0x1C:
            blocks.append({"type": "KnownFolderDataBlock", "known_folder": _guid(block[8:24]),
                           "offset": u32(block, 24)})
        else:
            blocks.append({"type": f"0x{sig:08X}", "size": size})
        off += size
    return blocks


def parse_lnk(data: bytes) -> Lnk:
    if u32(data, 0, "HeaderSize") != 0x4C:
        raise ParseError("bad LNK header size")
    if uuid.UUID(bytes_le=raw(data, 4, 16)) != LINK_CLSID:
        raise ParseError("bad LNK CLSID")
    flags = u32(data, 20)
    lnk = Lnk(
        flags=[n for i, n in enumerate(FLAG_NAMES) if flags & (1 << i)],
        attributes=u32(data, 24), created=filetime(u64(data, 28)),
        accessed=filetime(u64(data, 36)), modified=filetime(u64(data, 44)),
        file_size=u32(data, 52), show_command=u32(data, 60),
    )
    off = 0x4C
    if flags & 0x1:
        lnk.shell_items, lnk.id_list_path, off = _id_list(data, off)
    if flags & 0x2 and not flags & 0x100:
        lnk.link_info, off = _link_info(data, off)
    unicode = bool(flags & 0x80)
    for bit, name in STRING_FIELDS:
        if flags & bit:
            count = u16(data, off, f"{name} length")
            n = count * 2 if unicode else count
            b = raw(data, off + 2, n, name)
            lnk.strings[name] = b.decode("utf-16-le", "replace") if unicode else b.decode("latin-1")
            off += 2 + n
    lnk.extra = _extra(data, off)
    return lnk
