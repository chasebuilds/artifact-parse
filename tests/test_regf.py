import struct

import pytest

from artifact_parse import ParseError
from artifact_parse.binary import iso as iso_out
from artifact_parse.regf import parse_regf
from builders.common import iso
from builders.regf_builder import BIG, OWNER_SID, Key, build_hive, expected, sample_tree


def test_hive_matches_truth():
    hive = parse_regf(build_hive())
    truth = expected(sample_tree())
    got = {k.path: k for k in hive.keys}
    assert set(got) == set(truth)
    for path, (ts, values) in truth.items():
        key = got[path]
        assert iso_out(key.last_written) == iso(ts), path
        assert {v.name: v.data for v in key.values} == values, path
    assert not hive.dirty and hive.checksum_ok and hive.warnings == []
    assert hive.hbin_count >= 2
    assert got["ROOT"].owner_sid == OWNER_SID
    assert got["ROOT\\Software"].class_name == "SoftClass"
    assert got["ROOT\\Software\\Many"].subkey_count == 6
    large = next(v for v in got["ROOT\\Software\\Alice"].values if v.name == "Large")
    assert large.data == BIG and large.size == len(BIG) > 16344
    assert hive.file_name.endswith("ntuser.dat")


def test_value_types_named():
    hive = parse_regf(build_hive())
    alice = next(k for k in hive.keys if k.path == "ROOT\\Software\\Alice")
    types = {v.name: v.to_dict()["type"] for v in alice.values}
    assert types["Count"] == "REG_DWORD" and types["CountBE"] == "REG_DWORD_BIG_ENDIAN"
    assert types["Servers"] == "REG_MULTI_SZ" and types["Big"] == "REG_QWORD"


def test_dirty_hive_reported():
    hive = parse_regf(build_hive(dirty=True))
    assert hive.dirty
    assert any("dirty" in w for w in hive.warnings)
    assert hive.to_dict()["dirty"] is True


def test_checksum_mismatch_warns():
    data = bytearray(build_hive())
    data[508] ^= 0xFF
    assert not parse_regf(bytes(data)).checksum_ok


def test_subkey_loop_raises():
    data = bytearray(build_hive(Key("ROOT", sample_tree().ts, subkeys=[Key("A", sample_tree().ts)])))
    root = struct.unpack_from("<I", data, 36)[0]
    cell = 4096 + root + 4
    list_off = struct.unpack_from("<I", data, cell + 28)[0]
    # point the only lf entry back at the root key
    struct.pack_into("<I", data, 4096 + list_off + 4 + 4, root)
    with pytest.raises(ParseError, match="loop|twice"):
        parse_regf(bytes(data))


@pytest.mark.parametrize("cut", [0, 100, 4095, 4096 + 40])
def test_truncated(cut):
    with pytest.raises(ParseError):
        parse_regf(build_hive()[:cut])


def test_bad_signature():
    with pytest.raises(ParseError):
        parse_regf(b"regx" + build_hive()[4:])
