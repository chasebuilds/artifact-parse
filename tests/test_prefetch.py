import pytest

from artifact_parse import ParseError
from artifact_parse.binary import iso as iso_out
from artifact_parse.prefetch import parse_prefetch
from builders import prefetch_builder as pb
from builders.common import iso

CASES = [(17, False), (23, False), (26, False), (30, False), (30, True)]


def check(pf, version):
    assert pf.version == version
    assert pf.executable == pb.EXE
    assert pf.hash == f"{pb.HASH:08X}"
    assert pf.run_count == pb.RUN_COUNT
    assert [iso_out(t) for t in pf.last_run_times] == [iso(t) for t in pb.expected_times(version)]
    assert pf.filenames == pb.FILENAMES
    assert pf.metrics_count == len(pb.FILENAMES)
    (vol,) = pf.volumes
    assert vol.device_path == pb.VOLUME_PATH
    assert vol.serial == f"{pb.VOLUME_SERIAL:08X}"
    assert iso_out(vol.created) == iso(pb.VOLUME_CREATED)
    assert vol.directories == pb.DIRECTORIES


@pytest.mark.parametrize("version,variant2", CASES)
def test_uncompressed(version, variant2):
    pf = parse_prefetch(pb.build_prefetch(version, variant2))
    check(pf, version)
    assert not pf.compressed


@pytest.mark.parametrize("with_crc", [False, True])
def test_mam_compressed_v30(with_crc):
    data = pb.mam_wrap(pb.build_prefetch(30), with_crc)
    pf = parse_prefetch(data)
    check(pf, 30)
    assert pf.compressed and pf.to_dict()["compressed"]


def test_mam_unsupported_format():
    data = bytearray(pb.mam_wrap(pb.build_prefetch(30)))
    data[3] = 0x03  # plain LZXPRESS, not implemented
    with pytest.raises(ParseError, match="compressed, unsupported"):
        parse_prefetch(bytes(data))


def test_unknown_version():
    data = bytearray(pb.build_prefetch(26))
    data[0] = 99
    with pytest.raises(ParseError, match="version"):
        parse_prefetch(bytes(data))


def test_truncated():
    with pytest.raises(ParseError):
        parse_prefetch(pb.build_prefetch(26)[:300])
