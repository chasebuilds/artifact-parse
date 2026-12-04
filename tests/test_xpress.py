import random

import pytest

from artifact_parse import ParseError
from artifact_parse.xpress import decompress
from builders.xpress_encoder import compress


@pytest.mark.parametrize("data", [
    b"a",
    b"abcabcabcabcabcabcabc" * 3,
    bytes(range(256)) * 4,
    b"x" * 5000,  # long overlapping matches: 1-byte and 2-byte extra length encodings
    b"The quick brown fox jumps over the lazy dog. " * 200,
])
def test_round_trip(data):
    assert decompress(compress(data), len(data)) == data


def test_multi_block_round_trip():
    rng = random.Random(7)
    words = [b"alpha", b"beta", b"gamma", b"delta", bytes([rng.randrange(256)])]
    data = b"".join(rng.choice(words) for _ in range(40000))
    assert len(data) > 65536 * 2
    assert decompress(compress(data), len(data)) == data


def test_truncated_stream():
    data = b"hello world, " * 50
    with pytest.raises(ParseError):
        decompress(compress(data)[:100], len(data))


def test_size_cap():
    with pytest.raises(ParseError):
        decompress(b"", 1 << 30)
