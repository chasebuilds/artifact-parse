"""Mutation fuzzing: random byte flips and truncations must only ever raise ParseError."""

import random

import pytest

from artifact_parse import ParseError
from artifact_parse.history import parse_history
from artifact_parse.lnk import parse_lnk
from artifact_parse.prefetch import parse_prefetch
from artifact_parse.regf import parse_regf
from builders import lnk_builder, prefetch_builder
from builders.history_builder import build_chromium
from builders.regf_builder import build_hive

SEED = 20261204
ITERATIONS = 500


def mutate(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    mode = rng.random()
    if mode < 0.6 or len(buf) < 2:
        for _ in range(rng.randint(1, 8)):
            if buf:
                buf[rng.randrange(len(buf))] = rng.randrange(256)
    elif mode < 0.85:
        del buf[rng.randrange(len(buf)) :]
    else:
        buf[rng.randrange(len(buf))] = rng.randrange(256)
        del buf[rng.randrange(len(buf)) :]
    return bytes(buf)


def run(parser, sample: bytes, iterations: int, seed: int) -> dict:
    rng = random.Random(seed)
    stats = {"ok": 0, "parse_error": 0}
    for i in range(iterations):
        case = mutate(rng, sample)
        try:
            parser(case)
            stats["ok"] += 1
        except ParseError:
            stats["parse_error"] += 1
        except Exception as e:  # pragma: no cover - this is the failure we hunt for
            pytest.fail(f"iteration {i}: {type(e).__name__}: {e}")
    return stats


TARGETS = {
    "regf": (parse_regf, build_hive),
    "prefetch_v17": (parse_prefetch, lambda: prefetch_builder.build_prefetch(17)),
    "prefetch_v26": (parse_prefetch, lambda: prefetch_builder.build_prefetch(26)),
    "prefetch_v30_mam": (parse_prefetch,
                         lambda: prefetch_builder.mam_wrap(prefetch_builder.build_prefetch(30))),
    "lnk_local": (parse_lnk, lnk_builder.build_lnk),
    "lnk_network": (parse_lnk, lambda: lnk_builder.build_lnk(network=True)),
}


@pytest.mark.parametrize("name", sorted(TARGETS))
def test_fuzz(name):
    parser, build = TARGETS[name]
    stats = run(parser, build(), ITERATIONS, SEED + sum(map(ord, name)))
    print(f"fuzz {name}: {stats}")
    assert stats["ok"] + stats["parse_error"] == ITERATIONS


def test_fuzz_history(tmp_path):
    sample = build_chromium(tmp_path / "History").read_bytes()
    stats = run(parse_history, sample, 100, SEED)
    print(f"fuzz history: {stats}")
    assert stats["ok"] + stats["parse_error"] == 100
