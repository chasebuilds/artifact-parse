import pytest

from artifact_parse import ParseError
from artifact_parse.binary import iso as iso_out
from artifact_parse.history import parse_history, parse_history_file
from builders.common import iso
from builders.history_builder import VISITS, build_chromium, build_firefox


@pytest.mark.parametrize("builder,browser", [(build_chromium, "chromium"),
                                             (build_firefox, "firefox")])
def test_history(tmp_path, builder, browser):
    db = builder(tmp_path / "History")
    before = db.read_bytes()
    for hist in (parse_history_file(db), parse_history(before)):
        assert hist.browser == browser
        got = [(v.url, v.title, iso_out(v.time)) for v in hist.visits]
        assert got == [(u, t, iso(w)) for u, t, w, _ in VISITS]
        assert hist.visits[0].transition == "typed"
        assert hist.visits[1].transition == "link"
    assert db.read_bytes() == before  # opened read-only, nothing written


def test_not_history(tmp_path):
    import sqlite3
    from contextlib import closing
    p = tmp_path / "other.db"
    with closing(sqlite3.connect(p)) as c:
        c.execute("CREATE TABLE t(x)")
        c.commit()
    with pytest.raises(ParseError, match="no Chromium"):
        parse_history_file(p)
    with pytest.raises(ParseError):
        parse_history(b"not sqlite")
