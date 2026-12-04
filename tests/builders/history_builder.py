"""Build Chromium and Firefox history databases with known visits."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

from .common import EPOCH_1601, dt

EPOCH_1970 = dt(1970, 1, 1)

# (url, title, visit time, chromium transition / firefox visit type)
VISITS = [
    ("https://example.com/", "Example Domain", dt(2026, 2, 28, 10, 0, 0), 1),
    ("https://example.com/docs?page=2", "Docs \u2603", dt(2026, 2, 28, 10, 5, 30), 0),
    ("https://www.example.org/search?q=prefetch", None, dt(2026, 3, 1, 21, 0, 0), 0),
    ("https://example.com/", "Example Domain", dt(2026, 3, 1, 21, 30, 0), 1),
]


def _micros(value, epoch) -> int:
    d = value - epoch
    return (d.days * 86400 + d.seconds) * 1_000_000 + d.microseconds


def _urls():
    ids: dict[str, int] = {}
    for url, *_ in VISITS:
        ids.setdefault(url, len(ids) + 1)
    return ids


def build_chromium(path: Path) -> Path:
    ids = _urls()
    with closing(sqlite3.connect(path)) as c:
        c.executescript("""
            CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR,
              visit_count INTEGER DEFAULT 0 NOT NULL, typed_count INTEGER DEFAULT 0 NOT NULL,
              last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL);
            CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL,
              from_visit INTEGER, transition INTEGER DEFAULT 0 NOT NULL, segment_id INTEGER,
              visit_duration INTEGER DEFAULT 0 NOT NULL);
        """)
        for url, i in ids.items():
            mine = [v for v in VISITS if v[0] == url]
            c.execute("INSERT INTO urls VALUES (?,?,?,?,?,?,0)",
                      (i, url, mine[-1][1], len(mine), sum(v[3] == 1 for v in mine),
                       _micros(mine[-1][2], EPOCH_1601)))
        for n, (url, _, when, tr) in enumerate(VISITS, 1):
            c.execute("INSERT INTO visits VALUES (?,?,?,0,?,0,0)",
                      (n, ids[url], _micros(when, EPOCH_1601), 0x30000000 | tr))
        c.commit()
    return path


def build_firefox(path: Path) -> Path:
    ids = _urls()
    with closing(sqlite3.connect(path)) as c:
        c.executescript("""
            CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
              rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0,
              typed INTEGER DEFAULT 0, frecency INTEGER DEFAULT -1, last_visit_date INTEGER,
              guid TEXT);
            CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, from_visit INTEGER,
              place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER);
        """)
        for url, i in ids.items():
            mine = [v for v in VISITS if v[0] == url]
            c.execute("INSERT INTO moz_places VALUES (?,?,?,'',?,0,0,100,?,?)",
                      (i, url, mine[-1][1], len(mine), _micros(mine[-1][2], EPOCH_1970),
                       f"guid{i:08d}"))
        for n, (url, _, when, tr) in enumerate(VISITS, 1):
            c.execute("INSERT INTO moz_historyvisits VALUES (?,0,?,?,?,0)",
                      (n, ids[url], _micros(when, EPOCH_1970), 2 if tr == 1 else 1))
        c.commit()
    return path
