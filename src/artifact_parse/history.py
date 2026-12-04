"""Chromium and Firefox browser history (SQLite) readers.

Databases are opened read-only through a SQLite URI, so the evidence file is never written.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .binary import iso, prtime, webkit_time
from .errors import ParseError

CHROME_SQL = """
SELECT v.visit_time, u.url, u.title, u.visit_count, u.typed_count, v.transition
FROM visits v JOIN urls u ON u.id = v.url ORDER BY v.visit_time
"""
FIREFOX_SQL = """
SELECT v.visit_date, p.url, p.title, p.visit_count, v.visit_type
FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date
"""
CHROME_TRANSITIONS = {0: "link", 1: "typed", 2: "auto_bookmark", 3: "auto_subframe",
                      4: "manual_subframe", 5: "generated", 6: "auto_toplevel",
                      7: "form_submit", 8: "reload", 9: "keyword", 10: "keyword_generated"}
FIREFOX_TYPES = {1: "link", 2: "typed", 3: "bookmark", 4: "embed", 5: "redirect_permanent",
                 6: "redirect_temporary", 7: "download", 8: "framed_link", 9: "reload"}


@dataclass
class Visit:
    time: Any
    url: str
    title: str | None
    visit_count: int
    transition: str

    def to_dict(self) -> dict:
        return {"time": iso(self.time), "url": self.url, "title": self.title,
                "visit_count": self.visit_count, "transition": self.transition}


@dataclass
class History:
    browser: str
    visits: list[Visit]

    def to_dict(self) -> dict:
        return {"format": "history", "browser": self.browser, "visit_count": len(self.visits),
                "visits": [v.to_dict() for v in self.visits]}


def _read(conn: sqlite3.Connection) -> History:
    try:
        conn.execute("PRAGMA query_only = 1")
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if {"urls", "visits"} <= tables:
            rows = conn.execute(CHROME_SQL).fetchall()
            return History("chromium", [
                Visit(webkit_time(t), str(url), title, int(vc or 0),
                      CHROME_TRANSITIONS.get(int(tr or 0) & 0xFF, str(tr)))
                for t, url, title, vc, _typed, tr in rows])
        if {"moz_places", "moz_historyvisits"} <= tables:
            rows = conn.execute(FIREFOX_SQL).fetchall()
            return History("firefox", [
                Visit(prtime(t), str(url), title, int(vc or 0),
                      FIREFOX_TYPES.get(int(vt or 0), str(vt)))
                for t, url, title, vc, vt in rows])
    except (sqlite3.Error, TypeError, ValueError, OverflowError) as e:
        raise ParseError(f"history database unreadable: {e}") from e
    finally:
        conn.close()
    raise ParseError("no Chromium (urls/visits) or Firefox (moz_places) tables")


def parse_history_file(path: str | Path) -> History:
    """Open a history database read-only via a file: URI."""
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True)
    except sqlite3.Error as e:
        raise ParseError(f"cannot open {path}: {e}") from e
    return _read(conn)


def parse_history(data: bytes) -> History:
    """Parse a history database held in memory (bytes)."""
    if data[:16] != b"SQLite format 3\x00":
        raise ParseError("not a SQLite database")
    conn = sqlite3.connect(":memory:")
    try:
        conn.deserialize(data)
    except (sqlite3.Error, OverflowError) as e:
        conn.close()
        raise ParseError(f"cannot load database: {e}") from e
    return _read(conn)
