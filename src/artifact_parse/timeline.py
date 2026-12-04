"""Merge events from every parser into one sorted timeline (CSV, JSONL, HTML)."""

from __future__ import annotations

import csv
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from .binary import iso
from .errors import ParseError
from .history import parse_history_file
from .lnk import parse_lnk
from .prefetch import parse_prefetch
from .regf import parse_regf

COLUMNS = ["timestamp_utc", "source", "artifact", "event_type", "detail"]


@dataclass(frozen=True)
class Event:
    timestamp_utc: str
    source: str
    artifact: str
    event_type: str
    detail: str


def detect(data: bytes) -> str:
    if data[:4] == b"regf":
        return "regf"
    if data[4:8] == b"SCCA" or data[:3] == b"MAM":
        return "prefetch"
    if data[:4] == b"\x4c\x00\x00\x00" and data[4:8] == b"\x01\x14\x02\x00":
        return "lnk"
    if data[:16] == b"SQLite format 3\x00":
        return "history"
    raise ParseError("unrecognised file format")


def _ev(out: list[Event], dt, source: str, artifact: str, kind: str, detail: str) -> None:
    if dt is not None:
        out.append(Event(iso(dt), source, artifact, kind, detail))


def events_for(path: Path) -> list[Event]:
    data = path.read_bytes()
    kind, src, out = detect(data), path.name, []
    if kind == "regf":
        hive = parse_regf(data)
        _ev(out, hive.last_written, src, kind, "hive_written",
            f"hive header written{' (dirty)' if hive.dirty else ''}")
        for k in hive.keys:
            _ev(out, k.last_written, src, kind, "key_last_written",
                f"{k.path} ({len(k.values)} values)")
    elif kind == "prefetch":
        pf = parse_prefetch(data)
        for i, t in enumerate(pf.last_run_times):
            _ev(out, t, src, kind, "executed",
                f"{pf.executable} (run time #{i + 1}, newest first; run count {pf.run_count})")
        for v in pf.volumes:
            _ev(out, v.created, src, kind, "volume_created", f"{v.device_path} serial {v.serial}")
    elif kind == "lnk":
        lnk = parse_lnk(data)
        target = lnk.target_path or "(unknown target)"
        _ev(out, lnk.created, src, kind, "target_created", target)
        _ev(out, lnk.modified, src, kind, "target_modified", target)
        _ev(out, lnk.accessed, src, kind, "target_accessed", target)
    else:
        hist = parse_history_file(path)
        for v in hist.visits:
            title = f" | {v.title}" if v.title else ""
            _ev(out, v.time, src, f"history:{hist.browser}", "url_visit",
                f"{v.url}{title} ({v.transition})")
    return out


def build(paths: list[Path]) -> tuple[list[Event], list[str]]:
    events: list[Event] = []
    errors: list[str] = []
    for p in paths:
        try:
            events.extend(events_for(p))
        except (ParseError, OSError) as e:
            errors.append(f"{p.name}: {e}")
    events.sort(key=lambda e: (e.timestamp_utc, e.source, e.event_type, e.detail))
    return events, errors


def write_csv(events: list[Event], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(asdict(e) for e in events)


def write_jsonl(events: list[Event], path: Path) -> None:
    with path.open("w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(asdict(e), ensure_ascii=False) + "\n")
