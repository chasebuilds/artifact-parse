"""Command line: artifact-parse regf|prefetch|lnk|history|timeline <paths>."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .errors import ParseError
from .history import parse_history_file
from .html_report import write_html
from .lnk import parse_lnk
from .prefetch import parse_prefetch
from .regf import parse_regf
from .timeline import COLUMNS, build, write_csv, write_jsonl

PARSERS = {
    "regf": lambda p: parse_regf(p.read_bytes()),
    "prefetch": lambda p: parse_prefetch(p.read_bytes()),
    "lnk": lambda p: parse_lnk(p.read_bytes()),
    "history": parse_history_file,
}


def _text(d: dict) -> str:
    fmt = d["format"]
    if fmt == "regf":
        lines = [f"regf {d['version']}  dirty={d['dirty']}  checksum_ok={d['checksum_ok']}  "
                 f"keys={d['key_count']}  hbins={d['hbin_count']}"]
        lines += [f"  ! {w}" for w in d["warnings"]]
        for k in d["keys"]:
            lines.append(f"{k['last_written'] or '-':28} {k['path']}")
            lines += [f"{'':31}{v['name']} [{v['type']}] = {v['data']!r:.80}" for v in k["values"]]
        return "\n".join(lines)
    if fmt == "prefetch":
        lines = [f"{d['executable']} (v{d['version']}, hash {d['hash']}, "
                 f"{'MAM compressed' if d['compressed'] else 'uncompressed'})",
                 f"run count: {d['run_count']}"]
        lines += [f"  last run: {t}" for t in d["last_run_times"]]
        for v in d["volumes"]:
            lines.append(f"volume {v['device_path']} serial {v['serial']} created {v['created']}")
            lines += [f"  dir {x}" for x in v["directories"]]
        lines += [f"  file {f}" for f in d["filenames"]]
        return "\n".join(lines)
    if fmt == "lnk":
        lines = [f"target: {d['target_path']}", f"created:  {d['target_created']}",
                 f"modified: {d['target_modified']}", f"accessed: {d['target_accessed']}",
                 f"size: {d['file_size']}  flags: {', '.join(d['flags'])}"]
        lines += [f"{k}: {v}" for k, v in d["strings"].items()]
        lines += [f"extra: {json.dumps(x)}" for x in d["extra_data"]]
        return "\n".join(lines)
    lines = [f"{d['browser']} history, {d['visit_count']} visits"]
    lines += [f"{v['time']}  {v['url']}  {v['title'] or ''}" for v in d["visits"]]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="artifact-parse", description=__doc__)
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in PARSERS:
        sp = sub.add_parser(name, help=f"parse {name} files")
        sp.add_argument("paths", nargs="+", type=Path)
        sp.add_argument("--json", action="store_true", help="emit JSON")
    tl = sub.add_parser("timeline", help="merge all artifacts into one timeline")
    tl.add_argument("paths", nargs="+", type=Path)
    tl.add_argument("-o", "--out", type=Path, default=Path("timeline_out"),
                    help="output directory for timeline.csv/.jsonl/.html")
    tl.add_argument("--json", action="store_true", help="also print events as JSON")
    args = ap.parse_args(argv)

    if args.cmd == "timeline":
        files = [f for p in args.paths for f in (sorted(p.rglob("*")) if p.is_dir() else [p])
                 if f.is_file()]
        events, errors = build(files)
        args.out.mkdir(parents=True, exist_ok=True)
        write_csv(events, args.out / "timeline.csv")
        write_jsonl(events, args.out / "timeline.jsonl")
        write_html(events, errors, args.out / "timeline.html")
        if args.json:
            print(json.dumps({"columns": COLUMNS, "events": [e.__dict__ for e in events],
                              "errors": errors}, indent=2))
        else:
            print(f"{len(events)} events from {len(files)} files -> {args.out}")
            for e in errors:
                print(f"skipped {e}", file=sys.stderr)
        return 0

    status = 0
    results = []
    for p in args.paths:
        try:
            results.append({"path": p.name, **PARSERS[args.cmd](p).to_dict()})
        except (ParseError, OSError) as e:
            status = 1
            results.append({"path": p.name, "error": str(e)})
    if args.json:
        print(json.dumps(results if len(results) > 1 else results[0], indent=2, default=str))
    else:
        for r in results:
            print(f"== {r['path']}")
            print(f"error: {r['error']}" if "error" in r else _text(r))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
