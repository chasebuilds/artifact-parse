import csv
import json

from artifact_parse.cli import main
from artifact_parse.timeline import COLUMNS


def test_timeline_outputs(artifact_dir, tmp_path, capsys):
    out = tmp_path / "out"
    assert main(["timeline", str(artifact_dir), "-o", str(out)]) == 0
    rows = list(csv.DictReader((out / "timeline.csv").open(encoding="utf-8")))
    assert list(rows[0]) == COLUMNS
    stamps = [r["timestamp_utc"] for r in rows]
    assert stamps == sorted(stamps)
    kinds = {r["artifact"] for r in rows}
    assert kinds == {"regf", "prefetch", "lnk", "history:chromium", "history:firefox"}
    assert sum(r["event_type"] == "executed" for r in rows) == 8
    assert sum(r["event_type"] == "url_visit" for r in rows) == 8
    jl = [json.loads(x) for x in (out / "timeline.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(jl) == len(rows)
    html = (out / "timeline.html").read_text(encoding="utf-8")
    assert "backdrop-filter" in html and "prefers-color-scheme" in html
    assert "<script>alert" not in html
    assert f"{len(rows)} events" in capsys.readouterr().out


def test_timeline_skips_unknown(artifact_dir, tmp_path, capsys):
    (artifact_dir / "junk.bin").write_bytes(b"<script>alert(1)</script>")
    out = tmp_path / "out"
    main(["timeline", str(artifact_dir), "-o", str(out)])
    html = (out / "timeline.html").read_text(encoding="utf-8")
    assert "junk.bin" in html and "<script>alert(1)" not in html
    assert "skipped junk.bin" in capsys.readouterr().err


def test_cli_json_each_parser(artifact_dir, capsys):
    cases = {"regf": "NTUSER.DAT", "prefetch": "NOTEPAD.EXE-1A2B3C4D.pf",
             "lnk": "report.docx.lnk", "history": "History"}
    for cmd, name in cases.items():
        assert main([cmd, str(artifact_dir / name), "--json"]) == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["format"] == cmd and doc["path"] == name


def test_cli_text_and_error(artifact_dir, capsys):
    assert main(["prefetch", str(artifact_dir / "NOTEPAD.EXE-1A2B3C4D.pf")]) == 0
    assert "run count: 17" in capsys.readouterr().out
    assert main(["lnk", str(artifact_dir / "NTUSER.DAT")]) == 1
    assert "error:" in capsys.readouterr().out
