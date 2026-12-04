from pathlib import Path

import pytest

from builders import lnk_builder, prefetch_builder
from builders.history_builder import build_chromium, build_firefox
from builders.regf_builder import build_hive


@pytest.fixture
def artifact_dir(tmp_path: Path) -> Path:
    d = tmp_path / "evidence"
    d.mkdir()
    (d / "NTUSER.DAT").write_bytes(build_hive())
    (d / "NOTEPAD.EXE-1A2B3C4D.pf").write_bytes(
        prefetch_builder.mam_wrap(prefetch_builder.build_prefetch(30)))
    (d / "report.docx.lnk").write_bytes(lnk_builder.build_lnk())
    build_chromium(d / "History")
    build_firefox(d / "places.sqlite")
    return d
