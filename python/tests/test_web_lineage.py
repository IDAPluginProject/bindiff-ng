"""Follow adjacent matches in insertion order, even for reversed selections."""
import os
from pathlib import Path
from shutil import copyfile

import pytest

from bindiff.database import BinDiffDatabase
from bindiff.matching import preset_config
from bindiff.server import BinDiffService
from bindiff.web_lineage import lineage_request
from bindiff.web_workspaces import workspaces

pytestmark = pytest.mark.requires_extension


@pytest.fixture
def history(tmp_path):
    service = BinDiffService(tmp_path)
    fixture = Path(__file__).resolve().parents[2] / "fixtures" / "insider"
    gcc, lcc = ((fixture / f"insider_{c}.BinExport").read_bytes() for c in ("gcc", "lcc"))
    # Unknown protobuf field gives identical functions distinct export IDs.
    ids = [service.upload(data) for data in (gcc, lcc, gcc + b"\xf8\x7f\x01", lcc + b"\xf8\x7f\x01")]
    workspaces(service, dict(action="create", name="Builds"))
    for label, export in zip(("one", "two", "three", "four"), ids):
        workspaces(service, dict(action="add", name="Builds", label=label, id=export))
    options = preset_config("Default")
    selected = service.diff(ids[1], ids[0], options=options)
    with BinDiffDatabase.open(selected.database) as db:
        row = next(m for m in db.matches() if m.name_primary == "_xor")
    return service, ids, dict(primary=ids[1], secondary=ids[0], workspace="Builds",
                              match=row.id, config_id=selected.config_id, options=options)


def test_adjacent_profile_and_gap(history, monkeypatch):
    service, ids, body = history
    path = service.database_for(ids[1], ids[2], body["config_id"])
    assert not path.exists()
    rows = lineage_request(service, body)["versions"]
    assert [r["label"] for r in rows] == ["one", "two", "three", "four"]
    assert rows[1]["name"] == rows[3]["name"] == "_xor"
    assert rows[0]["address"] == rows[2]["address"]
    assert path.exists() and not service.database_for(ids[1], ids[2]).exists()
    if os.environ.get("SUPERLITE_REAL") == "1":
        from bindiff.web_review import review_request
        review_request(service, dict(body, secondary=ids[2], action="remove",
                                     match=rows[2]["match"], revision=0))
    else:
        reviewed = path.with_suffix(".edited")
        copyfile(path, reviewed)
        with BinDiffDatabase.open(str(reviewed), read_only=False) as db:
            db.delete_matches([rows[2]["match"]])
            db.commit()
        monkeypatch.setattr("bindiff.web_review.reviewed_path", lambda p: reviewed if p == path else p)
    rows = lineage_request(service, body)["versions"]
    assert [r["status"] for r in rows] == ["matched", "anchor", "gap", "unknown"]
    assert "address" not in rows[-1]


def test_invalid_trace(history):
    service, _, body = history
    for invalid in (dict(workspace="missing"), dict(match=True), dict(match=10**50),
                    dict(options=None), dict(match=999999)):
        with pytest.raises(ValueError):
            lineage_request(service, dict(body, **invalid))
