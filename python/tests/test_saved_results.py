"""Opening saved comparisons and removing a selection, without an IDB."""

import sqlite3
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from ida_plugin import controller
from ida_plugin.session import DiffSession


@pytest.fixture
def result(tmp_path):
    path = tmp_path / "saved.BinDiff"
    source = Path(__file__).resolve().parents[2] / "fixtures/insider/insider_gcc_vs_insider_lcc.BinDiff"
    path.write_bytes(source.read_bytes())
    return str(path)


@pytest.mark.parametrize("size", [16, 32])
def test_primary_uses_recorded_digest_algorithm(result, size):
    digest = bytes(range(size))
    with sqlite3.connect(result) as db:
        db.execute("UPDATE file SET hash=? WHERE id=1", (digest.hex().upper(),))
    hashes = {16: bytes(16), 32: bytes(32), size: digest}
    assert not controller.primary_warning(result, hashes)
    assert "different" in controller.primary_warning(result, {size: bytes([1]) * size})
    assert "verify" in controller.primary_warning(result, {})


def test_legacy_hash_requires_confirmation(result):
    assert "verify" in controller.primary_warning(result, {32: bytes(32)})


@pytest.mark.requires_extension
def test_unmatch_selection_save_reopen(bindiff_module, insider_pair, tmp_path):
    result = str(tmp_path / "comparison.BinDiff")
    primary, secondary = insider_pair
    assert bindiff_module.diff(str(primary), str(secondary), result) == 0
    session = DiffSession(controller.BinDiffController())
    session.open_result(result)

    def pairs():
        return {m.id: (m.address_primary, m.address_secondary)
                for m in session.controller.database}

    original = pairs()
    selected = sorted(original)[:3]
    session.set_selection(selected)
    assert session.unmatch(selected) == 3
    assert not session.selected_ids
    session.save()
    session.close_result()
    session.open_result(result)
    assert pairs() == {i: pair for i, pair in original.items() if i not in selected}
    session.close_result()


@pytest.mark.parametrize("mode", ["missing", "empty", "failed", "success"])
@pytest.mark.parametrize("existing", [False, True])
def test_export_requires_fresh_output(mode, existing, tmp_path, monkeypatch):
    from bindiff import headless

    source = tmp_path / "app.exe"
    source.write_bytes(b"input")
    target = tmp_path / "app.BinExport"
    if existing:
        target.write_bytes(b"original")
    closed = []
    monkeypatch.setitem(sys.modules, "idapro", SimpleNamespace(
        open_database=lambda *_: 0, close_database=closed.append))
    monkeypatch.setattr(headless, "_write_types_beside", lambda _: 0)

    def write(path):
        if mode != "missing":
            Path(path).write_bytes(b"" if mode == "empty" else b"new")
        if mode == "failed":
            raise RuntimeError("plugin failed")

    outcome = headless.export(str(source), str(target), exporter=write)
    assert closed == [False]
    assert outcome.ok == (mode == "success")
    if not outcome.ok:
        assert str(target) in outcome.message
    if outcome.ok or existing:
        assert target.read_bytes() == (b"new" if outcome.ok else b"original")
    else:
        assert not target.exists()


def test_reversed_metadata_and_legacy_names(result):
    from bindiff.database import BinDiffDatabase

    digest = bytes(range(32))
    with sqlite3.connect(result) as db:
        db.execute("UPDATE file SET hash=? WHERE id=2", (digest.hex(),))
        db.execute("UPDATE metadata SET file1=2,file2=1")
    assert not controller.primary_warning(result, {32: digest})
    with BinDiffDatabase.open(result) as db:
        assert [f.id for f in db.files()] == [2, 1]
        first = next(iter(db))
        assert first.name_primary == first.name_secondary == ""
        assert db.find_match(primary=first.address_primary) == first


def test_invalid_replacement_keeps_session(result, tmp_path):
    model = controller.BinDiffController()
    model.open_database(result)
    broken = tmp_path / "broken.BinDiff"
    broken.write_bytes(b"broken")
    with pytest.raises(sqlite3.DatabaseError):
        model.open_database(str(broken))
    assert model.database.num_matches() > 0
    model.close()


def test_secondary_input_and_export_order(result, tmp_path):
    from bindiff.binexport import find_binexports_for

    digest = bytes(range(32))
    primary = tmp_path / "first.BinExport"
    secondary = tmp_path / "second.BinExport"
    primary.touch()
    secondary.touch()
    with sqlite3.connect(result) as db:
        db.execute("UPDATE file SET filename=?, hash=? WHERE id=1",
                   (secondary.name, digest.hex()))
        db.execute("UPDATE file SET filename=?, hash=? WHERE id=2",
                   (primary.name, bytes([1] * 32).hex()))
        db.execute("UPDATE metadata SET file1=2,file2=1")
    assert "secondary input" in controller.primary_warning(result, {32: digest})
    assert find_binexports_for(result) == (str(primary), str(secondary))


@pytest.mark.parametrize("recorded", ["ab" * 32, "ab" * 16, "cd" * 32, ""])
def test_snapshot_checks_primary_before_pipeline(tmp_path, monkeypatch, recorded):
    from bindiff import headless, binexport

    snapshot = tmp_path / "snapshot.BinExport"
    snapshot.write_bytes(b"fixture")
    monkeypatch.setattr(binexport, "read_metadata", lambda path: {"executable_id": recorded})
    ran = []

    def pipeline(*args, **kwargs):
        ran.append(args)
        return headless.StageResult(ok=True, stage="pipeline")

    monkeypatch.setattr(headless, "pipeline", pipeline)
    status = headless.main(["pipeline", str(snapshot), "other", "out.BinDiff",
                            "--primary-sha256", "AB" * 32])
    assert bool(ran) == (recorded == "ab" * 32)
    assert (status == 0) == bool(ran)


@pytest.mark.requires_extension
def test_verified_snapshot_runs_without_exporting(insider_pair, tmp_path):
    from bindiff import headless
    from bindiff.binexport import _load_pb2
    from bindiff.database import BinDiffDatabase

    primary, secondary = insider_pair
    proto = _load_pb2().BinExport2()
    proto.ParseFromString(Path(primary).read_bytes())
    # Old fixture embeds MD5, model a modern SHA-256-bearing snapshot.
    proto.meta_information.executable_id = "ab" * 32
    snapshot = tmp_path / "saved.BinExport"
    snapshot.write_bytes(proto.SerializeToString())
    output = tmp_path / "saved.BinDiff"
    args = ["pipeline", str(snapshot), str(secondary), str(output), "--primary-sha256"]
    assert headless.main(args + ["cd" * 32]) != 0
    assert not output.exists()
    assert headless.main(args + ["ab" * 32]) == 0
    with BinDiffDatabase.open(str(output)) as db:
        assert db.num_matches() > 0
