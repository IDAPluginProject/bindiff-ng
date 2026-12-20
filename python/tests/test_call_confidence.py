import importlib.util
from pathlib import Path
import sqlite3

import pytest

script = Path(__file__).resolve().parents[2] / "tools/scripts/call_confidence.py"
spec = importlib.util.spec_from_file_location("call_confidence", script)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def test_unknown_pairs_are_excluded_and_trace_must_match():
    db = sqlite3.connect(":memory:")
    db.executescript("""
        CREATE TABLE function(address1, address2, confidence, algorithm);
        CREATE TABLE functionalgorithm(id, name);
        INSERT INTO functionalgorithm VALUES (1, 'function: call graph neighbour assignment');
        INSERT INTO function VALUES (1, 2, .95, 1), (3, 6, .95, 1), (7, 8, .95, 1);
    """)
    rows = [dict(primary=a, secondary=b, confidence=.95, as_exact=.5,
                 as_topology=.4, via="topology", blocks=1, left=2, right=1)
            for a, b in [(1, 2), (3, 6), (7, 8)]]
    pairs = [(1, 2), (3, 4), (5, 6)]
    groups = audit.audit(db, rows, pairs)
    result = groups["forwarded"]
    assert groups["forwarded_candidates_2_4"] == result
    assert result["counts"] == {"agree": 1, "conflict_both": 1, "unknown": 1}
    assert result["precision"] == .5
    assert result["confidence"]["high_wrong"] == 1
    assert result["as_exact"]["brier"] == .25
    with pytest.raises(ValueError, match="Missing"):
        audit.audit(db, rows[:-1], pairs)
    with pytest.raises(ValueError, match="differs"):
        audit.audit(db, rows * 2, pairs)
    with pytest.raises(ValueError, match="one-to-one"):
        audit.audit(db, rows, pairs + [(7, 2)])
    db.close()


def test_mask_preserves_vertices_and_original(tmp_path):
    from bindiff._pb.binexport2_pb2 import BinExport2

    spec = importlib.util.spec_from_file_location("mask", script.with_name("mask_export_names.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    export = BinExport2()
    export.call_graph.vertex.add(address=4096, mangled_name="_name", demangled_name="name")
    source, target = tmp_path / "source", tmp_path / "target"
    source.write_bytes(export.SerializeToString())
    module.mask(source, target)
    vertex = BinExport2.FromString(target.read_bytes()).call_graph.vertex[0]
    assert vertex.address == 4096
    assert not vertex.HasField("mangled_name") and not vertex.HasField("demangled_name")
    assert export.SerializeToString() == source.read_bytes()
    with pytest.raises(FileExistsError):
        module.mask(source, target)


def test_bucket_transfer_uses_frozen_training_rates_and_scored_counts():
    training = {"forwarded": {"precision": .5},
                "forwarded_candidates_2_4": {"precision": .75},
                "forwarded_candidates_32_plus": {"precision": .25}}
    held_out = {
        "forwarded_candidates_2_4": {"scored": 2, "counts": {"agree": 2, "unknown": 7}},
        "forwarded_candidates_32_plus": {"scored": 1, "counts": {"conflict_both": 1}},
    }
    assert audit.evaluate_buckets(held_out, training) == {
        "scored": 3, "flat_brier": .25, "bucket_brier": .0625}
    with pytest.raises(ValueError, match="No scored"):
        audit.evaluate_buckets({}, training)


def test_unlabeled_ambiguity_cli_preserves_confidence(tmp_path):
    import csv
    import subprocess
    import sys

    database = tmp_path / "test.BinDiff"
    trace = tmp_path / "trace.csv"
    report = tmp_path / "report.csv"
    db = sqlite3.connect(database)
    db.executescript("""
        CREATE TABLE function(address1, address2, confidence, algorithm);
        CREATE TABLE functionalgorithm(id, name);
        INSERT INTO functionalgorithm VALUES (1, 'function: call graph neighbour assignment');
        INSERT INTO function VALUES (-1, 2, .95, 1), (3, 6, .95, 1);
    """)
    db.close()
    header = "primary,secondary,confidence,via,left,right,blocks\n"
    direct = "18446744073709551615,2,0.95,direct,3,2,4\n"
    tie = "3,6,0.95,exact+topology,12,1,23\n"
    command = [sys.executable, str(script), str(database), str(trace), "--ambiguity", str(report)]
    trace.write_text(header + direct)
    assert subprocess.run(command).returncode != 0
    assert not report.exists()
    trace.write_text(header + direct + tie)
    subprocess.run(command, check=True)
    with report.open(newline="") as source:
        first, second = csv.DictReader(source)
    assert first["primary"] == "0xffffffffffffffff"
    assert first["confidence"] == second["confidence"] == "0.95"
    assert first["positional_tie"] == "0"
    assert second["positional_tie"] == "1"
    assert second["via"] == "exact+topology"
    assert (second["other_left"], second["other_right"]) == ("11", "0")
    assert subprocess.run(command).returncode != 0
    assert first["eligible_other_left"] == second["eligible_other_right"] == "unknown"
    report.unlink()
    header = header.rstrip() + ",eligible_other_left,eligible_other_right\n"
    direct = direct.rstrip() + ",0,1\n"
    tie = tie.rstrip() + ",3,0\n"
    trace.write_text(header + direct + tie)
    subprocess.run(command, check=True)
    with report.open(newline="") as source:
        first, second = csv.DictReader(source)
    assert (first["eligible_other_left"], first["eligible_other_right"]) == ("0", "1")
    assert (second["eligible_other_left"], second["eligible_other_right"]) == ("3", "0")
    report.unlink()
    trace.write_text(header + direct + tie.replace(",3,0\n", ",12,0\n"))
    assert subprocess.run(command).returncode != 0
    assert not report.exists()
