"""Regression cases for comparing name-bearing libclang results."""

import csv
import hashlib
import sqlite3
import importlib.util
from pathlib import Path

import pytest

script = Path(__file__).resolve().parents[2] / "tools/scripts/clang_truth.py"
spec = importlib.util.spec_from_file_location("clang_truth", script)
truth = importlib.util.module_from_spec(spec)
spec.loader.exec_module(truth)


def test_symbol_truth_requires_unique_names_and_addresses():
    a = truth.Symbols(["0010 t _a", "0020 T _b", "0030 t _dup", "0040 t _dup",
                       "0050 t _x", "0050 t _y", "0060 t _gone", "0070 D _data",
                       "0080 t _OUTLINED_FUNCTION_1", "0090 t _z", " U _extern"])
    b = truth.Symbols(["0110 T _a", "0120 t _b", "0130 t _dup", "0150 t _x",
                       "0160 t _new", "0180 t _OUTLINED_FUNCTION_1",
                       "0190 t _z", "0190 t _also_z"])
    oracle = truth.Oracle(a, b)
    assert oracle.forward == {0x10: 0x110, 0x20: 0x120}
    assert oracle.label(0x10, 0x110) == "agree"
    assert oracle.label(0x10, 0x120) == "conflict_both"
    assert oracle.label(0x10, 0x160) == "conflict_primary"
    assert oracle.label(0x60, 0x120) == "conflict_secondary"
    assert oracle.label(0x30, 0x130) == "duplicate"
    assert oracle.label(0x50, 0x150) == "alias_overlap"
    assert oracle.label(0x90, 0x190) == "alias_overlap"
    assert oracle.label(0x50, 0x160) == "alias"
    assert oracle.label(0x60, 0x160) == "unresolved"
    assert oracle.label(0x70, 0x110) == "missing"
    assert oracle.label(0x80, 0x180) == "generated"


def test_result_comparison_separates_name_step_and_checks_inputs(tmp_path):
    def result(name, rows):
        path = tmp_path / name
        with sqlite3.connect(path) as db:
            db.executescript("""
                CREATE TABLE file (id, hash);
                CREATE TABLE function (address1, address2, algorithm);
                CREATE TABLE functionalgorithm (id, name);
                INSERT INTO functionalgorithm VALUES
                  (1, 'function: name hash matching'), (2, 'function: hash matching');
            """)
            db.executemany("INSERT INTO file VALUES (?,?)", enumerate(hashes, 1))
            db.executemany("INSERT INTO function VALUES (?,?,?)", rows)
        return path

    hashes = tuple(hashlib.sha256(x).hexdigest() for x in [b"left", b"right"])
    old = result("control", [(1, 2, 1), (3, 4, 2)])
    new = result("ready", [(1, 2, 2), (3, 6, 2)])
    with pytest.raises(ValueError, match="hash"):
        truth.matches(old, hashes[::-1])
    oracle = truth.Oracle(truth.Symbols(["1 t a", "3 t b", "5 t c"]),
                          truth.Symbols(["2 t a", "4 t b", "6 t c"]))
    path = tmp_path / "labels.csv"
    counts = truth.compare(oracle, truth.matches(old, hashes),
                           truth.matches(new, hashes), path, {"trial": {(3, 4)}})
    assert counts["control"]["name"] == {"agree": 1}
    assert counts["ready"]["other"] == {"agree": 1, "conflict_both": 1}
    assert counts["lost"]["other"] == {"agree": 1}
    assert counts["gained"]["other"] == {"conflict_both": 1}
    with path.open() as source:
        rows = list(csv.DictReader(source))
    assert [(r["change"], r["label"]) for r in rows] == [
        ("kept", "agree"), ("lost", "agree"), ("gained", "conflict_both")]
    assert [row["present_trial"] for row in rows] == ["False", "True", "False"]
    assert rows[1]["other_secondary"] == "0x6"
    assert rows[1]["other_primary"] == ""
    assert rows[2]["other_secondary"] == "0x4"
    reference = tmp_path / "symbols.truth"
    truth.write_reference(oracle, reference)
    assert reference.read_text().splitlines() == ["1 2", "3 4", "5 6"]
