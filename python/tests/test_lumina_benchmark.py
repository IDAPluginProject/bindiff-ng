"""Scoring uses the whole donor database and disjoint truth outcomes."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/scripts"))
from lumina_benchmark import score, stage_exports


def test_unlabelled_donor_makes_key_ambiguous():
    truth = {1: 11, 2: 22, 3: 33, 4: 44, 5: 55, 6: 66}
    left = {1: "a", 2: "b", 3: "c", 4: "d", 5: "e", 6: None}
    right = {11: "a", 22: "b", 33: "c", 44: "z", 77: "b", 88: "d"}
    report = score(truth, {1: 11, 2: 22, 3: 44}, left, right)
    assert report["key_correct"] == 2
    assert report["ambiguous"] == 1
    assert report["key_wrong"] == 1
    assert report["key_wrong_on_available"] == 1
    assert report["absent"] == 1
    assert report["no_query_key"] == 1
    assert report["correct_union"] == 3
    assert report["both_correct"] == 1
    assert report["structural_wrong"] == 1
    assert report["key_only"] == 1
    assert report["same_key"] == 3


def test_absent_maps_are_not_zero_coverage():
    assert score({1: 2}, {1: 2}, None, None) == dict(
        truth=1, structural_correct=1, structural_wrong=0
    )


def test_supplement_requires_two_unused_addresses_and_bilateral_uniqueness():
    truth = {1: 11, 2: 22, 3: 33, 4: 44, 5: 55}
    left = {1: "a", 2: "b", 3: "c", 4: "d", 5: "e", 6: "e", 7: "f"}
    right = {11: "a", 22: "b", 33: "c", 77: "d", 55: "e", 99: "f"}
    row = score(truth, {1: 66, 9: 22}, left, right)
    assert row["safe_correct"] == 1
    assert row["safe_wrong"] == 1
    assert row["safe_unlabelled"] == 1
    assert row["key_wrong_on_available"] == 0
    assert row["both_keys_available"] == 4
    assert row["unique_both"] == 3


def test_same_basename_exports_remain_distinct(tmp_path):
    inputs = []
    for version in ("old", "new"):
        path = tmp_path / version / "lib.BinExport"
        path.parent.mkdir()
        path.write_text(version)
        inputs.append(path)
    primary, secondary = stage_exports(tmp_path, *inputs)
    assert primary.read_text() == "old"
    assert secondary.read_text() == "new"


def test_benchmark_matches_inspector_fingerprints():
    from bindiff.lumina import fingerprint
    from ida_plugin.paired_graph import load_graph
    from lumina_shapes import shapes

    fixture = Path(__file__).resolve().parents[2] / "fixtures/insider/insider_gcc.BinExport"
    result = shapes(fixture)
    assert result
    for entry, expected in result.items():
        assert fingerprint(load_graph(fixture, entry)) == expected
