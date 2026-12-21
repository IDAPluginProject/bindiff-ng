import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/scripts"))
from lumina_audit import disagreements


def test_disjoint_causes_include_unlabelled_key_holders_and_occupied_donors():
    left = dict(enumerate("abcdefghab"))
    right = dict(enumerate("abcdefgg", 10))
    truth = {i: i + 100 for i in range(9)}
    truth[4] = 14
    matches = {5: 15, 30: 11, 31: 12, 8: 18}
    assert list(disagreements(truth, matches, left, right)) == [
        (0, 10, "duplicate_only", 2),
        (1, 11, "both", 2),
        (2, 12, "occupied_only", 1),
        (3, 13, "survives", 1),
    ]
