import importlib.util
import json
from pathlib import Path
import sqlite3

import pytest

script = Path(__file__).resolve().parents[2] / "tools/scripts/calibrate_matches.py"
spec = importlib.util.spec_from_file_location("calibrate_matches", script)
cal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cal)


def sample(path):
    db, ref, meta = [path / f for f in ("sample.BinDiff", "reference.csv", "reference.json")]
    with sqlite3.connect(db) as c:
        c.executescript("""
            CREATE TABLE file(id,hash);
            CREATE TABLE functionalgorithm(id,name);
            INSERT INTO functionalgorithm VALUES(1,'function: call graph neighbour assignment');
            CREATE TABLE function(address1,address2,name1,name2,confidence,algorithm);
            INSERT INTO function VALUES(1,2,NULL,NULL,1.0,1),(3,8,NULL,NULL,.92,1),
              (5,10,NULL,NULL,.91,1),(11,12,NULL,NULL,.4,1);
            CREATE TABLE match_ambiguity(address1,address2,eligible_other_left,eligible_other_right);
            INSERT INTO match_ambiguity VALUES(1,2,0,0),(3,8,0,4);
        """)
        c.executemany("INSERT INTO file VALUES(?,?)", [(1, "a"*64), (2, "b"*64)])
    ref.write_text("address1,address2\n1,2\n3,4\n5,6\n7,8\n")
    meta.write_text(json.dumps(dict(primary=dict(sha256="a"*64),
                                    secondary=dict(sha256="b"*64), reference_pairs=4)))
    return db, ref, meta


def test_coverage(tmp_path):
    _, rows = cal.load(*sample(tmp_path))
    assert [row[1] for row in rows] == ["none", "contested", "unknown", "unknown"]
    results = cal.evaluate({"a": rows, "b": rows[:1]})
    a = results["inclusive"]["projects"]["a"]
    assert (a["predictions"], a["unknown"], a["scored"], a["high_conflicts"]) == (4, 1, 3, 2)
    assert results["strict"]["projects"]["a"]["scored"] == 2
    assert results["strict"]["macro"]["raw"] == pytest.approx(.92**2 / 4)


def test_excludes_held_out_project():
    train = [(.99, "none", "agree")]
    held = [(.99, "none", "conflict_both")] * 30
    result = cal.evaluate({"a": held, "b": train})["strict"]["projects"]["a"]
    rate = (1 + 20 * .95) / 21
    assert result["brier"]["decile"] == pytest.approx(rate**2)
    assert result["brier"]["competition"] == pytest.approx(((1+20*rate)/21)**2)


@pytest.mark.parametrize("sql", [
    "UPDATE file SET hash='bad'",
    "UPDATE function SET name1='leaked'",
    "UPDATE functionalgorithm SET name='function: name hash matching'",
    "UPDATE function SET confidence=1.1",
])
def test_invalid_results(tmp_path, sql):
    db, ref, meta = sample(tmp_path)
    with sqlite3.connect(db) as c:
        c.execute(sql)
    with pytest.raises(ValueError):
        cal.load(db, ref, meta)


def test_refuses_reuse_and_ambiguous_truth(tmp_path):
    db, ref, meta = sample(tmp_path)
    with pytest.raises(ValueError, match="reuse"):
        cal.collect([("a", db, ref, meta), ("b", db, ref, meta)])
    ref.write_text("address1,address2\n1,2\n3,2\n5,6\n7,8\n")
    with pytest.raises(ValueError, match="reference"):
        cal.load(db, ref, meta)


def test_balanced_fold_equalizes_projects_without_held_out_labels():
    projects = {"large": [(.99, "none", "agree")] * 9,
                "small": [(.99, "none", "conflict_both"), (.99, "none", "unknown")],
                "held": [(.99, "none", "conflict_both")] * 200}
    for result in cal.evaluate(projects).values():
        scores = result["projects"]["held"]["brier"]
        rate = (5 + 20 * .95) / 30
        assert scores["balanced_competition"] == pytest.approx(((5 + 20 * rate) / 30)**2)
        assert scores["competition"] > scores["balanced_competition"]


def test_detects_reference_substitution(tmp_path):
    import hashlib
    db, ref, meta = sample(tmp_path)
    data = json.loads(meta.read_text())
    data["reference_sha256"] = hashlib.sha256(ref.read_bytes()).hexdigest()
    meta.write_text(json.dumps(data))
    cal.load(db, ref, meta)
    ref.write_text(ref.read_text().replace("1,2", "1,9"))
    with pytest.raises(ValueError, match="reference hash"):
        cal.load(db, ref, meta)
