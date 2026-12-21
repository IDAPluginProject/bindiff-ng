"""Exercise the bulk importer without loading the IDA runtime."""

import sys
from types import SimpleNamespace

import pytest

from ida_plugin import lumina_bulk as bulk


class Node:
    depth = 0
    blob = None

    def altval(self, index):
        return self.depth

    def altset(self, index, depth):
        self.depth = depth
        return True

    def getblob(self, index, tag):
        return self.blob

    def setblob(self, data, index, tag):
        self.blob = data
        return True


@pytest.fixture
def state(monkeypatch):
    values = {
        (1, "name"): ("sub_1", "dummy"),
        (2, "name"): ("auto_2", "auto"),
        (3, "name"): ("old", "user"),
        (1, "type"): ("", ""),
        (1, "comment"): ("hello", ""),
    }
    nodes = {}
    monkeypatch.setattr(bulk, "_identity", lambda: "fixture")
    monkeypatch.setattr(bulk, "_node", lambda level=0: nodes.setdefault(level, Node()))
    monkeypatch.setattr(bulk, "_read", lambda a, f: values[a, f])

    def rename(a, name, flags):
        if name == "rejected":
            return False
        kind = "dummy" if not name else "auto" if flags & 4 else "user"
        values[a, "name"] = (name or "sub_1", kind)
        return True

    def write(a, f, v):
        values[a, f] = (v.upper() if f == "type" else v, "")

    monkeypatch.setattr(bulk.lumina_review, "write", write)
    monkeypatch.setitem(
        sys.modules,
        "ida_name",
        SimpleNamespace(
            SN_AUTO=4, SN_NON_AUTO=8, SN_CHECK=1, SN_NOWARN=2, set_name=rename
        ),
    )
    return values


def test_batch_stack_and_auto_names(state):
    original = state.copy()
    plan = bulk.preview(
        [
            (1, dict(name="a", comment="new", type="int f()")),
            (2, dict(name="b")),
            (3, dict(name="old", type="")),
        ]
    )
    assert state == original and len(plan) == 4
    assert bulk.apply(plan) == 4
    assert state[1, "type"][0] == "INT F()"
    after = state.copy()
    assert bulk.apply(bulk.preview([(1, dict(name="c"))])) == 1
    assert bulk.undo() == 1 and state == after
    assert bulk.undo() == 4 and state == original
    assert not bulk.has_undo()
    with pytest.raises(ValueError, match="No bulk"):
        bulk.undo()


def test_guard_stale_apply_and_undo(state):
    plan = bulk.preview([(1, dict(name="a")), (2, dict(name="b"))])
    state[2, "name"] = ("edit", "user")
    with pytest.raises(ValueError, match="Local edits"):
        bulk.apply(plan)
    assert state[1, "name"] == ("sub_1", "dummy")
    bulk.apply(plan[:1])
    state[1, "name"] = ("later", "user")
    with pytest.raises(ValueError, match="Local edits"):
        bulk.undo()
    assert bulk.has_undo()
    assert state[1, "name"] == ("later", "user")


def test_rejected_write_rolls_back(state):
    before = state.copy()
    plan = bulk.preview(
        [(1, dict(name="a", comment="new")), (2, dict(name="rejected"))]
    )
    with pytest.raises(ValueError, match="rejected"):
        bulk.apply(plan)
    assert state == before and not bulk.has_undo()


def test_history_failure_rolls_back(state, monkeypatch):
    before = state.copy()
    monkeypatch.setattr(bulk._node(1), "setblob", lambda *args: False)
    with pytest.raises(ValueError, match="persist"):
        bulk.apply(bulk.preview([(2, dict(name="new"))]))
    assert before == state and not bulk.has_undo()


def test_duplicate_proposals(state):
    for address in (1, 2):
        with pytest.raises(ValueError, match="Duplicate"):
            bulk.preview([(1, dict(name="one")), (address, dict(name="one"))])
