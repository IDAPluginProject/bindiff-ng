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
def state(monkeypatch, tmp_path):
    monkeypatch.setattr(bulk, "_journal_path", lambda: tmp_path / "journal.sqlite")
    monkeypatch.setattr(bulk, "_canonical_type", str.upper)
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


def test_cancel_and_rollback(state, monkeypatch):
    monkeypatch.setattr(bulk, "CHUNK", 1)
    original = state.copy()
    plan = bulk.preview([(1, dict(name="new")), (2, dict(name="next"))])
    job = bulk.steps(plan, lambda: state != original)
    with pytest.raises(ValueError, match="Cancelled"):
        bulk._run(job)
    assert state == original and not bulk.pending()


@pytest.mark.parametrize("undo", [False, True])
def test_interrupted(state, monkeypatch, undo):
    monkeypatch.setattr(bulk, "CHUNK", 1)
    plan = bulk.preview([(1, dict(name="new")), (2, dict(name="next"))])
    if undo:
        bulk.apply(plan)
    original = state.copy()
    job = bulk.steps(None if undo else plan)
    while original == state:
        next(job)
    job.close()
    assert bulk.pending()
    with pytest.raises(ValueError, match="Recover"):
        bulk.apply(plan)
    changed = next(key for key in state if original[key] != state[key])
    partial = state[changed]
    state[changed] = ("external edit", "user")
    with pytest.raises(ValueError, match="Conflicting"):
        bulk.recover()
    state[changed] = partial
    bulk.recover()
    assert state == original and not bulk.pending() and bulk.has_undo() == undo


def test_type_undo_preserves_argument_spelling(state, monkeypatch):
    original = "__int64 __fastcall function(void *__p);"
    state[1, "type"] = (original, "")
    serialized = (b"function", b"__p", None)

    class Info:
        def serialize(self):
            return serialized

        def deserialize(self, til, *data):
            return til is None and data == serialized

    def restore(address, info, flags):
        state[address, "type"] = (original, "")
        return True

    monkeypatch.setitem(
        sys.modules,
        "ida_typeinf",
        SimpleNamespace(tinfo_t=Info, apply_tinfo=restore, TINFO_DEFINITE=1),
    )
    monkeypatch.setitem(
        sys.modules, "ida_nalt", SimpleNamespace(get_tinfo=lambda *_: True)
    )
    bulk.apply(bulk.preview([(1, dict(type="int f()"))]))
    bulk.undo()
    assert state[1, "type"] == (original, "")


def test_exit_inside_normalized_type_write(state, monkeypatch):
    write = bulk._write

    def interrupt(change, restore):
        write(change, restore)
        raise SystemExit

    with monkeypatch.context() as patch:
        patch.setattr(bulk, "_write", interrupt)
        with pytest.raises(SystemExit):
            bulk.apply(bulk.preview([(1, dict(type="int f()"))]))
    assert bulk.pending()
    assert state[1, "type"] == ("INT F()", "")
    assert bulk.recover() == 1
    assert state[1, "type"] == ("", "")


@pytest.mark.parametrize("undo", [False, True])
def test_timed_cancellation_inside_one_chunk(state, monkeypatch, undo):
    import itertools

    monkeypatch.setattr(bulk, "perf_counter", itertools.count().__next__)
    plan = bulk.preview(
        [(1, dict(name="new")), (2, dict(name="next")), (3, dict(name="last"))]
    )
    if undo:
        bulk.apply(plan)
    original = state.copy()
    cancel = False
    job = bulk.steps(None if undo else plan, lambda: cancel)
    while sum(state[k] != v for k, v in original.items()) < 2:
        next(job)
    assert sum(state[k] != v for k, v in original.items()) == 2
    cancel = True
    assert next(job) == ("Rolling back", 0, 2)
    assert next(job) == ("Rolling back", 1, 2)
    with pytest.raises(ValueError, match="Cancelled"):
        bulk._run(job)
    assert state == original and not bulk.pending()


def test_edit_after_partial_chunk_blocks_write(state, monkeypatch):
    import itertools

    monkeypatch.setattr(bulk, "perf_counter", itertools.count().__next__)
    plan = bulk.preview([(1, dict(name="new")), (2, dict(name="next"))])
    job = bulk.steps(plan, lambda: False)
    while state[1, "name"][0] != "new":
        next(job)
    state[2, "name"] = ("manual", "user")
    with pytest.raises(ValueError, match="Local edits"):
        bulk._run(job)
    assert state[2, "name"] == ("manual", "user")
    assert state[1, "name"] == ("sub_1", "dummy")
    assert not bulk.pending()


@pytest.mark.parametrize("fast", [False, True])
def test_name_function_start(monkeypatch, fast):
    funcs = SimpleNamespace()
    if fast:
        monkeypatch.setitem(sys.modules, "ida_idaapi", SimpleNamespace(BADADDR=999))
        funcs.get_func_start = lambda ea: 10 if ea < 999 else 999
    else:
        funcs.get_func = lambda ea: SimpleNamespace(start_ea=10)
    monkeypatch.setitem(sys.modules, "ida_funcs", funcs)
    monkeypatch.setitem(
        sys.modules,
        "ida_bytes",
        SimpleNamespace(
            get_flags=lambda ea: 0,
            has_dummy_name=lambda flags: False,
            has_auto_name=lambda flags: False,
        ),
    )
    monkeypatch.setitem(
        sys.modules, "ida_name", SimpleNamespace(get_name=lambda ea: "test")
    )
    assert bulk._read(10, "name") == ("test", "user")
    with pytest.raises(ValueError, match="No function"):
        bulk._read(11, "name")
    with pytest.raises(ValueError, match="No function"):
        bulk._read(999, "name")


def test_grouped_visits_preserve_legacy_boundaries(state):
    original = state.copy()
    for address, name, group in [
        (1, "a", None),
        (2, "b", "A"),
        (3, "c", "A"),
        (1, "d", "B"),
    ]:
        bulk.apply(bulk.preview([(address, dict(name=name))]), group=group)
    assert bulk.undo() == 1
    assert state[1, "name"][0] == "a"
    state[2, "name"] = ("manual", "user")
    with pytest.raises(ValueError, match="Local edits"):
        bulk.undo()
    assert state[3, "name"][0] == "c"
    state[2, "name"] = ("b", "user")
    assert bulk.undo() == 2
    assert bulk.undo() == 1 and state == original


def test_group_cancel_and_recover_after_history_advance(state, monkeypatch):
    original = state.copy()
    plan = bulk.preview([(1, dict(name="a")), (2, dict(name="b"))])
    for c in plan:
        bulk.apply([c], group="visits")
    imported = state.copy()
    monkeypatch.setattr(bulk, "CHUNK", 1)
    with pytest.raises(ValueError, match="Cancelled"):
        bulk._run(bulk.steps(None, lambda: state != imported))
    assert state == imported and not bulk.pending()
    root = bulk._node()
    advance = root.altset

    def exit_after_commit(index, depth):
        assert depth == 0
        advance(index, depth)
        raise SystemExit

    with monkeypatch.context() as patch:
        patch.setattr(root, "altset", exit_after_commit)
        with pytest.raises(SystemExit):
            bulk.undo()
    assert state == original and bulk.pending()
    assert bulk.recover() == 2 and state == imported
    assert bulk.undo() == 2 and state == original


def test_group_reused_level_and_duplicate_field(state):
    first = bulk.preview([(1, dict(name="one"))])
    bulk.apply(first, group="session")
    bulk.apply(bulk.preview([(1, dict(name="two"))]), group="session")
    assert bulk.top_group() == "session"
    assert bulk.undo() == 1 and state[1, "name"][0] == "one"
    bulk.apply(bulk.preview([(2, dict(name="independent"))]))
    assert bulk.top_group() is None
    assert bulk.undo() == 1 and bulk.top_group() == "session"
    assert bulk.undo() == 1 and bulk.top_group() is None


def test_legacy_journal_recovery(state):
    import sqlite3
    from contextlib import closing

    original = state.copy()
    plan = bulk.preview([(1, dict(name="new"))])
    bulk.apply(plan)
    with closing(sqlite3.connect(bulk._journal_path())) as db, db:
        db.execute("CREATE TABLE batch(identity TEXT, restore INTEGER, level INTEGER)")
        db.execute("INSERT INTO batch VALUES('fixture',0,0)")
        db.execute("CREATE TABLE chunks(id INTEGER PRIMARY KEY,data BLOB)")
        db.execute("INSERT INTO chunks VALUES(0,?)", (bulk._pack(plan),))
    assert bulk.recover() == 1 and state == original and not bulk.has_undo()
