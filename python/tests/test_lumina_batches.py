import pytest

from bindiff.lumina_store import Store
from bindiff.lumina_batches import request


def target(index, **args):
    return dict(
        binary="a" * 64,
        peer_binary="b" * 64,
        address=hex(index),
        peer_address=hex(index),
        confidence=0.9,
        algorithm="test",
        key="ab"*16,
        source="IDA",
        **args,
    )


def accept(store, index, name):
    published = store.request(
        target(index, action="publish", fields={"name": name, "comment": "notes"})
    )
    ident = published["candidates"][0]["id"]
    store.request(target(index, action="review", candidate=ident, decision="accepted"))
    return ident


def batch(store, action="preview", selected=None, **args):
    return request(
        store,
        dict(
            binary="a" * 64,
            action="bulk_" + action,
            selected=selected or ["name"],
            addresses=["0x1", "0x2"],
            **args,
        ),
    )


def test_scope_conflicts_and_review_changes(tmp_path):
    store = Store(tmp_path / "lib")
    accept(store, 1, "first")
    accept(store, 2, "second")
    accept(store, 3, "outside")
    initial = batch(store)
    assert len(initial["candidates"]) == 2
    accept(store, 1, "conflict")
    with pytest.raises(ValueError, match="Refresh"):
        batch(store, "apply", token=initial["token"])
    result = batch(store)
    assert result["conflicts"] == 1
    assert [item["fields"] for item in result["candidates"]] == [{"name": "second"}]
    assert batch(store, "ida")["conflicts"] == 1


def test_transactional_undo_across_restart(tmp_path):
    path = tmp_path / "db"
    store = Store(path)
    accept(store, 1, "first")
    second = accept(store, 2, "second")
    assert batch(store, "apply", token=batch(store)["token"])["changed"] == 2
    store = Store(path)
    applied = batch(store)
    assert not applied["candidates"]
    assert len(batch(store, "ida")["candidates"]) == 2
    with pytest.raises(ValueError):
        store.request(target(1, action="undo", revision=1))
    changed = store.request(
        target(2, action="import", candidate=second, revision=1, selected=["comment"])
    )
    with pytest.raises(ValueError, match="Overlay changed"):
        batch(store, "undo", batch=applied["batch"])
    assert not batch(store)["candidates"]
    store.request(target(2, action="undo", revision=changed["revision"]))
    assert batch(store, "undo", batch=applied["batch"])["changed"] == 2
    assert len(batch(store)["candidates"]) == 2


def test_nested_batches(tmp_path):
    store = Store(tmp_path / "db")
    accept(store, 1, "first")
    for field in ["name", "comment"]:
        plan = batch(store, selected=[field])
        batch(store, "apply", selected=[field], token=plan["token"])
    for expected in [{"name": "first"}, {}]:
        batch(store, "undo", batch=batch(store)["batch"])
        assert store.request(target(1, action="lookup"))["overlay"] == expected


def test_single_visit_matches_batch_and_uses_target_lookup(tmp_path, monkeypatch):
    import sqlite3

    store = Store(tmp_path / "db")
    first = accept(store, 1, "first")
    accept(store, 2, "second")
    statements = []
    connect = sqlite3.connect

    def traced(*args, **kwargs):
        db = connect(*args, **kwargs)
        db.set_trace_callback(statements.append)
        return db

    monkeypatch.setattr(sqlite3, "connect", traced)

    def visit():
        return request(
            store,
            dict(
                binary="a" * 64, addresses=["0x1"], action="bulk_ida", selected=["name"]
            ),
        )

    result = visit()
    assert any("review.target =" in sql for sql in statements)
    assert any("SELECT id FROM batch_history" in sql for sql in statements)
    assert result["candidates"] == batch(store, "ida")["candidates"][:1]
    other = accept(store, 1, "ambiguous")
    assert visit()["conflicts"] == batch(store, "ida")["conflicts"] == 1
    assert not visit()["candidates"]
    for cid in (first, other):
        store.request(target(1, action="review", candidate=cid, decision="rejected"))
    assert not visit()["candidates"] and not visit()["conflicts"]
    assert len(batch(store, "ida")["candidates"]) == 1
