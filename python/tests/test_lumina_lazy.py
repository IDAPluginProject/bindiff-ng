import pytest

from ida_plugin import lumina_bulk as bulk
from ida_plugin.lumina_lazy import LazyNames


@pytest.fixture
def plan(monkeypatch):
    monkeypatch.setattr(bulk, "_journal_path", lambda: "original")
    return [bulk.Change(i, "name", "old", "new", "user", "id") for i in (1, 2)]


def test_lazy_once_and_stop(plan, monkeypatch):
    writes = []
    checks = []
    monkeypatch.setattr(bulk, "apply", lambda changes, **kw: writes.extend(changes))
    lazy = LazyNames(plan, checks.append)
    assert not writes and lazy.remaining == 2
    assert not lazy.visit(3)
    assert lazy.visit(2)
    assert not lazy.visit(2)
    assert writes == [plan[1]] and checks == [2] and lazy.remaining == 1
    lazy.stop()
    assert not lazy.visit(1) and len(writes) == 1


@pytest.mark.parametrize("reason", ["database", "evidence", "local"])
def test_lazy_fail_closed(plan, monkeypatch, reason):
    def stale(*args, **kwargs):
        raise ValueError("stale")

    lazy = LazyNames(plan, stale if reason == "evidence" else lambda ea: None)
    if reason == "database":
        monkeypatch.setattr(bulk, "_journal_path", lambda: "other")
    monkeypatch.setattr(bulk, "apply", stale if reason == "local" else pytest.fail)
    with pytest.raises(ValueError):
        lazy.visit(1)
    assert not lazy.visit(2)


def test_lazy_names_only(plan):
    for invalid in ([], plan + plan, [plan[0]._replace(field="type")]):
        with pytest.raises(ValueError):
            LazyNames(invalid, lambda ea: None)


@pytest.fixture
def saved(plan, monkeypatch):
    from ida_plugin import lumina_lazy

    class Node:
        blob = None
        group = None
        values = {}

        def setblob(self, data, *_):
            if _[-1] == "G":
                self.group = data
            else:
                self.blob = data
            return True

        def getblob(self, *_):
            return self.group if _[-1] == "G" else self.blob

        def delblob(self, *_):
            self.blob = None

        def altval(self, i):
            return self.values.get(i, 0)

        def altset(self, i, value):
            self.values[i] = value
            return True

    node = Node()
    monkeypatch.setattr(lumina_lazy, "_node", lambda: node)
    monkeypatch.setattr(bulk, "_identity", lambda: "id")
    monkeypatch.setattr(bulk, "_node", lambda: history)
    history = Node()
    monkeypatch.setattr(bulk, "top_group", lambda: writes[-1], raising=False)
    history.values = {}
    writes = []

    def apply(changes, group):
        writes.append(group)
        history.altset(0, len(writes))
        return 1

    monkeypatch.setattr(bulk, "apply", apply)
    candidates = {i: dict(address=hex(i), fields=dict(name="new")) for i in (1, 2)}
    return LazyNames(plan, lambda ea: None, candidates=candidates), writes


def test_saved_search_resume(saved):
    lazy, writes = saved
    assert len(lazy.search("NeW", limit=1)) == 1
    assert lazy.search("0x2")[0].address == 2
    assert not writes and LazyNames.saved()
    assert lazy.visit(1)
    lazy.stop()
    current = LazyNames.resume(lambda ea: None)
    assert current.remaining == 1 and not current.search("0x1")
    assert current.visit(2)
    assert len(writes) == 2 and writes[0] == writes[1]
    assert not LazyNames.saved()


def test_saved_wrong_identity(saved, monkeypatch):
    monkeypatch.setattr(bulk, "_identity", lambda: "other")
    with pytest.raises(ValueError):
        LazyNames.resume(lambda ea: None)
    LazyNames.discard()
    assert not LazyNames.saved()


def test_saved_history_cannot_replay(saved):
    lazy, writes = saved
    lazy.visit(1)
    bulk._node().altset(0, 0)
    with pytest.raises(ValueError, match="resume"):
        LazyNames.resume(lambda ea: None)
    assert len(writes) == 1


def test_saved_corrupted_candidate(saved):
    import json
    import zlib
    from ida_plugin import lumina_lazy

    node = lumina_lazy._node()
    data = json.loads(zlib.decompress(node.blob))
    data[2][0][3] = "unreviewed"
    node.blob = zlib.compress(json.dumps(data).encode())
    with pytest.raises(ValueError, match="resume"):
        LazyNames.resume(lambda ea: None)
    assert not saved[1]


def test_only_pending_symbols_searchable(saved):
    lazy, _ = saved
    assert len(lazy.search("OLD")) == 2
    lazy.visit(1)
    assert not lazy.search("0x1")
    assert len(lazy.search("")) == 1


def test_saved_session_blocks_unrelated_undo(saved, monkeypatch):
    lazy, _ = saved
    assert not LazyNames.can_undo()
    lazy.visit(1)
    assert LazyNames.can_undo()
    monkeypatch.setattr(bulk, "top_group", lambda: "other")
    assert not LazyNames.can_undo()
    LazyNames.discard()
    assert LazyNames.can_undo()
