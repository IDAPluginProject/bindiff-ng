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
    monkeypatch.setattr(bulk, "apply", lambda changes: writes.extend(changes))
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
    def stale(*args):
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
