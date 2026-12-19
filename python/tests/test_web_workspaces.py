"""Workspace persistence independent of any particular browser or process."""
from concurrent.futures import ThreadPoolExecutor
import os
from types import SimpleNamespace

import pytest

from bindiff.server import BinDiffService, ExportStore
from bindiff.web_workspaces import workspaces


@pytest.fixture
def service(tmp_path):
    if os.getenv("SUPERLITE_REAL") == "1":
        return BinDiffService(tmp_path)
    return SimpleNamespace(_cache_dir=tmp_path, exports=ExportStore(tmp_path / "exports"))


def test_restart_and_concurrent_additions(service):
    workspaces(service, dict(action="create", name=" builds "))
    versions = [dict(label=str(i), id=service.exports.add(bytes([i]))) for i in range(8)]

    def save(version):
        workspaces(service, dict(action="add", name="builds", **version))

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(save, versions))
    reopened = BinDiffService(service._cache_dir)
    saved, = workspaces(reopened)["workspaces"]
    assert saved["name"] == "builds"
    assert sorted(saved["versions"], key=lambda v: v["label"]) == versions


def test_reject_invalid_or_stale_changes(service):
    create = dict(action="create", name="builds")
    first = service.exports.add(b"1")
    second = service.exports.add(b"2")
    add = dict(action="add", name="builds", id=first, label="one")
    workspaces(service, create)
    state = workspaces(service, add)
    delete = dict(action="delete", name="builds")
    for change in ([], {}, create, delete, dict(create, name="  "), dict(create, name=1),
                   dict(add, id=second), dict(add, label="two"), dict(add, name="other"),
                   dict(add, action="remove", id=second), dict(add, label=" ", id=second),
                   dict(add, label="new", id="../a"), dict(add, label="new", id="a"*64)):
        with pytest.raises(ValueError):
            workspaces(service, change)
        assert workspaces(service) == state
    workspaces(service, dict(add, action="remove"))
    assert workspaces(service, delete) == {"workspaces": []}
    assert service.exports.contains(first)


def test_labels_and_exports_are_scoped_to_workspace(service):
    version = dict(label="stable", id=service.exports.add(b"build"))
    for name in ("alpha", "beta"):
        workspaces(service, dict(action="create", name=name))
        workspaces(service, dict(action="add", name=name, **version))
    workspaces(service, dict(action="remove", name="alpha", **version))
    assert workspaces(service)["workspaces"] == [
        dict(name="alpha", versions=[]), dict(name="beta", versions=[version])]
