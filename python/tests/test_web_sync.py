"""Navigation uses the selected comparison, including its ordered sides."""
from pathlib import Path
from shutil import copyfile
import sqlite3

import pytest

from bindiff.database import BinDiffDatabase
from bindiff.server import BinDiffService
from bindiff.web_sync import sync_request


@pytest.fixture
def pair(tmp_path):
    service = BinDiffService(tmp_path)
    fixture = Path(__file__).resolve().parents[2] / "fixtures" / "insider"
    primary, secondary = (service.upload((fixture / f"insider_{c}.BinExport").read_bytes())
                          for c in ("gcc", "lcc"))
    path = service.database_for(primary, secondary)
    copyfile(fixture / "insider_gcc_vs_insider_lcc.BinDiff", path)
    # The historical result uses SHA1. IDA exposes MD5 and SHA256.
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE file SET hash=substr(lower(hash), 1, 32)")
    with BinDiffDatabase.open(str(path)) as db:
        a, b = db.files()
        x, y = db.matches()[:2]
    browser = dict(client="browser", primary=primary, secondary=secondary, session="a"*32)
    return service, browser, a.hash, b.hash, x, y


def test_bidirectional(pair):
    service, browser, a, b, x, y = pair
    assert not sync_request(service, dict(browser, match=x.id))["connected"]
    ida = dict(client="ida", hashes=[b])
    jump = sync_request(service, ida)
    assert jump["address"] == hex(x.address_secondary)
    assert jump["hash"] == b
    assert sync_request(service, dict(client="ida", hashes=[a]))["address"] == hex(x.address_primary)
    assert "address" not in sync_request(service, dict(client="ida", hashes=["f"*32]))
    assert "address" not in sync_request(service, dict(client="ida", hashes=[a, b]))
    sync_request(service, dict(ida, address=hex(y.address_secondary)))
    assert sync_request(service, browser)["match"] == y.id
    assert sync_request(service, browser)["connected"]
    assert "address" not in sync_request(service, dict(ida, address="0x0"))
    assert sync_request(service, browser)["match"] == y.id


def test_invalid_and_expired(pair, monkeypatch):
    service, browser, _, b, x, _ = pair
    monkeypatch.setattr("bindiff.web_sync.monotonic", lambda: 10)
    for bad in (True, -1, "1", 999999):
        with pytest.raises(ValueError):
            sync_request(service, dict(browser, match=bad))
    sync_request(service, dict(browser, match=x.id))
    with pytest.raises(ValueError):
        sync_request(service, dict(browser, session="b"*32, match=x.id))
    ida = dict(client="ida", hashes=[b])
    with pytest.raises(ValueError):
        sync_request(service, dict(ida, address="0x10000000000000000"))
    monkeypatch.setattr("bindiff.web_sync.monotonic", lambda: 30)
    assert "address" not in sync_request(service, ida)


def test_ida_jump_requires_current_hash_and_mapped_function_start():
    from ida_plugin.browser_sync import jump_target

    data = dict(hash="a"*64, address="0x1010")
    hashes = [data["hash"]]
    assert jump_target(data, hashes, lambda a: a, lambda a: True) == 0x1010
    assert jump_target(data, hashes, lambda a: a, lambda a: False) is None
    assert jump_target(data, hashes, lambda a: a-1, lambda a: True) is None
    assert jump_target(data, ["b"*64], lambda a: a, lambda a: True) is None
    assert jump_target(dict(data, address="-1"), hashes, lambda a: a, lambda a: True) is None
