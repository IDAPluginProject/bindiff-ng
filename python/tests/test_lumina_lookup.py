import json
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from bindiff import lumina, web_lumina

KEY = "ab" * 16


def test_loopback_only(monkeypatch):
    factory = Mock()
    monkeypatch.setattr(lumina.http.client, "HTTPConnection", factory)
    connection = factory.return_value
    response = connection.getresponse.return_value
    response.status = 200
    response.read.return_value = json.dumps(dict(key_hex=KEY, name="example")).encode()
    assert lumina.lookup(KEY)["name"] == "example"
    factory.assert_called_once_with("127.0.0.1", 31235, timeout=3)
    connection.request.assert_called_once_with("GET", "/api/function/" + KEY)
    response.status = 404
    assert lumina.lookup(KEY)["name"] is None
    response.status = 302
    with pytest.raises(ValueError, match="302"):
        lumina.lookup(KEY)
    response.status = 200
    for data in (b"[]", b"{}", b"bad", b"a" * 1048577,
                 json.dumps(dict(key_hex=KEY, name="a\nb")).encode()):
        response.read.return_value = data
        with pytest.raises(ValueError):
            lumina.lookup(KEY)


@pytest.mark.parametrize("value", [None, "00" * 16, "../", KEY + "/"])
def test_reject_invalid_key(value):
    with pytest.raises(ValueError, match="16-byte"):
        lumina.lookup(value)


def test_primary_map(monkeypatch, tmp_path):
    db = Mock()
    address = 2**63 + 1
    db.match_by_id.return_value = SimpleNamespace(address_primary=address)
    digest = "cd" * 32
    db.files.return_value = [SimpleNamespace(hash=digest)]
    monkeypatch.setattr(web_lumina.BinDiffDatabase, "open", lambda p: nullcontext(db))
    lookup = Mock()
    monkeypatch.setattr(web_lumina, "lookup", lookup)
    monkeypatch.setenv("BINDIFF_LUMINA_KEYS", str(tmp_path))
    path = tmp_path / "review.BinDiff"
    source = tmp_path / (digest + ".json")
    meta = source.with_suffix(".metadata.json")
    source.write_text(json.dumps({hex(address): KEY}))
    meta.write_text(json.dumps(dict(sha256="aa" * 32)))
    with pytest.raises(ValueError, match="different binary"):
        web_lumina.inspect_primary(path, 1)
    lookup.assert_not_called()
    meta.write_text(json.dumps(dict(sha256=digest)))
    web_lumina.inspect_primary(path, 1)
    lookup.assert_called_once_with(KEY)
