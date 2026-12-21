import json
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from bindiff import lumina, web_lumina
from ida_plugin import paired_graph


def test_primary_map(monkeypatch, tmp_path):
    address = 2**63 + 1
    digest = "cd" * 32
    key = "ac" * 16
    monkeypatch.setenv("BINDIFF_LUMINA_KEYS", str(tmp_path))
    source = tmp_path / (digest + ".json")
    meta = source.with_suffix(".metadata.json")
    source.write_text(json.dumps({hex(address): key}))
    meta.write_text(json.dumps(dict(sha256="aa" * 32)))
    with pytest.raises(ValueError, match="different binary"):
        web_lumina._primary_key(digest, address)
    meta.write_text(json.dumps(dict(sha256=digest)))
    assert web_lumina._primary_key(digest, address) == key


def test_web_metadata_uses_selected_pair(monkeypatch, tmp_path):
    db = Mock()
    digest = "cd" * 32
    db.files.return_value = [SimpleNamespace(hash=digest), SimpleNamespace(hash="ab" * 32)]
    db.match_by_id.return_value = SimpleNamespace(address_primary=42, address_secondary=45,
                                                 algorithm="test", confidence=.8)
    monkeypatch.setattr(web_lumina.BinDiffDatabase, "open", lambda p: nullcontext(db))
    monkeypatch.setattr(paired_graph, "load_graph", lambda *args: ({42: []}, []))
    exchange = Mock(return_value={"candidates": []})
    monkeypatch.setattr(lumina, "exchange", exchange)
    monkeypatch.delenv("BINDIFF_LUMINA_KEYS", raising=False)
    path = tmp_path / "review.BinDiff"
    body = dict(match=1, primary="export", address="0x2b", binary="forged", action="publish",
                fields={"name": "example"}, source="forged", key="forged")
    with pytest.raises(ValueError, match="Match changed"):
        web_lumina.inspect_extensions(Mock(), path, body)
    exchange.assert_not_called()
    body["address"] = "0x2a"
    reply = web_lumina.inspect_extensions(Mock(), path, body)
    assert "BINDIFF_LUMINA_KEYS" in reply["warning"]
    payload = exchange.call_args.args[0]
    assert payload["binary"] == digest and payload["source"] == "Browser"
    assert payload["key"] is None and len(payload["structure"]) == 64
    assert payload["peer_address"] == "0x2d"
