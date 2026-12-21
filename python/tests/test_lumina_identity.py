import sqlite3
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from bindiff import lumina, web_lumina
from bindiff.lumina_identity import code_digest
from bindiff.lumina_store import Store
from ida_plugin import lumina_fresh, inspector, paired_graph


def context():
    return dict(
        binary="a" * 64,
        address="0x1",
        peer_binary="b" * 64,
        peer_address="0x2",
        code=code_digest([(1, b"abc")]),
        structure="c" * 64,
        key="ab" * 16,
        confidence=0.8,
        algorithm="example",
        source="IDA",
    )


def reviewed(store):
    ctx = context()
    result = store.request(dict(ctx, action="publish", fields={"comment": "old"}))
    ctx["candidate"] = result["candidates"][0]["id"]
    store.request(dict(ctx, action="review", decision="accepted"))
    return ctx


@pytest.mark.parametrize(
    "difference",
    [
        dict(code=code_digest([(1, b"abd")])),
        dict(code=None),
        dict(key="12" * 16),
        dict(structure="e" * 64),
    ],
)
def test_stale_requires_review_even_at_identical_address(tmp_path, difference):
    store = Store(tmp_path / "db")
    ctx = dict(reviewed(store), **difference)
    assert (
        store.request(dict(ctx, action="lookup"))["candidates"][0]["review"] == "stale"
    )
    with pytest.raises(ValueError, match="Accept"):
        store.request(dict(ctx, action="import", selected=["comment"], revision=0))
    store.request(dict(ctx, action="review", decision="accepted"))
    assert store.request(dict(ctx, action="import", selected=["comment"], revision=0))[
        "overlay"
    ] == {"comment": "old"}


def test_legacy_review_has_no_evidence(tmp_path):
    store = Store(tmp_path / "db")
    ctx = reviewed(store)
    with sqlite3.connect(store.path) as db:
        db.execute("DELETE FROM review_identity")
    assert (
        store.request(dict(ctx, action="lookup"))["candidates"][0]["review"] == "stale"
    )


def test_ida_stale_batch(monkeypatch):
    monkeypatch.setattr(inspector, "_native_key", lambda ea: "ab" * 16)
    monkeypatch.setattr(lumina_fresh, "live_code", lambda ea: "d" * 64)
    row = dict(
        address="0x1",
        identity={"key": "ab" * 16, "code": "c" * 64},
        fields={"name": "new"},
    )
    with pytest.raises(ValueError, match="Stale"):
        list(lumina_fresh.verified_items([row], None))


def test_browser_checks_export_before_applying(tmp_path, monkeypatch):
    db = Mock()
    db.files.return_value = [SimpleNamespace(hash="a" * 64)]
    db.matches.return_value = [SimpleNamespace(address_primary=1)]
    monkeypatch.setattr(web_lumina.BinDiffDatabase, "open", lambda p: nullcontext(db))
    response = dict(
        token="x",
        candidates=[
            dict(address="0x1", identity=dict(code=code_digest([(1, b"abc")])))
        ],
    )
    exchange = Mock(return_value=response)
    monkeypatch.setattr(lumina, "exchange", exchange)
    monkeypatch.setattr(
        paired_graph,
        "load_graph",
        lambda *args: (
            {1: [SimpleNamespace(address=1, raw_bytes=b"abd", mnemonic="cmp")]},
            [],
        ),
    )
    body = dict(primary="export", action="bulk_apply", selected=["name"], token="x")
    with pytest.raises(ValueError, match="Stale"):
        web_lumina.inspect_extensions(Mock(), tmp_path / "example", body)
    assert (
        exchange.call_count == 1
        and exchange.call_args.args[0]["action"] == "bulk_preview"
    )
