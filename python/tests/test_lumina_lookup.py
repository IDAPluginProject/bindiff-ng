from types import SimpleNamespace
import threading
import http.client
from http.server import ThreadingHTTPServer

import pytest

from bindiff import lumina
from bindiff.lumina_store import Store
from bindiff.lumina_server import Handler


KEY = "ab" * 16
A, B, C, D = [c * 64 for c in "abcd"]


def request(binary=A, peer=B, **kwargs):
    return dict(
        dict(
            binary=binary,
            address="0x10",
            peer_binary=peer,
            peer_address="0x10",
            key=KEY,
            structure=A,
            source="IDA",
            algorithm="example",
            confidence=0.8,
            action="lookup",
        ),
        **kwargs,
    )


def test_native_records_remain_independent(tmp_path):
    path = tmp_path / "data"
    store = Store(path)
    store.push(KEY, "first", b"one")
    store.push(KEY, "first", b"one")
    store.request(request(action="publish", fields={"name": "other"}))
    assert Store(path).pull(KEY) == ("first", b"one")
    store.push(KEY, "third", b"two")
    assert store.pull(KEY) is None
    view = store.request(request())
    assert len(view["candidates"]) == 3 and view["ambiguous"]


def test_versions_and_separate_evidence(tmp_path):
    run = Store(tmp_path / "data").request
    run(request(action="publish", fields={"type": "int f()"}))
    run(request(B, C, action="publish", fields={"name": "next"}, key=None, structure=D))
    run(
        request(
            C, A, action="publish", fields={"comment": "cycle"}, key=None, structure=C
        )
    )
    result = run(request(C, D, key=None, structure=None))
    assert len(result["candidates"]) == 3
    first = result["candidates"][-1]
    assert first["lineage"] == [h + "@0x10" for h in (A, B, C)]
    assert first["confidence"] == 0.8 and "Recorded version" in first["evidence"]
    result = run(request(D, D, key=None))
    assert len(result["candidates"]) == 1
    assert "CFG and mnemonics" in result["candidates"][0]["evidence"]


def test_review_overlay_and_persistent_undo(tmp_path):
    path = tmp_path / "data"
    run = Store(path).request
    fields = {"name": "sample", "type": "int f()", "comment": "checked"}
    pub = request(action="publish", fields=fields)
    run(pub)
    (hit,) = run(pub)["candidates"]
    apply = request(
        action="import", revision=0, selected=["comment"], candidate=hit["id"]
    )
    with pytest.raises(ValueError, match="Accept"):
        run(apply)
    run(request(action="review", candidate=hit["id"], decision="accepted"))
    assert run(request(C, D))["candidates"][0]["review"] == "pending"
    assert run(apply)["overlay"] == {"comment": "checked"}
    with pytest.raises(ValueError, match="Refresh"):
        run(apply)
    run(dict(apply, revision=1, selected=["name", "type"]))
    assert Store(path).request(request())["overlay"] == fields
    assert run(request(action="undo", revision=2))["overlay"] == {"comment": "checked"}
    assert not run(request(action="undo", revision=3))["can_undo"]


@pytest.mark.parametrize(
    "change",
    [
        dict(key="00" * 16),
        dict(binary=""),
        dict(address="-1"),
        dict(structure="z" * 64),
        dict(action="delete"),
    ],
)
def test_invalid_context(tmp_path, change):
    with pytest.raises(ValueError):
        Store(tmp_path / "data").request(request(**change))


def test_shape_is_address_independent_but_directed():
    def graph(base, reverse=False):
        blocks = {
            base: [SimpleNamespace(mnemonic="ADD")],
            base + 4: [SimpleNamespace(mnemonic="ret")],
        }
        return blocks, [tuple(reversed(blocks)) if reverse else tuple(blocks)]

    assert lumina.fingerprint(graph(8)) == lumina.fingerprint(graph(20))
    assert lumina.fingerprint(graph(8)) != lumina.fingerprint(graph(8, True))


def test_origin_rejected(tmp_path):
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.store = Store(tmp_path / "data")
        thread = threading.Thread(target=server.handle_request, daemon=True)
        thread.start()
        conn = http.client.HTTPConnection(*server.server_address, timeout=3)
        conn.request(
            "POST",
            "/v1/metadata",
            b"{}",
            {"Origin": "http://example.org", "Content-Type": "application/json"},
        )
        assert conn.getresponse().status == 403
        conn.close()
        thread.join()


def test_batch_rolls_back(tmp_path):
    store = Store(tmp_path / "data")
    with pytest.raises(ValueError):
        with store.batch(True) as session:
            session.push(KEY, "valid", b"data")
            session.push(KEY, "invalid\0", b"other")
    assert store.pull(KEY) is None
