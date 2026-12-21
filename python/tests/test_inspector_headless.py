"""The inspector is Qt, so what can be checked here is that it imports
without IDA, defines its widgets only inside the guard, and keeps to the two
rules its Qt code must follow: no stylesheet colours, and a hand-picked row
ports without a floor."""

from pathlib import Path


def test_imports_without_ida():
    import ida_plugin.inspector as inspector
    assert inspector.IDA_AVAILABLE is False
    assert not hasattr(inspector, "InspectorForm")


def test_no_stylesheet_colours():
    import ida_plugin.inspector as inspector
    source = Path(inspector.__file__).read_text(encoding="utf-8")
    assert "setStyleSheet" not in source


def test_the_inspector_ports_a_single_row_without_a_floor():
    """A hand-picked row is the judgement the floors stand in for; the
    inspector's button must call the port handler with threshold 0.0 and say
    so about the floors as well.

    The keyword is the point: the handler used to read "no floors" out of a
    threshold of 0.0, and the footer's slider reaches 0.00 too -- where it
    means the threshold and nothing else, so the footer's preview and the
    port it confirmed disagreed at that end of the range.
    """
    import ida_plugin.inspector as inspector
    source = Path(inspector.__file__).read_text(encoding="utf-8")
    assert '"port"](0.0' in source
    assert "ignore_floors=True" in source


def test_inspector_decisions_separate_scores_from_observations():
    from ida_plugin.inspector import decision_lines
    assert decision_lines({}) == []
    text = "\n".join(decision_lines({
        "facts": [("score:function: call graph neighbour assignment", "3.5"), ("shared_attribute:prototype", "int()")],
        "candidates": [("0x1", "0x2", "function: call graph neighbour assignment", 7.3375, "Lost assignment"),
                       ("0x1", "0x4", "function: code similarity", 0.71, "Not mutual best")],
        "metadata": [(2, "frame", "attribute", "128 bytes")],
        "history": [("confirm", None)],
        "provenance": {"engine_version": "8.6", "candidates_truncated": "true"},
    }))
    for item in ("3 agreeing neighbours · assignment score 3.5", "7 agreeing neighbours · assignment score 7.3375",
                 "Dice score 0.71", "Observations", "int()", "0x1 → 0x2", "Lost assignment",
                 "Secondary", "128 bytes", "confirm", "8.6", "trace limit"):
        assert item in text
    assert "None" not in text


def test_lumina_requires_primary_start(monkeypatch):
    import sys
    from types import SimpleNamespace
    import pytest
    from ida_plugin.inspector import _native_key

    monkeypatch.setitem(sys.modules, "ida_funcs", SimpleNamespace(
        get_func=lambda ea: SimpleNamespace(start_ea=100)))
    monkeypatch.setitem(sys.modules, "ida_lumina", SimpleNamespace(
        func_info_t=object, calc_function_metadata=lambda info, ea: (48, b"x" * 16)))
    with pytest.raises(ValueError, match="No function"):
        _native_key(101)
    assert _native_key(100) == "78" * 16


def test_lumina_persistent_review(monkeypatch):
    import sys
    from unittest.mock import Mock
    import pytest
    from ida_plugin import lumina_review as review

    node = Mock()
    node.getblob.side_effect = lambda *_: getattr(node, "data", None)
    node.data = None

    def save(data, *_):
        node.data = data
        return True

    node.setblob.side_effect = save
    monkeypatch.setitem(sys.modules, "ida_netnode", Mock(netnode=lambda *_: node))
    local = dict(name="before", comment="", type="")
    monkeypatch.setattr(review, "read", lambda _: local.copy())
    monkeypatch.setattr(review, "write", lambda _, field, value: local.update({field: value}))
    for field in local:
        original = local[field]
        review.review(42, "key", (field, original, "proposal"))
        assert local[field] == "proposal"
        with pytest.raises(ValueError, match="key changed"):
            review.review(42, "other")
        local[field] = "local edit"
        with pytest.raises(ValueError, match="Local edits"):
            review.review(42, "key")
        local[field] = "proposal"
        review.review(42, "key")
        assert local[field] == original
    node.setblob.side_effect = None
    node.setblob.return_value = False
    with pytest.raises(IOError):
        review.review(42, "key", ("name", "before", "replacement"))
    assert local["name"] == "before"


def test_failed_refresh_preserves_guard(monkeypatch):
    import pytest
    from ida_plugin import lumina_review
    from ida_plugin.inspector import _refresh_preview

    local = {}
    _refresh_preview(local, {"name": "shown"}, {"candidates": []})
    edited = {"name": "later edit"}
    with pytest.raises(ValueError, match="offline"):
        _refresh_preview(local, edited, ValueError("offline"))
    monkeypatch.setattr(lumina_review, "read", lambda _: edited)
    with pytest.raises(ValueError, match="Local edits"):
        lumina_review.change(42, "name", local["name"], "replacement")


def test_post_write_read_failure_rolls_back(monkeypatch):
    import pytest
    from unittest.mock import Mock
    from ida_plugin import lumina_review

    state = {"name": "before"}
    monkeypatch.setattr(lumina_review, "read", Mock(side_effect=[state.copy(), IOError("read failed")]))
    monkeypatch.setattr(lumina_review, "write", lambda _, field, value: state.update({field: value}))
    with pytest.raises(IOError, match="read failed"):
        lumina_review.change(42, "name", "before", "changed")
    assert state == {"name": "before"}
