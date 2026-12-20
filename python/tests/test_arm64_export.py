"""A partially analyzed database must never enter the calibration corpus."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

script = Path(__file__).resolve().parents[2] / "tools/scripts/arm64_export.py"
spec = importlib.util.spec_from_file_location("arm64_export", script)
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


@pytest.mark.parametrize("completed,empty", [(False, False), (False, True), (True, False)])
def test_no_export_on_cancel_or_pending_queue(completed, empty):
    auto = SimpleNamespace(auto_wait=lambda: completed, auto_is_ok=lambda: empty)
    with pytest.raises(RuntimeError):
        driver.export_when_ready(auto, lambda: pytest.fail("partial export"))


def test_export_after_queue_drain():
    events = []
    auto = SimpleNamespace(auto_wait=lambda: events.append("wait") or True,
                           auto_is_ok=lambda: events.append("empty") or True)
    driver.export_when_ready(auto, lambda: events.append("export"))
    assert events == ["wait", "empty", "export"]


@pytest.mark.parametrize("fail", [False, True])
def test_scoped_retry_preserves_initial_discovery_and_restores_flags(fail):
    queue = iter([0xeeef88, 0xef793d, 0xf3c000])
    seen = []
    state = [31]

    def advance():
        seen.append(state[0])
        if fail and state[0] == 27:
            raise RuntimeError("cancel")
        return len(seen) < 3

    with_scope = lambda: driver.run_steps(
        advance, lambda: next(queue), lambda flags: state.__setitem__(0, flags),
        31, 4, True)
    if fail:
        with pytest.raises(RuntimeError):
            with_scope()
        assert seen == [31, 27]
    else:
        with_scope()
        assert seen == [31, 27, 31]
    assert state == [31]


def test_unrelated_binary_keeps_default_analysis():
    driver.run_steps(lambda: False, lambda: pytest.fail("unexpected scope"),
                     lambda flags: pytest.fail("unexpected flag change"), 31, 4, False)


def test_drain_restores_flags_even_when_last_address_inside_scope():
    flags = []
    driver.run_steps(lambda: False, lambda: 0xef0000, flags.append, 31, 4, True)
    assert flags == [27, 31]
