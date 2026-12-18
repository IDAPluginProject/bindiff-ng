"""Round trips through IDA's own settings and comparison entry point."""

import json
import runpy
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from bindiff import matching
from ida_plugin import matching_settings as settings

pytestmark = pytest.mark.requires_extension


@pytest.fixture
def path(tmp_path, monkeypatch, bindiff_module):
    monkeypatch.setitem(sys.modules, "ida_diskio",
                        SimpleNamespace(get_user_idadir=lambda: str(tmp_path)))
    previous = bindiff_module.get_config()
    yield tmp_path / "cfg" / "bindiff-ng-matching.json"
    bindiff_module.set_config(previous)


def customized():
    config = matching.preset_config("Default")
    config["function_matching"].reverse()
    return config


def test_first_run_inherits_effective_config(path, bindiff_module):
    config = customized()
    config["basic_block_matching"][-1].pop("confidence")
    original = bindiff_module.get_config
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(bindiff_module, "get_config", lambda: dict(original(), **config))
        loaded = settings.load(pytest.fail)
    assert loaded.preset == "Custom"
    assert loaded.config == loaded.custom == customized()
    assert not path.exists()


def test_persist_custom_across_preset_switch_and_reset(path, bindiff_module):
    custom = customized()
    bindiff_module.set_config({"num_threads": 3})
    settings.save("Custom", custom, None)
    assert settings.load(pytest.fail).config == custom
    experimental = matching.preset_config("Experimental")
    settings.save("Experimental", experimental, custom)
    assert bindiff_module.get_config()["num_threads"] == 3
    assert bindiff_module.get_config()["function_matching"] == experimental["function_matching"]
    assert "num_threads" not in path.read_text()
    bindiff_module.reset_config()
    loaded = settings.load(pytest.fail)
    assert loaded.config == experimental
    assert loaded.custom == custom


@pytest.mark.parametrize("broken", ["{", "null", '{"preset":"Unknown"}',
                                    '{"preset":"Custom","custom":{}}'])
def test_invalid_selection_falls_back_and_warns(path, broken):
    path.parent.mkdir()
    path.write_text(broken)
    warnings = []
    assert settings.load(warnings.append).config == matching.preset_config("Default")
    assert warnings and path.read_text() == broken


def test_write_failure_keeps_previous_selection(path, monkeypatch, bindiff_module):
    settings.save("Default", matching.preset_config("Default"), None)
    before = path.read_bytes()
    monkeypatch.setattr(Path, "replace", Mock(side_effect=OSError("read-only")))
    with pytest.raises(OSError, match="read-only"):
        settings.save("Custom", customized(), None)
    assert path.read_bytes() == before
    assert list(path.parent.iterdir()) == [path]
    assert matching.identify_preset(bindiff_module.get_config()) == "Default"


@pytest.mark.parametrize("seed", [None, "keep.BinDiff"])
def test_plugin_starts_worker_with_persisted_lists(path, monkeypatch, bindiff_module, seed):
    from bindiff import ida_env

    config = matching.preset_config("Experimental")
    steps = config[matching.FUNCTION]
    next(s for s in steps if s["name"] == matching.CODE_SIMILARITY)["forward_subgroups"] = False
    steps.insert(1, {"name": matching.SUBGROUP_FORWARDING, "confidence": 0.0})
    settings.save("Custom", config, None)
    bindiff_module.reset_config()
    monkeypatch.setattr(ida_env, "qt_widgets_usable", lambda: True)
    monkeypatch.setitem(sys.modules, "ida_idaapi",
                        SimpleNamespace(plugin_t=object, PLUGIN_PROC=1, PLUGIN_FIX=2))
    monkeypatch.setitem(sys.modules, "ida_kernwin", SimpleNamespace(
        action_handler_t=object, MFF_FAST=1, MFF_WRITE=2, warning=pytest.fail))
    monkeypatch.setitem(sys.modules, "ida_nalt", SimpleNamespace())
    plugin_path = Path(__file__).resolve().parents[1] / "ida_plugin/bindiff_plugin.py"
    cls = runpy.run_path(str(plugin_path))["BinDiffPlugin"]
    plugin = object.__new__(cls)
    plugin.session = Mock()
    plugin._the_workbench = Mock()
    plugin._report = Mock()
    thread = Mock()
    monkeypatch.setattr("threading.Thread", thread)
    plugin._start_compare("test", "a", "b", "out", seed)
    argv = thread.call_args.kwargs["args"][0]
    assert json.loads(argv[argv.index("--matching-json") + 1]) == config
    assert ("--keep" in argv) == bool(seed)
