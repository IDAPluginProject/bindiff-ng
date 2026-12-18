"""The UI catalogue and native engine must agree on names and order."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from bindiff import matching

ROOT = Path(__file__).resolve().parents[2]
FUNCTION = "function_matching"
BLOCK = "basic_block_matching"
pytestmark = pytest.mark.requires_extension


def test_presets_match_compiled_defaults_and_published_profile(bindiff_module):
    defaults = bindiff_module.get_default_config()
    expected = {key: defaults[key] for key in (FUNCTION, BLOCK)}
    assert matching.preset_config("Default") == expected
    expected.update(json.loads((ROOT / "docs/callee-matching.json").read_text()))
    assert matching.preset_config("Experimental") == expected
    assert matching.identify_preset(defaults) == "Default"
    expected[FUNCTION][0]["confidence"] -= 1e-8
    assert matching.identify_preset(expected) == "Experimental"
    expected[BLOCK].reverse()
    assert matching.identify_preset(expected) == "Custom"
    with pytest.raises(ValueError):
        matching.preset_config("Custom")


def test_registered_steps_reach_database(bindiff_module, insider_pair, tmp_path):
    steps = matching.catalog()
    matching.validate_config(steps)
    assert len(steps[FUNCTION]) == 23 + 7  # Fixed steps and shipped sidecar features.
    assert len(steps[BLOCK]) == 18
    db = tmp_path / "all.BinDiff"
    previous = bindiff_module.get_config()
    try:
        bindiff_module.set_config(steps)
        bindiff_module.diff(*map(str, insider_pair), str(db))
    finally:
        bindiff_module.set_config(previous)
    with closing(sqlite3.connect(db)) as conn:
        for key, table in [(FUNCTION, "functionalgorithm"), (BLOCK, "basicblockalgorithm")]:
            rows = conn.execute(f"SELECT name FROM {table} ORDER BY id").fetchall()
            # Two internal steps follow the configurable ones in each table.
            assert [name for name, in rows[:-2]] == [s["name"] for s in steps[key]]


@pytest.mark.parametrize("invalid", [True, "0.1", None, -0.1, 1.1, float("nan"), float("inf")])
def test_invalid_weights(bindiff_module, invalid):
    steps = matching.preset_config("Default")
    steps[FUNCTION][0]["confidence"] = invalid
    with pytest.raises(ValueError):
        matching.validate_config(steps)


def test_validation_rejects_invalid_lists_but_accepts_new_features(bindiff_module):
    steps = matching.preset_config("Default")
    feature = {"name": "function: feature vendor/custom-v1", "confidence": 0}
    matching.validate_config({**steps, FUNCTION: [feature]})
    for invalid in (None, {}, {**steps, "ui": {}}, {**steps, BLOCK: []},
                    {**steps, FUNCTION: [feature, feature]}, {**steps, BLOCK: [feature]},
                    {**steps, FUNCTION: [dict(feature, name="function: feature ")]},
                    {**steps, FUNCTION: [dict(feature, name="function: unknown")]}):
        with pytest.raises(ValueError):
            matching.validate_config(invalid)


def test_subgroup_forwarding_is_explicit_and_ordered(bindiff_module):
    config = matching.preset_config("Experimental")
    step = next(s for s in config[FUNCTION] if s["name"] == "function: code similarity")
    step["forward_subgroups"] = True
    matching.validate_config(config)
    assert matching.identify_preset(config) == "Experimental"
    step["forward_subgroups"] = False
    matching.validate_config(config)
    assert matching.identify_preset(config) == "Custom"
    previous = bindiff_module.get_config()
    try:
        bindiff_module.set_config(config)
        assert bindiff_module.get_config()[FUNCTION] == config[FUNCTION]
    finally:
        bindiff_module.set_config(previous)
    for invalid in (None, 0, "true"):
        step["forward_subgroups"] = invalid
        with pytest.raises(ValueError):
            matching.validate_config(config)
    del step["forward_subgroups"]
    for level in (FUNCTION, BLOCK):
        config[level][0]["forward_subgroups"] = False
        with pytest.raises(ValueError):
            matching.validate_config(config)
        del config[level][0]["forward_subgroups"]
