"""The workbench owns its selection separately from the shared BinDiff config."""

import json
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Optional

import bindiff
from bindiff import matching


@dataclass
class Selection:
    preset: str
    config: dict
    custom: Optional[dict]


def _path() -> Path:
    import ida_diskio

    directory = ida_diskio.get_user_idadir()
    if not directory:
        raise OSError("IDA's user directory is unavailable")
    return Path(directory) / "cfg" / "bindiff-ng-matching.json"


def load(warn) -> Selection:
    """Inherit effective matching steps until the user saves a selection."""
    try:
        path = _path()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            current = bindiff.get_config()
            config = {key: [dict({"confidence": 0}, **step) for step in current[key]]
                      for key in (matching.FUNCTION, matching.BLOCK)}
            matching.validate_config(config)
            preset = matching.identify_preset(config)
            return Selection(preset, config, config if preset == "Custom" else None)

        if not isinstance(data, dict):
            raise ValueError("Expected a matching settings object")
        preset = data.get("preset")
        custom = data.get("custom")
        if custom is not None or preset == "Custom":
            matching.validate_config(custom)
        config = custom if preset == "Custom" else matching.preset_config(preset)
        return Selection(preset, config, custom)
    except (ValueError, OSError) as exc:
        warn(f"Could not load BinDiff matching settings. Using Default.\n{exc}")
        return Selection("Default", matching.preset_config("Default"), None)


def save(preset: str, config: dict, custom: Optional[dict]) -> None:
    """Commit the host and on-disk choices together or restore the old values."""
    matching.validate_config(config)
    if preset == "Custom":
        custom = config
    elif matching.identify_preset(config) != preset:
        raise ValueError("Selected algorithms do not match the preset")
    if custom is not None:
        matching.validate_config(custom)
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True)
    previous = bindiff.get_config()
    tmp = NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False)
    try:
        with tmp:
            json.dump({"preset": preset, "custom": custom}, tmp, indent=2)
        bindiff.set_config({**previous, **config})
        try:
            Path(tmp.name).replace(path)
        except OSError:
            bindiff.set_config(previous)
            raise
    finally:
        Path(tmp.name).unlink(missing_ok=True)
