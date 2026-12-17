"""Matching profiles shared by the workbench and its fresh worker process."""

import math

import bindiff

FUNCTION = "function_matching"
BLOCK = "basic_block_matching"
FEATURE = "function: feature "


def preset_config(name: str) -> dict:
    """Return a fresh, ordered selection independent of local overrides."""
    if name not in ("Default", "Experimental"):
        raise ValueError(f"Unknown built-in preset: {name}")
    defaults = bindiff.get_default_config()
    steps = defaults[FUNCTION]
    if name == "Experimental":
        # Mirror docs/callee-matching.json without requiring a source checkout.
        names = [step["name"] for step in steps]
        steps.insert(names.index("function: address sequence"),
                     {"name": "function: code similarity", "confidence": 0.6})
        index = names.index("function: hash matching")
        steps.insert(index + 1, {"name": "function: hash matching (callees inlined)",
                                 "confidence": 1.0})
        steps.insert(index, {"name": "function: hash matching (with callees)",
                             "confidence": 1.0})
    return {FUNCTION: steps, BLOCK: defaults[BLOCK]}


def catalog() -> dict:
    """Include the remaining registered steps and bundled sidecar producers."""
    from .asm2vec import FEATURE_ASM2VEC
    from .metadata import FEATURE_CALLEE_SEQUENCE, FEATURE_CONSTANTS, FEATURE_FRAME
    from .metadata_embedding import FEATURE_MNEMONIC_HISTOGRAM

    config = preset_config("Experimental")
    config[FUNCTION].extend([
        {"name": "function: edges proximity MD index", "confidence": 0.7},
        {"name": "function: call sequence matching(sequence)", "confidence": 0.0},
    ])
    for feature in (FEATURE_FRAME, FEATURE_CALLEE_SEQUENCE, FEATURE_CONSTANTS,
                    FEATURE_MNEMONIC_HISTOGRAM, FEATURE_ASM2VEC):
        config[FUNCTION].append({"name": FEATURE + feature, "confidence": 0.9})
    return config


def validate_config(config: dict) -> None:
    """Reject broken selections before passing them to the native matcher."""
    if not isinstance(config, dict) or set(config) != {FUNCTION, BLOCK}:
        raise ValueError("Supply only the function and basic block matching lists")
    for key, registered in catalog().items():
        if not isinstance(config[key], list) or not config[key]:
            raise ValueError(f"Enable at least one algorithm in {key}")
        known = {step["name"] for step in registered}
        seen = set()
        for step in config[key]:
            if not isinstance(step, dict) or set(step) != {"name", "confidence"}:
                raise ValueError(f"Expected a name and confidence in {key}")
            name = step["name"]
            if not isinstance(name, str) or not name or "\0" in name:
                raise ValueError(f"Invalid algorithm name in {key}")
            # The engine creates a step for each named sidecar feature.
            if name not in known:
                suffix = name[len(FEATURE):]
                if (key != FUNCTION or not name.startswith(FEATURE)
                        or not suffix or suffix != suffix.strip()):
                    raise ValueError(f"Unknown matching algorithm: {name}")
            if name in seen:
                raise ValueError(f"Duplicate matching algorithm: {name}")
            seen.add(name)
            confidence = step["confidence"]
            if type(confidence) not in (int, float) or not 0 <= confidence <= 1:
                raise ValueError(f"Confidence for {name} must be between 0 and 1")


def identify_preset(config: dict) -> str:
    """Compare ordered matching lists, allowing protobuf float round trips."""
    for preset in ("Default", "Experimental"):
        if all(len(config[key]) == len(steps) and all(
                a["name"] == b["name"] and math.isclose(
                    a.get("confidence", 0), b.get("confidence", 0), abs_tol=1e-7)
                for a, b in zip(config[key], steps))
               for key, steps in preset_config(preset).items()):
            return preset
    return "Custom"
