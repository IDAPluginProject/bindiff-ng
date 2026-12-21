"""Exercise #2 without IDA. Shared output directories must isolate every pair."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from bindiff import headless


@pytest.mark.parametrize("shared", [False, True])
def test_identical_basenames(monkeypatch, tmp_path, shared):
    barrier = Barrier(2, timeout=15)

    def export(source, target, **kwargs):
        # Same atomic replacement as the worker. Wait until both exports on
        # both sides are in place before either diff reads its inputs.
        stage = Path(source).with_suffix(".stage")
        stage.write_text(Path(source).read_text())
        stage.replace(target)
        return headless.StageResult(True, "export", target)

    def diff(primary, secondary, output, **kwargs):
        barrier.wait()
        Path(output).write_text(Path(primary).read_text() + Path(secondary).read_text())
        return headless.StageResult(True, "diff", output)

    def compare(label):
        inputs = []
        for side in ("a", "b"):
            source = tmp_path / label / side / "same.exe"
            source.parent.mkdir(parents=True)
            source.write_text(label + side)
            inputs.append(str(source))
        output = tmp_path / (label + ".BinDiff")
        result = headless.pipeline(*inputs, str(output),
                                   work_dir=None if shared else str(tmp_path / label))
        assert result.ok
        return output.read_text()

    monkeypatch.setattr(headless, "export", export)
    monkeypatch.setattr(headless, "diff", diff)
    with ThreadPoolExecutor(max_workers=2) as pool:
        runs = list(pool.map(compare, ("x", "y")))
    expected = ["xaxb", "yayb"]
    assert runs == expected
