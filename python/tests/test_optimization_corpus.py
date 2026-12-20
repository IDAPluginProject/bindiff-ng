"""Exercise corpus setup failure paths without downloads, compilers or IDA."""
import os
from pathlib import Path
import shutil
import subprocess

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "tools/scripts/optimization_corpus.sh"
pytestmark = pytest.mark.skipif(os.name != "posix" or not shutil.which("bash"),
                                reason="corpus generation uses a POSIX shell")


def test_refuses_existing_output(tmp_path):
    before = tmp_path / "reference.csv"
    before.write_text("original")
    result = subprocess.run(["bash", SCRIPT, tmp_path], capture_output=True)
    assert result.returncode != 0
    assert before.read_text() == "original"


def test_rejects_changed_archive_before_unpacking(tmp_path):
    if not shutil.which("shasum"):
        pytest.skip("requires shasum")
    curl = tmp_path / "curl"
    curl.write_text('#!/bin/sh\nprintf corrupted > "$4"\n')
    curl.chmod(0o755)
    output = tmp_path / "corpus"
    result = subprocess.run(
        ["bash", SCRIPT, output], capture_output=True, text=True,
        env=dict(os.environ, LLVM=str(tmp_path), PATH=f"{tmp_path}:{os.environ['PATH']}"))
    assert result.returncode != 0
    assert "FAILED" in result.stdout
    assert not (output / "sysroot").exists()
