"""Holdout labels must be independent of IDA and one-to-one."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools/scripts"))
from lumina_heldout import labels


def test_only_unique_text_labels_excluding_harness():
    output = """
    00000000 T __mh_execute_header
    00000004 T _main
    00000008 t _stbi_load
    0000000c T _stbi_free
    00000010 t _alias
    00000010 t _same_address
    00000014 t _duplicate
    00000018 t _duplicate
    00000020 D _data
             U _printf
    """
    assert labels(output.splitlines()) == {"_stbi_load": 8, "_stbi_free": 12}
