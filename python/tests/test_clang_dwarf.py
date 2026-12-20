"""Small DWARF fixtures model Debian's reduced Clang debug information."""

import importlib.util
import sqlite3
from pathlib import Path

import pytest

script = Path(__file__).resolve().parents[2] / "tools/scripts/clang_dwarf.py"
spec = importlib.util.spec_from_file_location("clang_dwarf", script)
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)


def test_build_id_and_executable_address_range_must_agree():
    image = """[12] .text PROGBITS 1000 1000 0100 00 AX 0 0 16
    Build ID: abcd"""
    debug = image.replace("PROGBITS", "NOBITS") + """
    [29] .debug_info PROGBITS 0000 0000 0100 00 C 0 0 8"""
    assert oracle.validate(image, debug) == ("abcd", range(0x1000, 0x1100))
    assert oracle.validate(image.replace("AX", "AXR"), debug.replace("AX", "AXR")) == (
        "abcd", range(0x1000, 0x1100))
    for bad in (debug.replace("abcd", "ef01"), debug.replace("1000", "2000"),
                debug.replace("0100", "0200"), debug.replace("AX", "A"),
                debug.replace(".debug_info", ".comment")):
        with pytest.raises(ValueError):
            oracle.validate(image, bad)
    with pytest.raises(ValueError, match="stripped"):
        oracle.validate(image + "\n[25] .symtab SYMTAB", debug)


def test_dwarf_excludes_inlines_tombstones_aliases_and_duplicate_linkage():
    dump = ['0x01: DW_TAG_compile_unit', ' DW_AT_name ("clang/lib/Test.cpp")']
    for address in (0, 0x1010, 0x1020, 0x1030, 0x1040, 0x1050, 0x1100):
        dump += ["0x10:   DW_TAG_subprogram", f" DW_AT_low_pc ({address:#x})",
                 f" DW_AT_high_pc ({address + 8:#x})",
                 ' DW_AT_abstract_origin (0x00012345 "test")',
                 "0x20:     DW_TAG_inlined_subroutine", ' DW_AT_name ("inner")']
    symbols = [
        " 4: 1010 8 FUNC LOCAL DEFAULT 12 _Z4testi",
        " 5: 1020 8 FUNC LOCAL DEFAULT 12 _Z4testv",
        " 6: 1020 8 FUNC LOCAL DEFAULT 12 _alias",
        " 7: 1030 8 FUNC LOCAL DEFAULT 12 _dup",
        " 8: 1040 8 FUNC LOCAL DEFAULT 12 _dup",
        " 9: 1050 8 FUNC LOCAL DEFAULT 12 _Z4testd",
        " 10: 1100 8 FUNC LOCAL DEFAULT 12 _out",
    ]
    identities = oracle.identities(dump, symbols, range(0x1000, 0x1100))
    assert identities == {("clang/lib/Test.cpp", "test", "_Z4testi"): 0x1010,
                          ("clang/lib/Test.cpp", "test", "_Z4testd"): 0x1050}


def test_scoring_requires_consistent_masked_results(tmp_path):
    path = tmp_path / "result.BinDiff"
    with sqlite3.connect(path) as db:
        db.executescript("""
            CREATE TABLE file (id, hash);
            INSERT INTO file VALUES (1, 'abc'), (2, 'def');
            CREATE TABLE function (address1, address2, name1, name2, algorithm);
            CREATE TABLE functionalgorithm (id, name);
            INSERT INTO functionalgorithm VALUES (1, 'function: hash matching');
            INSERT INTO function VALUES
                (1, 11, 'sub_1', 'sub_B', 1), (2, 13, '', '', 1),
                (4, 12, '', '', 1), (5, 15, '', '', 1);
        """)
    labels = tmp_path / "labels.csv"
    assert oracle.score(path, ("abc", "def"), {1: 11, 2: 12, 3: 13}, labels) == {
        "agree": 1, "conflict_both": 1, "conflict_secondary": 1, "unscored": 1}
    for bad in ({}, {1: 11, 2: 11}):
        with pytest.raises(ValueError, match="reference"):
            oracle.score(path, ("abc", "def"), bad, labels)
    with pytest.raises(ValueError, match="hash"):
        oracle.score(path, ("def", "abc"), {1: 11}, labels)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE function SET name1='revealed'")
    with pytest.raises(ValueError, match="name"):
        oracle.score(path, ("abc", "def"), {1: 11}, labels)


@pytest.mark.parametrize("unmasked", [0, 1, None])
def test_main_refuses_either_named_export_or_zero_reference(
        tmp_path, monkeypatch, unmasked):
    BinExport2 = pytest.importorskip('bindiff._pb.binexport2_pb2').BinExport2

    paths = []
    for i in (0, 1):
        export = BinExport2()
        export.meta_information.executable_id = str(i)
        vertex = export.call_graph.vertex.add(address=0x1000 + i)
        if i == unmasked:
            if i == 0:
                vertex.mangled_name = "_Z4testv"
            else:
                vertex.demangled_name = "test()"
        dest = tmp_path / f"{i}.BinExport"
        dest.write_bytes(export.SerializeToString())
        paths.append(str(dest))

    def fake_elf(image, debug):
        address = 0x1000 + int(image.name)
        if unmasked is None:
            address += 0x100000  # A slide must not be guessed.
        return {("clang/Test.cpp", "test", "_Z4testv"): address}, {
            "sha256": image.name}

    monkeypatch.setattr(oracle, "read_elf", fake_elf)
    monkeypatch.setattr("sys.argv", ["clang_dwarf.py", "0", "1", "left", "right",
                                     "--exports", *paths])
    with pytest.raises(ValueError, match="names" if unmasked is not None else "no common"):
        oracle.main()


def test_read_elf_rejects_empty_dwarf_even_when_headers_match(tmp_path, monkeypatch):
    binary = tmp_path / "image"
    binary.write_bytes(b"stripped")
    headers = "[12] .text PROGBITS 1000 1000 0100 00 AX 0 0 16\nBuild ID: abcd"
    debug = headers + "\n[29] .debug_info PROGBITS 0000 0000 0100 00 C 0 0 8"
    outputs = iter([headers, debug, ""])
    monkeypatch.setattr(oracle.subprocess, "check_output", lambda *a, **k: next(outputs))
    monkeypatch.setattr(oracle, "tool", lambda _: "echo")
    with pytest.raises(ValueError, match="no unambiguous subprograms"):
        oracle.read_elf(binary, tmp_path / "image.debug")


def test_truth_hash_covers_exact_csv(tmp_path, monkeypatch, capsys):
    import hashlib
    import json

    dest = tmp_path / "truth.csv"
    monkeypatch.setattr(oracle, "read_elf", lambda image, debug: (
        {("unit", "foo", "foo"): 10}, {"sha256": image.name}))
    monkeypatch.setattr("sys.argv", ["clang_dwarf.py", "0", "1", "left", "right",
                                     "--truth", str(dest)])
    oracle.main()
    metadata = json.loads(capsys.readouterr().out)
    assert metadata["reference_sha256"] == hashlib.sha256(dest.read_bytes()).hexdigest()
