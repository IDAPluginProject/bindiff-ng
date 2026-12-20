"""The side-by-side graph model runs outside IDA."""
from pathlib import Path

from ida_plugin.paired_graph import load_graph, changed_addresses, Line

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "insider"


def test_real_export_includes_edges_and_operands():
    blocks, edges = load_graph(FIXTURE / "insider_gcc.BinExport", 0x401000)
    assert edges and all(a in blocks and b in blocks for a, b in edges)
    assert "ebp" in blocks[0x401000][1].text


def test_only_aligned_nonrelocated_operands_are_highlighted():
    left = {1: [Line(1, "mov", ("[r8-16]",)), Line(2, "call", None)]}
    right = {5: [Line(5, "mov", ("[r8+24]",)), Line(6, "call", None)]}
    assert changed_addresses(left, right, [(1, 5), (2, 6)]) == ({1}, {5})
    assert changed_addresses(left, right, []) == (set(), set())


def test_changed_indexed_operand_from_export():
    from bindiff.binexport import _load_pb2
    from ida_plugin.paired_graph import _line

    proto = _load_pb2().BinExport2()
    expr = proto.Expression
    proto.mnemonic.add(name="movups")
    instruction = proto.instruction.add(mnemonic_index=0, operand_index=[0])
    proto.operand.add(expression_index=[0, 1, 2, 3, 4])
    proto.expression.add(type=expr.DEREFERENCE)
    proto.expression.add(type=expr.OPERATOR, symbol="+", parent_index=0)
    proto.expression.add(type=expr.REGISTER, symbol="r8", parent_index=1)
    proto.expression.add(type=expr.REGISTER, symbol="rcx", parent_index=1)
    displacement = proto.expression.add(type=expr.IMMEDIATE_INT, immediate=16,
                                        parent_index=1)
    a = _line(proto, instruction, 1)
    displacement.immediate = 24
    b = _line(proto, instruction, 2)
    assert b.text == "movups [r8 + rcx + 0x18]"
    assert changed_addresses({1: [a]}, {2: [b]}, [(1, 2)]) == ({1}, {2})
    displacement.is_relocation = True
    assert _line(proto, instruction, 2).operands is None


def test_export_identity_checked_even_on_cache_hit():
    import pytest

    path = FIXTURE / "insider_gcc.BinExport"
    load_graph(path, 0x401000, "9B3B53F2A793E175244C9D1F8F6ACFBA")
    with pytest.raises(ValueError, match="does not verify"):
        load_graph(path, 0x401000, "wrong")


def test_same_prefix_with_different_parent_positions():
    import pytest
    from bindiff.binexport import _load_pb2
    from ida_plugin.paired_graph import _line

    proto = _load_pb2().BinExport2()
    expr = proto.Expression
    proto.mnemonic.add(name="mov")
    instruction = proto.instruction.add(mnemonic_index=0, operand_index=[0])
    proto.operand.add(expression_index=list(range(6)))
    proto.expression.add(type=expr.OPERATOR, symbol="+")
    proto.expression.add(type=expr.OPERATOR, symbol="*", parent_index=0)
    proto.expression.add(type=expr.REGISTER, symbol="r8", parent_index=1)
    proto.expression.add(type=expr.REGISTER, symbol="rcx", parent_index=1)
    factor = proto.expression.add(type=expr.IMMEDIATE_INT, immediate=4, parent_index=1)
    proto.expression.add(type=expr.REGISTER, symbol="rbx", parent_index=0)
    a = _line(proto, instruction, 1)
    factor.parent_index = 0
    b = _line(proto, instruction, 2)
    assert changed_addresses({1: [a]}, {2: [b]}, [(1, 2)]) == ({1}, {2})
    factor.parent_index = 5
    with pytest.raises(ValueError, match="Malformed operand parent"):
        _line(proto, instruction, 2)


def test_graph_replacement_with_preserved_timestamp(tmp_path):
    import os
    from bindiff.binexport import _load_pb2

    path = tmp_path / "graph.BinExport"
    proto = _load_pb2().BinExport2()
    proto.mnemonic.add(name="mov")
    proto.instruction.add(address=2**64 - 4, raw_bytes=b"xx")
    proto.instruction.add(raw_bytes=b"yy")
    proto.basic_block.add().instruction_index.add(begin_index=0, end_index=2)
    proto.flow_graph.add(entry_basic_block_index=0, basic_block_index=[0])
    path.write_bytes(proto.SerializeToString())
    entry = 2**64 - 4
    lines = load_graph(path, entry)[0][entry]
    assert [line.address for line in lines] == [entry, entry + 2]
    replacement = tmp_path / "new"
    proto.mnemonic[0].name = "add"
    replacement.write_bytes(proto.SerializeToString())
    os.utime(replacement, ns=(0, path.stat().st_mtime_ns))
    replacement.replace(path)
    assert load_graph(path, entry)[0][entry][0].mnemonic == "add"


def test_implicit_graph_entry_after_unrelated_instructions(tmp_path):
    from bindiff.binexport import _load_pb2

    path = tmp_path / "implicit.BinExport"
    proto = _load_pb2().BinExport2()
    proto.mnemonic.add(name="mov")
    proto.instruction.add(address=50, raw_bytes=b"x")
    proto.instruction.add(address=100, raw_bytes=b"xx")
    proto.instruction.add(raw_bytes=b"xyz")
    proto.instruction.add(raw_bytes=b"y")
    proto.basic_block.add().instruction_index.add(begin_index=3)
    proto.flow_graph.add(entry_basic_block_index=0, basic_block_index=[0])
    path.write_bytes(proto.SerializeToString())
    assert load_graph(path, 105)[0][105][0].address == 105
