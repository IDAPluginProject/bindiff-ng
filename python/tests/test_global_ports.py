from types import SimpleNamespace as NS

from ida_plugin.global_ports import candidates, safe_destination


def test_global_requires_independent_hits_and_no_competing_mapping():
    refs = {20: (500, "size"), 21: (500, "size"), 22: (600, "count")}
    live = {10: [100], 11: [100], 12: [200]}
    pairs = [(10, 20), (11, 21)]
    def plan(p):
        return candidates(p, refs, live.get)
    assert plan(pairs) == [(100, "size", (10, 11))]
    assert not plan(pairs[:1] * 2)
    assert not plan(pairs + [(12, 20)])
    assert not plan(pairs + [(11, 22)])
    live[11] = [100, 200]
    assert not plan(pairs)


def test_skip_user_named_or_non_data_locations():
    api = NS(get_flags=lambda ea: 1, is_data=bool, is_head=bool,
             has_user_name=lambda flags: False, get_name=lambda ea: "",
             get_func=lambda ea: None)
    assert safe_destination(api, 50)
    api.has_user_name = bool
    assert not safe_destination(api, 50)
    api.has_user_name = lambda flags: False
    api.get_name = lambda ea: "important"
    assert not safe_destination(api, 50)
    api.get_name = lambda ea: "dword_123"
    assert safe_destination(api, 50)
    api.is_data = lambda flags: False
    assert not safe_destination(api, 50)


def test_export_annotation_needs_matching_operand_and_writable_data():
    from bindiff._pb.binexport2_pb2 import BinExport2
    from ida_plugin.global_ports import named_references

    proto = BinExport2()
    proto.section.add(address=500, size=8, flag_w=True, flag_x=False)
    proto.instruction.add(address=20, operand_index=[0])
    proto.operand.add(expression_index=[0])
    expr = proto.expression.add(symbol="count", immediate=500)
    proto.string_table.append("count")
    proto.comment.add(instruction_index=0, string_table_index=0,
                      type=proto.Comment.GLOBAL_REFERENCE)
    proto.data_reference.add(instruction_index=0, address=500)
    assert named_references(proto) == {20: (500, "count")}
    expr.immediate = 501
    assert not named_references(proto)
    expr.immediate = 500
    proto.section[0].flag_x = True
    assert not named_references(proto)
    proto.section[0].flag_x = False
    proto.data_reference.add(instruction_index=0, address=504)
    assert not named_references(proto)


def test_global_review_requires_consent_and_rechecks_destination(monkeypatch, tmp_path):
    import sys
    from unittest.mock import Mock

    from bindiff._pb.binexport2_pb2 import BinExport2
    from ida_plugin import controller, global_ports

    proto = BinExport2()
    proto.meta_information.executable_id = "a" * 64
    export = tmp_path / "source.BinExport"
    export.write_bytes(proto.SerializeToString())
    database = NS(path="dummy", files=lambda: [None, NS(hash="a" * 64)],
                  matches=lambda: [NS(id=7, manual=True)],
                  instruction_matches_for=lambda ids: {7: [(10, 20), (11, 21), (12, 22)]})
    api = NS(get_flags=lambda ea: 1, is_code=bool, is_head=bool, is_data=bool, get_func=lambda ea: None,
             has_user_name=lambda flags: False, get_name=lambda ea: "",
             SN_CHECK=0, SN_NOWARN=1, set_name=Mock(return_value=True))
    ui = NS(ASKBTN_YES=1, ASKBTN_NO=0, ASKBTN_CANCEL=-1, ask_yn=lambda *args: 0)
    monkeypatch.setitem(sys.modules, "idaapi", api)
    refs = {10: [100], 11: [100], 12: [200]}
    monkeypatch.setitem(sys.modules, "idautils", NS(DataRefsFrom=refs.get))
    monkeypatch.setitem(sys.modules, "ida_kernwin", ui)
    monkeypatch.setitem(sys.modules, "ida_nalt", NS(retrieve_input_file_md5=bytes,
                                                   retrieve_input_file_sha256=bytes))
    monkeypatch.setattr(controller, "primary_warning", lambda *args: "")
    monkeypatch.setattr(global_ports, "named_references",
                        lambda proto: {20: (500, "size"), 21: (500, "size"), 22: (600, "other")})
    assert global_ports.review_globals(database, export, [7]) == 0
    api.set_name.assert_not_called()

    def create_user_name(*args):
        api.has_user_name = lambda flags: True
        return 1

    ui.ask_yn = create_user_name
    assert global_ports.review_globals(database, export, [7]) == 0
    api.set_name.assert_not_called()
    api.has_user_name = lambda flags: False
    # A witness disappears or a different global now points at this destination.
    for changed, targets in ((10, []), (12, [100])):
        old = refs[changed]

        def change_refs(*args):
            refs[changed] = targets
            return 1

        ui.ask_yn = change_refs
        assert global_ports.review_globals(database, export, [7]) == 0
        api.set_name.assert_not_called()
        refs[changed] = old

    ui.ask_yn = lambda *args: 1
    assert global_ports.review_globals(database, export, [7]) == 1
    api.set_name.assert_called_once_with(100, "size", api.SN_NOWARN)
