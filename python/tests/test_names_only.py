"""Exercise the real action without opening a user's database."""
import runpy
import sys
from types import SimpleNamespace
from unittest.mock import Mock

from bindiff import ida_env
from ida_plugin import bindiff_plugin, porting


def test_names_only_skips_all_non_name_writes(monkeypatch):
    monkeypatch.setattr(ida_env, "qt_widgets_usable", lambda: True)
    for name in ("ida_kernwin", "ida_nalt", "ida_idaapi"):
        monkeypatch.setitem(sys.modules, name, SimpleNamespace(
            action_handler_t=object, plugin_t=object, PLUGIN_PROC=1, PLUGIN_FIX=2))
    plugin = runpy.run_path(bindiff_plugin.__file__)["BinDiffPlugin"]()
    plugin._allowed = lambda action: True
    plugin._report = Mock()
    controller = Mock()
    controller.matches_for.return_value = [
        SimpleNamespace(id=i, address_primary=i, name_primary="old",
                        name_secondary=f"new{i}", similarity=s, confidence=c)
        for i, s, c in [(1, 1, 1), (2, .1, 1), (3, 1, 0), (4, 1, 1)]
    ]
    plugin.session = SimpleNamespace(controller=controller, is_open=True,
                                     history=SimpleNamespace(active=lambda: True),
                                     selected_ids=(1, 2, 3, 4), note_ports=Mock())
    # The current IDB differs from the diff, and SN_FORCE disambiguates a collision.
    names = {1: "hand_edit", 4: "old"}
    monkeypatch.setitem(sys.modules, "ida_name", SimpleNamespace(get_name=names.get))

    def apply_name(ea, value):
        if ea != 1:
            return False
        names[ea] = value + "_1"
        return True

    rename = Mock(side_effect=apply_name)
    monkeypatch.setattr(porting, "_ida_rename", rename)
    # No export file, type, stack or comment APIs are supplied.
    plugin._port_names_only()
    controller.matches_for.assert_called_once_with([1, 2, 3, 4])
    assert [call.args for call in rename.call_args_list] == [(1, "new1"), (4, "new4")]
    written = controller.record_ported_names.call_args.args[0]
    assert [port.match_id for port in written] == [1]
    ledger = plugin.session.note_ports.call_args.args[0]
    assert written[0].new_name == "new1_1"
    assert ledger.entry(1).old_name == "hand_edit"
    assert ledger.entry(1).new_name == "new1_1"
