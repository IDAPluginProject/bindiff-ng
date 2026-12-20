"""IDA GUI probe invoked by download_smoke.py on a disposable IDB."""
import json
from pathlib import Path
import sys
import traceback
from unittest.mock import patch

import ida_auto
import ida_kernwin
import ida_nalt
import ida_pro

tmp = Path(__file__).resolve().parent
proof = tmp / "observed.txt"
try:
    expected = json.loads((tmp / "expected.json").read_text())
    sys.path.insert(0, expected["python"])
    from ida_plugin import bindiff_plugin

    ida_auto.auto_wait()
    plugin = None
    if bindiff_plugin.ACTION_LOAD not in ida_kernwin.get_registered_actions():
        plugin = bindiff_plugin.PLUGIN_ENTRY()
        plugin.init()
        assert bindiff_plugin.ACTION_LOAD in plugin._registered
    result = str(tmp / "comparison.BinDiff")
    # Installed plugins may already own the action. Observe the session
    # that actually receives it while calling the real open implementation.
    session_type = bindiff_plugin.DiffSession
    with (patch.object(ida_kernwin, "ask_file", return_value=result) as picker,
          patch.object(session_type, "open_result", autospec=True,
                       side_effect=session_type.open_result) as opened):
        assert ida_kernwin.process_ui_action(bindiff_plugin.ACTION_LOAD)
        picker.assert_called_once()
        opened.assert_called_once()
        session = opened.call_args.args[0]
    assert session.is_open and session.meta.path == result
    assert ida_kernwin.find_widget("BinDiff") is not None
    db = session.controller.database
    digest = ida_nalt.retrieve_input_file_md5().hex()
    assert db.files()[0].hash.lower() == digest
    assert len(db) == session.meta.matched == expected["matches"]
    pair = expected["pair"]
    row = db.match_by_id(pair["id"])
    assert row.manual and row.address_primary == int(pair["address_primary"], 16)
    assert row.address_secondary == int(pair["address_secondary"], 16)
    assert row.basic_blocks == len(expected["blocks"])
    assert row.instructions == len(expected["instructions"])
    assert sorted(map(list, db.basic_block_matches(row.id))) == expected["blocks"]
    assert sorted(map(list, db.instruction_matches(row.id))) == expected["instructions"]
    proof.write_text(f"IDA {ida_kernwin.get_kernel_version()} opened {len(db)} matches, "
                     f"primary {digest}, manual {row.address_primary:#x} → {row.address_secondary:#x}, "
                     f"{row.basic_blocks} blocks, {row.instructions} instructions")
    if plugin:
        plugin.term()
except Exception:
    proof.write_text(traceback.format_exc())
    ida_pro.qexit(1)
ida_pro.qexit(0)
