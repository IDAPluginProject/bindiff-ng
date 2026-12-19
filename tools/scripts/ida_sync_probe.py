"""Run via IDA -A -S on a disposable IDB with a precomputed default comparison.

Set BINDIFF_PORT, BINDIFF_PRIMARY, BINDIFF_SECONDARY to the local workbench
port and export IDs. Requires at least three matched functions. Exits IDA.
"""
import json
import os
from pathlib import Path
import sys
import traceback
from http.client import HTTPConnection
from uuid import uuid4

import ida_auto
import ida_kernwin
import ida_pro

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python"))
from ida_plugin.browser_sync import BrowserSync, function_start

port = int(os.environ["BINDIFF_PORT"])
pair = dict(primary=os.environ["BINDIFF_PRIMARY"], secondary=os.environ["BINDIFF_SECONDARY"])
session = uuid4().hex


def post(path, **extra):
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("POST", path, json.dumps({**pair, **extra}), {"Content-Type": "application/json"})
        response = conn.getresponse()
        result = json.loads(response.read())
        assert response.status == 200, result
        return result
    finally:
        conn.close()


def browser(**extra):
    return post("/api/sync", client="browser", session=session, **extra)


def steps():
    here = ida_kernwin.get_screen_ea()
    matches = post("/api/compare")["matches"]
    import ida_nalt
    print("Sync probe SHA256", (ida_nalt.retrieve_input_file_sha256() or b'').hex())
    side = os.getenv("BINDIFF_SIDE", "primary")
    targets = [(m["id"], int(m["address_" + side], 16)) for m in matches]
    first, second = [(i, ea) for i, ea in targets if function_start(ea) == ea
                     and ea != function_start(here)][:2]
    browser(match=first[0])
    for _ in range(30):
        yield
        if ida_kernwin.get_screen_ea() == first[1]:
            break
    assert ida_kernwin.get_screen_ea() == first[1]
    print("Browser to IDA", first[0], hex(ida_kernwin.get_screen_ea()))
    assert ida_kernwin.jumpto(second[1])
    for _ in range(30):
        yield
        if browser()["match"] == second[0]:
            break
    assert browser()["match"] == second[0]
    print("IDA to browser", hex(ida_kernwin.get_screen_ea()), second[0])
    for _ in range(6):
        yield
    assert browser()["match"] == second[0] and ida_kernwin.get_screen_ea() == second[1]
    print("Sync stable")


def advance():
    try:
        next(probe)
        return 250
    except StopIteration:
        code = 0
    except Exception:
        traceback.print_exc()
        code = 1
    # IDA holds its timer lock during this callback. Unregister the other
    # timer only after the callback has returned.
    def finish():
        sync.stop()
        try:
            browser(stop=True)
        finally:
            ida_pro.qexit(code)
        return False

    ida_kernwin.execute_ui_requests((finish,))
    return -1


ida_auto.auto_wait()
sync = BrowserSync(port)
probe = steps()
timer = ida_kernwin.register_timer(1000, advance)
