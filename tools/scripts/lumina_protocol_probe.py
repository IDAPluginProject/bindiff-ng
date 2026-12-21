"""Run on macOS with PYTHONPATH=python python3 tools/scripts/lumina_protocol_probe.py."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from threading import Thread
import traceback


def wire_smoke(key):
    """Independent IDAPython socket checks, not requests by IDA's native client."""
    import socket
    import struct

    header = struct.Struct(">IB")
    port = int(os.environ["BD_PROBE_PORT"])
    with (
        socket.create_connection(("127.0.0.1", port), timeout=10) as sock,
        sock.makefile("rb") as fp,
    ):

        def exchange(kind, data=b""):
            sock.sendall(header.pack(len(data), kind) + data)
            size, reply = header.unpack(fp.read(header.size))
            if reply != (49 if kind == 13 else kind + 1) or size > 65536:
                raise RuntimeError(f"Unexpected reply to {kind}")
            return fp.read(size)

        exchange(13, b"\x06" + bytes(8) + b"guest\0\0")
        info = exchange(43)
        stats = exchange(45)
        history = exchange(47, b"\x01\x01\x10" + key + b"\x02")
        if not (
            info.startswith(b"\x01local\0")
            and b"BinDiff-NG\0" in info
            and stats.startswith(b"\x01\0\0\0global\0" + bytes(3) + b"\x02\x01\0\x01\0")
            and history.startswith(b"\x01\x01\x01\x01" + bytes(4) + b"probe_square\0")
        ):
            raise RuntimeError("Unexpected info, stats or history")
        return ["43 info", "45 stats", "47 history"]


def probe():
    import ida_auto
    import ida_funcs
    import ida_kernwin as ui
    import ida_lumina as lum
    import ida_name
    import ida_pro
    import idautils

    ida_auto.auto_wait()
    (ea,) = (
        ea
        for ea in idautils.Functions()
        if "sum_squares" in ida_funcs.get_func_name(ea)
    )
    ui.jumpto(ea)
    actions = [
        a
        for a in ui.get_registered_actions()
        if "lumina" in a.lower() or "metadata" in a.lower()
    ]
    report = dict(version=ui.get_kernel_version(), actions=actions)
    client = lum.get_server_connection()
    if not client:
        raise RuntimeError("Connection failed")
    eas = ida_pro.eavec_t()
    eas.push_back(ea)
    opts = lum.push_md_opts_t()
    opts.eas.push_back(ea)
    if not ida_name.set_name(ea, "probe_square"):
        raise RuntimeError("Fixture rename failed")
    push = lum.push_md_result_t()
    if not client.push_md(push, opts):
        raise RuntimeError("Push failed")
    report["push"] = list(push.codes)
    report["pull"] = list(client.pull_md(eas, 0).codes)
    pop = client.get_pop(10)
    report["popular"] = (
        [(entry.name, entry.frequency) for entry in pop.results] if pop else []
    )
    from PySide6 import QtCore, QtWidgets

    widget = ui.find_widget("IDA View-A")
    if widget:
        ui.activate_widget(widget, True)
    QtWidgets.QApplication.processEvents()
    ui.jumpto(ea)
    QtWidgets.QApplication.processEvents()
    seen = []

    def dismiss():
        w = QtWidgets.QApplication.activeModalWidget()
        if w:
            seen.append(w.windowTitle())
            w.close()

    timer = QtCore.QTimer()
    timer.timeout.connect(dismiss)
    timer.start(500)
    report["view"] = ui.process_ui_action("LuminaViewMd")
    QtWidgets.QApplication.processEvents()
    report["history"] = ui.process_ui_action("LuminaMetadataHistory")
    QtWidgets.QApplication.processEvents()
    QtCore.QTimer.singleShot(2000, timer.stop)
    report["dialogs"] = seen
    report["other_actions"] = [
        a
        for a in ui.get_registered_actions()
        if "server" in a.lower() or "stats" in a.lower()
    ]
    _, key = lum.calc_function_metadata(lum.func_info_t(), ea)
    report["socket_checks"] = wire_smoke(key)
    report["delete"] = client.del_history(eas)
    report["after"] = list(client.pull_md(eas, 0).codes)
    return report


def run():
    from bindiff.lumina_store import Store
    from bindiff.lumina_wire import _LocalServer, _Handler

    packets = []

    class Recorder(_Handler):
        def send(self, kind, payload):
            print("Reply", kind, flush=True)
            packets.append(kind)
            super().send(kind, payload)

    ida = "/Applications/IDA Professional 9.4.app/Contents/MacOS/ida"
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        shutil.copy(Path.home() / ".idapro/ida.reg", root)
        subprocess.run(
            ["clang", "-x", "c", "-", "-o", "toy"],
            cwd=root,
            check=True,
            input=b"int sum_squares(int a,int b){return a*a+b*b;} int main(int n,char**v){return sum_squares(n,3);}",
        )
        with _LocalServer(
            Store(root / "local.sqlite"), 0, allow_deletes=True
        ) as server:
            server.RequestHandlerClass = Recorder
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            port = server.server_address[1]
            policy = (
                "(version 1)(allow default)(deny network-outbound)"
                f'(allow network-outbound (remote ip "localhost:{port}"))'
            )
            try:
                subprocess.run(
                    [
                        "sandbox-exec",
                        "-p",
                        policy,
                        ida,
                        f"-Olumina:host=127.0.0.1:port={port}",
                        "-A",
                        "-c",
                        "-S" + str(Path(__file__).resolve()),
                        str(root / "toy"),
                    ],
                    cwd=root,
                    env=dict(
                        os.environ,
                        IDAUSR=folder,
                        LUMINA_TLS="false",
                        BD_NATIVE_PROBE="1",
                        BD_PROBE_PORT=str(port),
                    ),
                    timeout=90,
                    check=True,
                    stdout=subprocess.DEVNULL,
                )
            finally:
                server.shutdown()
                thread.join()
                print("Reply kinds", packets, flush=True)
        report = json.loads((root / "result.json").read_text())
        print(report)
        if not (
            report.get("push") == [1]
            and report["pull"] == [0]
            and report["popular"] == [["probe_square", 1]]
            and report["delete"]
            and report["after"] == [-2]
            and packets.count(19) == 1
            and packets.count(25) == 1
            and report["history"]
            and 48 in packets[1 : packets.index(49, 1)]
        ):
            raise RuntimeError("Native client checks failed")


if __name__ == "__main__":
    if os.getenv("BD_NATIVE_PROBE"):
        import ida_pro

        import ida_kernwin

        def when_ready():
            if not ida_kernwin.find_widget("IDA View-A"):
                return 500
            try:
                data = probe()
            except Exception:
                data = dict(error=traceback.format_exc())
            Path("result.json").write_text(json.dumps(data))
            from PySide6.QtCore import QTimer

            QTimer.singleShot(500, lambda: ida_pro.qexit(0))
            return -1

        timer_handle = ida_kernwin.register_timer(3500, when_ready)
    else:
        run()
