"""Opt-in function navigation. Only the timer touches IDA's UI and database."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPException
import json
import re


def exchange(port, hashes, address):
    body = dict(client="ida", hashes=hashes)
    if address is not None:
        body["address"] = hex(address)
    conn = HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        conn.request("POST", "/api/sync", json.dumps(body), {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"HTTP {response.status}")
        data = json.loads(response.read(4096))
        if not isinstance(data, dict):
            raise ValueError("Invalid navigation response")
        return data
    finally:
        conn.close()


def function_start(ea):
    import ida_funcs
    import ida_idaapi
    if hasattr(ida_funcs, "get_func_start"):
        start = ida_funcs.get_func_start(ea)
        return None if start == ida_idaapi.BADADDR else start
    func = ida_funcs.get_func(ea)
    return func.start_ea if func else None


def jump_target(data, hashes, start, is_mapped):
    address = data.get("address")
    if (data.get("hash") not in hashes or not isinstance(address, str)
            or not re.fullmatch("0x[0-9a-f]{1,16}", address)):
        return None
    ea = int(address, 16)
    return ea if is_mapped(ea) and start(ea) == ea else None


def input_hashes():
    import ida_nalt
    return [value.hex() for value in (ida_nalt.retrieve_input_file_md5(),
                                      ida_nalt.retrieve_input_file_sha256()) if value and any(value)]


class BrowserSync:
    def __init__(self, port):
        import ida_kernwin
        if not 1 <= port <= 65535 or not input_hashes():
            raise ValueError("A valid port and an input file hash are required.")
        self.port = port
        self.worker = ThreadPoolExecutor(max_workers=1)
        self.pending = None
        self.last = None
        self.remote = None
        self.timer = ida_kernwin.register_timer(200, self.tick)

    def stop(self):
        import ida_kernwin
        if self.timer:
            ida_kernwin.unregister_timer(self.timer)
            self.timer = None
        self.worker.shutdown(wait=False)

    def tick(self):
        import ida_bytes
        import ida_kernwin

        if self.pending and not self.pending.done():
            return 100
        hashes = input_hashes()
        here = function_start(ida_kernwin.get_screen_ea())
        moved = self.last is not None and here != self.last and here is not None
        if self.pending:
            try:
                data = self.pending.result()
            except (OSError, ValueError, HTTPException):
                self.pending = None
                return 1000
            # Discard a stale reply if the user moved while HTTP was in flight.
            if data and not moved and data != self.remote:
                ea = jump_target(data, hashes, function_start, ida_bytes.is_mapped)
                if ea is not None and ea != here and ida_kernwin.jumpto(ea):
                    here = ea
                self.remote = data
        if here is not None:
            self.last = here
        self.pending = self.worker.submit(exchange, self.port, hashes, here if moved else None)
        return 250
