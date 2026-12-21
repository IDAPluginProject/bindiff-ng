"""Run both loopback metadata services with python -m bindiff.lumina_server."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
from threading import Thread

from .lumina_store import Store
from .lumina_wire import _LocalServer


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def do_POST(self):
        if (
            self.headers.get("Host") != "127.0.0.1:%d" % self.server.server_port
            or self.headers.get("Origin")
            or self.headers.get_content_type() != "application/json"
        ):
            return self.send_error(403)
        if self.path != "/v1/metadata":
            return self.send_error(404)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 8 * 1024 * 1024 or self.headers.get(
                "Transfer-Encoding"
            ):
                return self.send_error(413)
            request = json.loads(self.rfile.read(length))
            if isinstance(request, dict) and str(request.get("action")).startswith(
                "bulk_"
            ):
                from . import lumina_batches

                result = lumina_batches.request(self.server.store, request)
            else:
                result = self.server.store.request(request)
            status = 200
        except (json.JSONDecodeError, UnicodeError, RecursionError):
            result, status = {"error": "Invalid metadata JSON."}, 400
        except ValueError as exc:
            result, status = {"error": str(exc)}, 400
        except sqlite3.Error:
            result, status = {"error": "Metadata repository unavailable."}, 503
        data = json.dumps(result).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--database", type=Path, default=Path.home() / ".bindiff" / "lumina.sqlite"
    )
    parser.add_argument(
        "--allow-deletes",
        action="store_true",
        help="Enable native history deletion for loopback clients",
    )
    maintenance = parser.add_mutually_exclusive_group()
    maintenance.add_argument(
        "--check",
        action="store_true",
        help="Check integrity without migrating or starting listeners",
    )
    maintenance.add_argument(
        "--backup",
        type=Path,
        metavar="NEW_FILE",
        help="Create a verified SQLite snapshot",
    )
    maintenance.add_argument(
        "--restore",
        type=Path,
        metavar="SNAPSHOT",
        help="Restore offline into a new --database path",
    )
    args = parser.parse_args()
    os.umask(0o077)
    if args.check or args.backup or args.restore:
        from .lumina_maintenance import check, snapshot

        try:
            if args.check:
                version = check(args.database)
            elif args.backup:
                version = snapshot(args.database, args.backup)
            else:
                version = snapshot(args.restore, args.database)
        except (ValueError, OSError, sqlite3.Error) as exc:
            parser.error(str(exc))
        print(f"Lumina integrity OK (schema {version})")
        return
    args.database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    store = Store(args.database)
    with (
        _LocalServer(store, 31244, allow_deletes=args.allow_deletes) as wire,
        ThreadingHTTPServer(("127.0.0.1", 31245), Handler) as http,
    ):
        http.store = store
        Thread(target=wire.serve_forever, daemon=True).start()
        print("Local Lumina on 31244, inspector API on 31245", flush=True)
        try:
            http.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            wire.shutdown()


if __name__ == "__main__":
    main()
