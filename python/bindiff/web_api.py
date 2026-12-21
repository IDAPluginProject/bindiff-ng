"""Local browser views of resident service comparisons."""

import json
import logging
import mimetypes
from pathlib import Path
import re
from urllib.parse import parse_qs, urlsplit

from .database import BinDiffDatabase


def _export_id(value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("Expected a BinExport ID.")
    return value


def _ambiguities(db):
    return {
        key: dict(via=via, eligible_other_left=left, eligible_other_right=right)
        for key, (via, left, right) in db.ambiguity_by_match().items()
    }


def _compare(service, primary, secondary, options):
    from .web_review import review_functions, reviewed_path

    result = service.compare_file(primary, secondary, options=options)
    path = reviewed_path(result.database)
    with BinDiffDatabase.open(str(path)) as db:
        metadata = db.metadata()
        rows = db.matches()
        evidence = _ambiguities(db)
        left = len(review_functions(service.exports.get(primary)).keys() - {m.address_primary for m in rows})
        right = len(review_functions(service.exports.get(secondary)).keys() - {m.address_secondary for m in rows})
        matches = [
            dict(id=m.id, address_primary=hex(m.address_primary),
                 address_secondary=hex(m.address_secondary),
                 name_primary=m.name_primary, name_secondary=m.name_secondary,
                 similarity=m.similarity, confidence=m.confidence,
                 flags=m.flags, algorithm=m.algorithm,
                 **({'ambiguity': evidence[m.id]} if m.id in evidence else {}),
                 basic_blocks=m.basic_blocks, instructions=m.instructions)
            for m in rows
        ]
    return dict(primary=primary, secondary=secondary, matches=matches,
                **({'config_id': result.config_id} if result.config_id else {}),
                similarity=metadata.similarity if metadata else 0.0,
                confidence=metadata.confidence if metadata else 0.0,
                elapsed_ms=result.elapsed_ms, cached=result.cached,
                reviewed=path != result.database, unmatched_primary=left, unmatched_secondary=right)


def _side(graph, changed):
    blocks, edges = graph
    return dict(blocks=[
        dict(address=hex(address), lines=[
            dict(address=hex(line.address), text=line.text,
                 changed=line.address in changed) for line in lines
        ]) for address, lines in blocks.items()
    ], edges=[[hex(a), hex(b)] for a, b in edges])


def _graph(service, query):
    from ida_plugin.paired_graph import changed_addresses, load_graph

    params = parse_qs(query, max_num_fields=4, keep_blank_values=True)
    if any(len(v) != 1 for v in params.values()) or params.keys() - {
            "primary", "secondary", "match", "config_id"}:
        raise ValueError("Invalid graph query")
    primary, secondary = (_export_id(params[k][0]) for k in ("primary", "secondary"))
    match = int(params["match"][0])
    if not 0 < match < 2**63:
        raise ValueError("Invalid match ID")
    path = service.database_for(primary, secondary, params.get("config_id", [None])[0])
    if not path.is_file():
        raise FileNotFoundError
    from .web_review import reviewed_path
    with BinDiffDatabase.open(str(reviewed_path(path))) as db:
        row = db.match_by_id(match)
        if row is None:
            raise FileNotFoundError
        a, b = db.files()
        left = load_graph(service.exports.get(primary), row.address_primary, a.hash or None)
        right = load_graph(service.exports.get(secondary), row.address_secondary, b.hash or None)
        evidence, pairs = db.match_evidence(match, with_pairs=True)
        changes = changed_addresses(left[0], right[0], db.instruction_matches(match))
    return dict(primary=_side(left, changes[0]), secondary=_side(right, changes[1]),
                evidence=evidence, pairs=[[hex(a), hex(b)] for a, b in pairs])


def _runtime(path):
    # Count direct pairs against the original run. Manual review must not
    # rewrite the historical contribution of a matcher.
    with BinDiffDatabase.open(str(path)) as db:
        functions = db.algorithms()
        return dict(steps=[dict(name=name, level="function" if name in functions else "block",
                                **counters)
                           for name, counters in db.algorithm_statistics().items()])


def _validate_export(data):
    from .binexport import _load_pb2
    from google.protobuf.message import DecodeError

    try:
        proto = _load_pb2().BinExport2.FromString(data)
    except DecodeError:
        raise ValueError("Could not read BinExport data.") from None
    if not proto.call_graph.vertex:
        raise ValueError("Expected a BinExport file with functions.")


class WorkbenchRoutes:
    """Mixin for the local HTTP handler. Legacy routes remain available."""

    def _send_json(self, payload, status=200):
        # Changing selections cancels the in-flight graph request. The client
        # has already gone away, so trying to send a second response also fails.
        try:
            return super()._send_json(payload, status)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _local(self):
        port = self.server.server_port
        host = self.headers.get("Host", "").lower()
        origin = self.headers.get("Origin")
        return (host in (f"127.0.0.1:{port}", f"localhost:{port}")
                and (origin is None or origin == f"http://{host}")
                and self.headers.get("Sec-Fetch-Site") in (None, "none", "same-origin"))

    def _asset(self, path):
        if path == "/":
            path = "/index.html"
        elif not re.fullmatch(r"/assets/[a-zA-Z0-9_-][a-zA-Z0-9._-]*", path):
            return self._error(404, "Unknown route.")
        file = Path(__file__).with_name("web") / path[1:]
        if not file.is_file():
            return self._error(404, "Workbench asset missing. Rebuild the frontend.")
        data = file.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(path)[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data:; frame-ancestors 'none'; object-src 'none'")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self._local():
            return self._error(403, "Local requests only.")
        if self.watchdog:
            self.watchdog.touch()
        try:
            if self.path.startswith("/functions/"):
                _export_id(self.path[len("/functions/"):])
            if self.path in ("/exports", "/health") or self.path.startswith("/functions/"):
                return super().do_GET()
            url = urlsplit(self.path)
            if url.path == "/api/settings":
                from .matching import catalog, preset_config
                presets = {name: preset_config(name) for name in ("Default", "Experimental")}
                return self._send_json(dict(catalog=catalog(), presets=presets))
            if url.path == "/api/workspaces":
                from .web_workspaces import workspaces
                return self._send_json(workspaces(self.service))
            if url.path == "/api/graph":
                return self._send_json(_graph(self.service, url.query))
            return self._asset(url.path)
        except FileNotFoundError:
            self._error(404, "Comparison or match not found.")
        except (KeyError, IndexError, ValueError):
            self._error(400, "No graph available for this match or invalid graph request.")
        except Exception:
            logging.exception("Graph request failed")
            self._error(500, "Could not load graph.")

    def do_POST(self):
        self.close_connection = True
        if not self._local():
            return self._error(403, "Local requests only.")
        if self.watchdog:
            self.watchdog.touch()
        sizes = self.headers.get_all("Content-Length", [])
        if (len(sizes) != 1 or not re.fullmatch("[0-9]{1,19}", sizes[0])
                or self.headers.get("Transfer-Encoding")):
            return self._error(400, "Invalid Content-Length.")
        if int(sizes[0]) > self.upload_limit:
            return self._error(413, "Content-Length exceeds the upload limit.")
        try:
            if self.path == "/upload":
                data = self._read_body()
                if len(data) != int(self.headers.get("Content-Length", 0)):
                    raise ValueError("Incomplete upload.")
                _validate_export(data)
                return self._send_json(dict(ok=True, id=self.service.upload(data)))
            if self.path not in ("/api/compare", "/diff", "/api/workspaces", "/api/sync",
                                  "/api/stats", "/api/calls", "/api/lineage", "/api/review",
                                  "/api/lumina", "/api/download"):
                return self._error(404, "Unknown route.")
            request = json.loads(self._read_body())
            if not isinstance(request, dict):
                raise ValueError("Expected a JSON object.")
            if self.path == "/api/workspaces":
                from .web_workspaces import workspaces
                return self._send_json(workspaces(self.service, request))
            if self.path == "/api/sync":
                from .web_sync import sync_request
                return self._send_json(sync_request(self.service, request))
            a, b = (_export_id(request.get(key)) for key in ("primary", "secondary"))
            if not self.service.exports.contains(a) or not self.service.exports.contains(b):
                return self._error(404, "Export missing. Upload both files again.")
            if self.path == "/diff":
                result = self.service.diff(a, b, force=bool(request.get("force")))
                return self._send_json({"ok": True, **result.to_json()})
            if self.path == "/api/compare":
                return self._send_json(_compare(self.service, a, b, request.get("options")))
            path = self.service.database_for(a, b, request.get("config_id"))
            if not path.is_file():
                return self._error(404, "Comparison missing. Compare the versions first.")
            if self.path == "/api/lumina":
                from .web_lumina import inspect_extensions
                return self._send_json(inspect_extensions(self.service, path, request))
            if self.path == "/api/download":
                from .web_download import download_review
                return download_review(self, path)
            if self.path == "/api/stats":
                return self._send_json(_runtime(path))
            if self.path == "/api/calls":
                from .web_calls import calls_request
                return self._send_json(calls_request(self.service, request))
            if self.path == "/api/lineage":
                from .web_lineage import lineage_request
                return self._send_json(lineage_request(self.service, request))
            from .web_review import review_request
            return self._send_json(review_request(self.service, request))
        except FileNotFoundError:
            self._error(404, "Comparison or function not found.")
        except ValueError as exc:
            self._error(400, str(exc))
        except Exception:
            logging.exception("Comparison failed")
            self._error(500, "Could not compare these exports.")
