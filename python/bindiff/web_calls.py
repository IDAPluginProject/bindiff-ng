"""One hop of a paired call graph, keyed by the current review's function IDs."""
import re
from collections import defaultdict
from functools import lru_cache
from threading import Lock

from .binexport import _load_pb2, read_binexport_bytes
from .database import BinDiffDatabase, _to_signed, _to_unsigned
from .web_review import reviewed_path


_index_lock = Lock()


@lru_cache(maxsize=2)
def _call_index(path, identity):
    """Retain just the names and adjacency lists for the current pair."""
    graph = _load_pb2().BinExport2.FromString(read_binexport_bytes(path)).call_graph
    vertices = graph.vertex
    names = {v.address: v.demangled_name or v.mangled_name for v in vertices}
    addresses = [v.address for v in vertices]
    callers, callees = defaultdict(list), defaultdict(list)
    for edge in graph.edge:
        i, j = edge.source_vertex_index, edge.target_vertex_index
        if not (0 <= i < len(addresses) and 0 <= j < len(addresses)):
            raise ValueError("Invalid call graph edge")
        source, target = addresses[i], addresses[j]
        callers[target].append(source)
        callees[source].append(target)
    return names, callers, callees


def _neighbors(path, address):
    stat = path.stat()
    identity = (stat.st_dev, stat.st_ino, stat.st_ctime_ns, stat.st_mtime_ns, stat.st_size)
    with _index_lock:
        names, incoming, outgoing = _call_index(path, identity)
    if address not in names:
        raise FileNotFoundError
    return names, set(incoming.get(address, ())), set(outgoing.get(address, ()))


def _neighbor_ids(db, side, addresses):
    column = "address1" if side == "primary" else "address2"
    values = [_to_signed(address) for address in addresses]
    ids = {}
    for start in range(0, len(values), 900):
        batch = values[start:start + 900]
        placeholders = ",".join("?" for _ in batch)
        rows = db._connection.execute(
            f"SELECT {column}, id FROM function WHERE {column} IN ({placeholders})", batch)
        ids.update((_to_unsigned(address), key) for address, key in rows)
    return ids


def calls_request(service, body):
    primary, secondary = body["primary"], body["secondary"]
    match = body.get("match")
    side, address = body.get("side"), body.get("address")
    if "match" in body:
        if type(match) is not int or not 0 < match < 2**63:
            raise ValueError("Invalid match ID")
    elif (side not in ("primary", "secondary") or not isinstance(address, str)
          or not re.fullmatch("0x[0-9a-f]{1,16}", address)):
        raise ValueError("Expected a function side and address")

    path = reviewed_path(service.database_for(primary, secondary, body.get("config_id")))
    if not path.is_file():
        raise FileNotFoundError
    with BinDiffDatabase.open(str(path)) as db:
        # Keep the center and all neighbor IDs on the same review snapshot.
        db._connection.execute("BEGIN")
        if match is None:
            address = int(address, 16)
            row = db.find_match(**{side: address})
        else:
            row = db.match_by_id(match)
            if row is None:
                raise FileNotFoundError
        roots = ({"primary": row.address_primary, "secondary": row.address_secondary}
                 if row else {side: address})
        center = dict(id=row.id if row else None, primary=None, secondary=None)
        callers, callees = {}, {}
        for s, root in roots.items():
            names, incoming, outgoing = _neighbors(service.exports.get(body[s]), root)
            ids = _neighbor_ids(db, s, incoming | outgoing)
            center[s] = dict(address=hex(root), name=names[root])
            for edges, rows in ((incoming, callers), (outgoing, callees)):
                for neighbor in sorted(edges):
                    # Only join actual edges. A paired function may be called on just one side.
                    key = ids.get(neighbor)
                    row = rows.setdefault(key or (s, neighbor), dict(id=key, primary=None, secondary=None))
                    row[s] = dict(address=hex(neighbor), name=names[neighbor])
    return dict(center=center, callers=list(callers.values()), callees=list(callees.values()))
