"""One hop of a paired call graph, keyed by the current review's function IDs."""
import re

from .binexport import _load_pb2
from .database import BinDiffDatabase
from .web_review import reviewed_path


def _neighbors(path, address):
    graph = _load_pb2().BinExport2.FromString(path.read_bytes()).call_graph
    vertices = graph.vertex
    names = {v.address: v.demangled_name or v.mangled_name for v in vertices}
    if address not in names:
        raise FileNotFoundError
    callers, callees = set(), set()
    for edge in graph.edge:
        i, j = edge.source_vertex_index, edge.target_vertex_index
        if not (0 <= i < len(vertices) and 0 <= j < len(vertices)):
            raise ValueError("Invalid call graph edge")
        source, target = vertices[i].address, vertices[j].address
        if target == address:
            callers.add(source)
        if source == address:
            callees.add(target)
    return names, callers, callees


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
        pairs = {m.id: {"primary": m.address_primary, "secondary": m.address_secondary}
                 for m in db.matches(order_by_similarity=False)}
    ids = {s: {pair[s]: i for i, pair in pairs.items()} for s in ("primary", "secondary")}
    if match is None:
        address = int(address, 16)
        match = ids[side].get(address)
    elif match not in pairs:
        raise FileNotFoundError

    center = dict(id=match, primary=None, secondary=None)
    callers, callees = {}, {}
    for s, root in (pairs[match] if match else {side: address}).items():
        names, incoming, outgoing = _neighbors(service.exports.get(body[s]), root)
        center[s] = dict(address=hex(root), name=names[root])
        for edges, rows in ((incoming, callers), (outgoing, callees)):
            for neighbor in sorted(edges):
                # Only join actual edges. A paired function may be called on just one side.
                key = ids[s].get(neighbor)
                row = rows.setdefault(key or (s, neighbor), dict(id=key, primary=None, secondary=None))
                row[s] = dict(address=hex(neighbor), name=names[neighbor])
    return dict(center=center, callers=list(callers.values()), callees=list(callees.values()))
