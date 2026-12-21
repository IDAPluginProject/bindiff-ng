"""Local metadata client shared by both match inspectors."""

import hashlib
import http.client
import json


def fingerprint(graph):
    """Hash relative block layout, directed edges and mnemonic sequences."""
    blocks, edges = graph
    if not blocks:
        return None
    index = {ea: i for i, ea in enumerate(sorted(blocks))}
    payload = [
        [[line.mnemonic.lower() for line in blocks[ea]] for ea in index],
        sorted((index[a], index[b]) for a, b in edges),
    ]
    return hashlib.sha256(
        json.dumps(payload, separators=(",", ":")).encode()
    ).hexdigest()


def context(db, match_id, key, graph=None):
    row = db.match_by_id(match_id)
    if not row:
        raise ValueError("Select an existing match.")
    from .lumina_identity import code_digest

    left, right = db.files()
    code = code_digest((line.address,line.raw_bytes) for lines in graph[0].values() for line in lines) if graph else None
    return dict(
        binary=left.hash.lower(),
        address=hex(row.address_primary),
        peer_binary=right.hash.lower(),
        peer_address=hex(row.address_secondary),
        key=key,
        code=code,
        structure=fingerprint(graph) if graph else None,
        algorithm=row.algorithm,
        confidence=row.confidence,
    )


def exchange(body):
    """Use loopback directly, with no redirects or proxy environment."""
    batch = str(body.get("action")).startswith("bulk_")
    limit = 64 * 1024**2 if batch else 2**22
    conn = http.client.HTTPConnection("127.0.0.1", 31245, timeout=30 if batch else 5)
    try:
        conn.request(
            "POST",
            "/v1/metadata",
            json.dumps(body).encode(),
            {"Content-Type": "application/json"},
        )
        response = conn.getresponse()
        data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Too many local metadata results.")
        try:
            result = json.loads(data)
        except (ValueError, RecursionError) as exc:
            raise ValueError("Invalid local metadata response.") from exc
        if not isinstance(result, dict):
            raise ValueError("Invalid metadata response.")
        if response.status != 200:
            raise ValueError(result.get("error", "Metadata request failed."))
        if not isinstance(result.get("candidates"), list):
            raise ValueError("Missing local candidates.")
        return result
    except (OSError, http.client.HTTPException) as exc:
        raise ValueError(
            "Start the local service with python -m bindiff.lumina_server."
        ) from exc
    finally:
        conn.close()
