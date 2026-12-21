"""Read-only local Lumina metadata. A key hit is never a match decision."""

import http.client
import json
import re


def lookup(key):
    """Return the local donor name, or None in the name field for no hit."""
    if not isinstance(key, str) or not re.fullmatch("[0-9a-fA-F]{32}", key) or not int(key, 16):
        raise ValueError("Expected a nonzero 16-byte Lumina key in hex.")
    key = key.lower()
    connection = http.client.HTTPConnection("127.0.0.1", 31235, timeout=3)
    try:
        connection.request("GET", "/api/function/" + key)
        response = connection.getresponse()
        if response.status == 404:
            return dict(key=key, name=None)
        if response.status != 200:
            raise ValueError("Local Dazhbog lookup failed (HTTP %d)." % response.status)
        data = response.read(1048577)
        if len(data) > 1048576:
            raise ValueError("Local Dazhbog response exceeds 1 MiB.")
        try:
            record = json.loads(data)
        except (ValueError, RecursionError) as exc:
            raise ValueError("Invalid Dazhbog response.") from exc
        if not isinstance(record, dict) or record.get("key_hex") != key:
            raise ValueError("Dazhbog returned a different key.")
        name = record.get("name")
        if name is not None and (not isinstance(name, str) or len(name) > 1024
                                 or not name.isprintable()):
            raise ValueError("Invalid Dazhbog function name.")
        return dict(key=key, name=name)
    except (OSError, http.client.HTTPException) as exc:
        raise ValueError("Cannot reach local Dazhbog on 127.0.0.1:31235.") from exc
    finally:
        connection.close()
