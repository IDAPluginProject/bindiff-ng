"""Read current IDB code on IDA's main thread before importing metadata."""

from bindiff.lumina_identity import code_digest, matches


def live_code(address):
    import idautils
    import ida_bytes

    items = (
        (ea, ida_bytes.get_bytes(ea, ida_bytes.get_item_size(ea)))
        for ea in idautils.FuncItems(address)
        if ida_bytes.is_code(ida_bytes.get_flags(ea))
    )
    digest = code_digest(items)
    if not digest:
        raise ValueError(f"Cannot read live function at {address:#x}.")
    return digest


def verified_items(candidates, controller):
    from .inspector import _native_key
    from .paired_graph import load_graph
    from bindiff.lumina import fingerprint

    path = None
    for item in candidates:
        address = int(item["address"], 16)
        expected = item.get("identity")
        actual = {"key": _native_key(address), "code": live_code(address)}
        if expected and "structure" in expected:
            if path is None:
                path = controller.resolve_binexports()[0]
                digest = controller.database.files()[0].hash
            if path:
                actual["structure"] = fingerprint(load_graph(path, address, digest))
        if not matches(expected, actual):
            raise ValueError(
                f"Stale review at {address:#x}. Review the function again."
            )
        yield address, item["fields"]
