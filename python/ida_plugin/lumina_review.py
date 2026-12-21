"""IDB-local review and undo for individual metadata fields."""


def read(address):
    import ida_funcs
    import ida_name
    import ida_nalt
    import ida_typeinf
    from bindiff.typeinfo_ida import _print_prototype

    function = ida_funcs.get_func(address)
    if function is None or function.start_ea != address:
        raise ValueError("No function starts at this address.")
    info = ida_typeinf.tinfo_t()
    prototype = ""
    if ida_nalt.get_tinfo(info, address):
        prototype = _print_prototype(info, "function")
        if not prototype:
            raise ValueError("Cannot preserve the existing type.")
    return dict(name=ida_name.get_name(address) or "",
                type=prototype, comment=ida_funcs.get_func_cmt(function, True) or "")


def write(address, field, value):
    import ida_funcs
    import ida_name
    import idc
    from bindiff.typeinfo_ida import apply_prototype

    if field == "name":
        ok = ida_name.set_name(address, value, ida_name.SN_CHECK | ida_name.SN_NOWARN)
    elif field == "comment":
        ok = ida_funcs.set_func_cmt(ida_funcs.get_func(address), value, True)
    elif field == "type":
        ok = apply_prototype(address, value) if value else idc.SetType(address, "")
    else:
        raise ValueError("Unknown field.")
    if not ok:
        raise ValueError(f"IDA rejected the {field}.")


def change(address, field, current, replacement):
    if read(address)[field] != current:
        raise ValueError("Local edits detected. Refresh before importing or undoing.")
    if not isinstance(replacement, str) or "\0" in replacement or current == replacement:
        raise ValueError("No valid change.")
    write(address, field, replacement)
    try:
        return read(address)[field]
    except Exception:
        # IDA accepted the mutation but we cannot record a verified undo.
        write(address, field, current)
        raise


def review(address, key, selection=None):
    """Persist a stack per function in this IDB. Never overwrite a later edit."""
    import ida_netnode
    import json

    node = ida_netnode.netnode("$ BinDiff.lumina.v1." + hex(address), 0, True)
    stack = json.loads(node.getblob(0, "B") or b"[]")
    if selection is None:
        if not stack:
            raise ValueError("Nothing to undo.")
        last_key, field, replacement, current = stack.pop()
        if key != last_key:
            raise ValueError("Function key changed.")
    else:
        field, current, replacement = selection
        if not replacement:
            raise ValueError("No candidate value.")
    actual = change(address, field, current, replacement)
    if selection:
        stack.append([key, field, current, actual])
    try:
        if not node.setblob(json.dumps(stack).encode(), 0, "B"):
            raise IOError("Could not save undo history.")
    except Exception:
        change(address, field, actual, current)
        raise
    return field
