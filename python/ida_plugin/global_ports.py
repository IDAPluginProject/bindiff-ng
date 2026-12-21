"""Opt-in global renames corroborated by matched instructions on both sides."""
from collections import defaultdict

from bindiff.binexport import read_binexport_bytes
from bindiff.stack_names import (_instruction_addresses, is_generated_name,
                                 names_a_whole_variable)


def named_references(proto):
    """A GLOBAL_REFERENCE alone does not identify which address it names."""
    addresses = _instruction_addresses(proto)
    targets = defaultdict(set)
    for ref in proto.data_reference:
        targets[ref.instruction_index].add(ref.address)
    names = defaultdict(set)
    for comment in proto.comment:
        if comment.type == proto.Comment.GLOBAL_REFERENCE:
            names[comment.instruction_index].add(proto.string_table[comment.string_table_index])
    functions = {v.address for v in proto.call_graph.vertex}
    data = [(s.address, s.address + s.size) for s in proto.section
            if s.flag_w and not s.flag_x]
    result = {}
    for index, labels in names.items():
        if len(labels) != 1 or len(targets[index]) != 1 or index not in addresses:
            continue
        name, = labels
        target, = targets[index]
        if (not names_a_whole_variable(name) or is_generated_name(name)
                or target in functions or not any(lo <= target < hi for lo, hi in data)):
            continue
        # Require the export's operand to corroborate both the address and label.
        for op in proto.instruction[index].operand_index:
            if not 0 <= op < len(proto.operand):
                continue
            for expr in proto.operand[op].expression_index:
                if not 0 <= expr < len(proto.expression):
                    continue
                value = proto.expression[expr]
                if value.symbol == name and value.HasField("immediate") and value.immediate == target:
                    result[addresses[index]] = (target, name)
    return result


def candidates(pairs, refs, live_refs):
    """Require a bijection and at least two independent instruction pairs."""
    forward, reverse, labels, sources, hits = (defaultdict(set) for _ in range(5))
    for here, there in pairs:
        if there not in refs:
            continue
        source, name = refs[there]
        dests = set(live_refs(here))
        for dest in dests:
            forward[source].add(dest)
            reverse[dest].add(source)
            labels[source].add(name)
            sources[name].add(source)
            if len(dests) == 1:
                hits[dest].add((here, there))
    result = []
    for dest, witnesses in hits.items():
        if len(reverse[dest]) != 1:
            continue
        source, = reverse[dest]
        if len(forward[source]) != 1 or len(labels[source]) != 1:
            continue
        name, = labels[source]
        instructions = sorted({here for here, _ in witnesses})
        if (len(sources[name]) == 1 and len(instructions) >= 2
                and len({there for _, there in witnesses}) >= 2):
            result.append((dest, name, tuple(instructions)))
    return sorted(result)


def safe_destination(api, address):
    flags = api.get_flags(address)
    return (api.is_head(flags) and api.is_data(flags) and not api.get_func(address)
            and not api.has_user_name(flags)
            and (not api.get_name(address) or is_generated_name(api.get_name(address))))


def review_globals(database, secondary, ids):
    """Explicit review per rename. Never overwrite user names or force collisions."""
    import idaapi
    import idautils
    import ida_kernwin
    import ida_nalt
    from bindiff._pb.binexport2_pb2 import BinExport2
    from ida_plugin.controller import primary_warning

    warning = primary_warning(database.path, {16: ida_nalt.retrieve_input_file_md5(),
                                              32: ida_nalt.retrieve_input_file_sha256()})
    if warning:
        raise ValueError(warning)
    proto = BinExport2.FromString(read_binexport_bytes(secondary))
    expected = database.files()[1].hash
    if not expected or expected.lower() != proto.meta_information.executable_id.lower():
        raise ValueError("Cannot verify secondary export identity")
    selected = set(ids)
    verified = [m.id for m in database.matches() if m.id in selected and m.manual]
    if not verified:
        raise ValueError("Select verified or manually paired functions first")
    pairs = database.instruction_matches_for(verified)
    refs = named_references(proto)
    relevant = [p for group in pairs.values() for p in group if p[1] in refs]

    def live_plans():
        return candidates((p for p in relevant if idaapi.is_code(idaapi.get_flags(p[0]))),
                          refs, idautils.DataRefsFrom)

    written = 0
    for address, name, witnesses in live_plans():
        if not safe_destination(idaapi, address):
            continue
        answer = ida_kernwin.ask_yn(
            ida_kernwin.ASKBTN_NO,
            f"Name data at {address:#x} as {name}?\n"
            f"Matched references at {witnesses[0]:#x}, {witnesses[1]:#x} "
            f"({len(witnesses)} total).\nThis changes the IDB outside the function undo history.")
        if answer == ida_kernwin.ASKBTN_CANCEL:
            break
        # A modal prompt can dispatch events. Recheck every competing mapping
        # as well as the exact witnesses the user just approved.
        if (answer == ida_kernwin.ASKBTN_YES
                and (address, name, witnesses) in live_plans()
                and safe_destination(idaapi, address)
                and idaapi.set_name(address, name, idaapi.SN_NOWARN | idaapi.SN_CHECK)):
            written += 1
    return written
