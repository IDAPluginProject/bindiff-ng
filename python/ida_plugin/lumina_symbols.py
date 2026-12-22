"""Address-keyed search across native names and a read-only proposal snapshot."""

import re
from typing import NamedTuple


class Symbol(NamedTuple):
    ea: int
    native: str
    pending: str


class SymbolIndex:
    def __init__(self, pending):
        self.pending = dict(pending)
        self.native = {}
        self._virtual = {
            ea: f"{ea:#x} {name.casefold()}" for ea, name in pending.items()
        }
        self._listed = {}

    def add(self, ea, name):
        self.native[ea] = name
        self._listed[ea] = f"{ea:#x} {name.casefold()}"

    def imported(self, ea, name):
        self.pending.pop(ea, None)
        self._virtual.pop(ea, None)
        self.add(ea, name)

    def search(self, query, source="All", limit=500):
        key = query.strip().casefold()
        if limit <= 0:
            return []
        matches = {}
        if re.fullmatch(r"(?:0x)?[0-9a-f]{1,16}", key):
            ea = int(key, 16)
            if (source in ("All", "Pending") and ea in self.pending) or (
                source in ("All", "Native") and ea in self.native
            ):
                matches[ea] = Symbol(
                    ea, self.native.get(ea, ""), self.pending.get(ea, "")
                )
                if limit == 1:
                    return list(matches.values())
        for label, entries in (("Pending", self._virtual), ("Native", self._listed)):
            if source in ("All", label):
                for ea, text in entries.items():
                    if key in text:
                        matches[ea] = Symbol(
                            ea, self.native.get(ea, ""), self.pending.get(ea, "")
                        )
                        if len(matches) >= limit:
                            return list(matches.values())
        return list(matches.values())
