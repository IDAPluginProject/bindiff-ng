"""IDB-local function rename history, independent of SQLite row numbers."""
from __future__ import annotations

import hashlib
import json
from dataclasses import replace

from ida_plugin.porting import LedgerEntry


class NameHistory:
    def __init__(self, database):
        self.database = database
        self.stacks = {}
        self.key = self.identity()
        self.session_id = self.live_id()
        if self.key:
            try:
                raw = self.node(False).getblob(0, "B")
                if raw:
                    for primary, secondary, entries in json.loads(raw):
                        self.stacks[primary, secondary] = [
                            LedgerEntry(**entry) for entry in entries]
            except Exception as exc:
                self.key = None
                self.stacks.clear()
                print(f"BinDiff: cannot read rename history: {exc}")

    def identity(self):
        try:
            import ida_nalt
            primary, secondary = [bytes.fromhex(f.hash or "")
                                  for f in self.database.files()]
            algorithm = {16: "md5", 32: "sha256"}.get(len(primary))
            if (not algorithm or not any(primary) or not any(secondary)
                    or len(secondary) not in (16, 20, 32)):
                return None
            actual = getattr(ida_nalt, "retrieve_input_file_" + algorithm)()
            if primary == actual:
                digest = hashlib.sha256(primary.hex().encode() + b"/" + secondary).hexdigest()
                return "$ BinDiff.names.v1." + digest
        except (ImportError, AttributeError, TypeError, ValueError):
            pass
        return None

    def live_id(self):
        """Allow session undo for legacy exports only while the same IDB is open."""
        try:
            import ida_loader
            import ida_nalt
            primary = bytes.fromhex(self.database.files()[0].hash or "")
            if any(primary) and len(primary) in (16, 32):
                read = (ida_nalt.retrieve_input_file_sha256 if len(primary) == 32
                        else ida_nalt.retrieve_input_file_md5)
                if read() != primary:
                    return None
            path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
            digest = ida_nalt.retrieve_input_file_sha256()
            if path and digest and any(digest):
                return path, digest
        except (ImportError, AttributeError, TypeError, ValueError):
            pass
        return None

    def active(self):
        return (self.session_id is not None and self.session_id == self.live_id()
                and (not self.key or self.key == self.identity()))

    def node(self, create):
        import ida_netnode
        return ida_netnode.netnode(self.key, 0, create)

    def save(self):
        if not self.key:
            return
        try:
            data = [[a, b, [vars(entry) for entry in entries]]
                    for (a, b), entries in self.stacks.items() if entries]
            if not self.node(True).setblob(json.dumps(data).encode(), 0, "B"):
                raise IOError("setblob failed")
        except Exception as exc:
            message = (f"BinDiff could not save the rename history: {exc}. "
                       "The IDB name changes took effect. After reopening, "
                       "the undo history may be missing or outdated.")
            try:
                import ida_kernwin
                ida_kernwin.warning(message)
            except (ImportError, AttributeError):
                print(message)

    def attach(self, ledger):
        if self.stacks:
            for row in self.database.matches():
                stack = self.stacks.get((row.address_primary, row.address_secondary))
                if stack and stack[-1].address == row.address_primary:
                    ledger.record(replace(stack[-1], match_id=row.id))

    def record(self, delta):
        changes = {entry.match_id: entry for entry in delta if entry.reversible}
        if not changes or not self.active():
            return
        for row in self.database.matches():
            entry = changes.get(row.id)
            if entry and row.address_primary == entry.address:
                self.stacks.setdefault((entry.address, row.address_secondary), []).append(entry)
        self.save()

    def stack(self, match_id):
        row = self.database.match_by_id(match_id)
        if row:
            return self.stacks.get((row.address_primary, row.address_secondary))
        return None

    def pop(self, match_id, ledger):
        if self.active():
            stack = self.stack(match_id)
            if stack:
                stack.pop()
                self.save()
                if stack:
                    ledger.record(replace(stack[-1], match_id=match_id))
