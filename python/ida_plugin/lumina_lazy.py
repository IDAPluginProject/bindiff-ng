"""Explicitly resumed, IDB-local queue of reviewed symbols."""

import json
from uuid import uuid4
import zlib
from itertools import islice

from . import lumina_bulk


def _node():
    import ida_netnode

    return ida_netnode.netnode("$ BinDiff.lumina.lazy.v1", 0, True)


class LazyNames:
    def __init__(self, changes, verify, candidates=None):
        self._pending = {}
        for change in changes:
            if change.field != "name" or change.address in self._pending:
                raise ValueError("Preview unique names only.")
            self._pending[change.address] = change
        if not self._pending:
            raise ValueError("No names to import.")
        self._verify = verify
        self._database = lumina_bulk._journal_path()

        self._index = {
            ea: (i, f"{ea:#x} {c.before} {c.after}".casefold())
            for i, (ea, c) in enumerate(self._pending.items(), 1)
        }
        self.group = uuid4().hex
        self.candidates = None
        if candidates is not None:
            if self.saved():
                raise ValueError("Resume or discard the saved session first.")
            self._bind(candidates)
            self._depth = lumina_bulk._node().altval(0)
            self._cursor = 1
            # Immutable plan; append just one ordinal per completed visit.
            data = json.dumps(
                [self.group, self._depth, list(self._pending.values()), self.candidates]
            ).encode()
            node = _node()
            if (
                len(data) >= 256 * 1024 * 1024
                or not node.setblob(zlib.compress(data, 1), 0, "B")
                or not node.setblob(self.group.encode(), 0, "G")
                or not node.altset(0, 1)
            ):
                raise ValueError("Cannot save lazy session.")

    def _bind(self, candidates):
        identity = lumina_bulk._identity()
        self.candidates = {}
        for ea, c in self._pending.items():
            item = candidates[ea]
            if (
                c.identity != identity
                or int(item["address"], 16) != ea
                or item["fields"] != {"name": c.after}
            ):
                raise ValueError("Session and reviewed names do not match.")
            self.candidates[ea] = item

    @staticmethod
    def saved():
        return bool(_node().altval(0))

    @staticmethod
    def discard():
        node = _node()
        if node.altval(0):
            if not node.altset(0, 0):
                raise ValueError("Cannot discard lazy session.")
            node.delblob(0, "B")
            node.delblob(0, "G")

    @classmethod
    def can_undo(cls):
        if not cls.saved():
            return True
        node = _node()
        if node.altval(0) <= 1:
            return False
        try:
            group = lumina_bulk.top_group()
            return bool(group and node.getblob(0, "G") == group.encode())
        except Exception:
            return False

    @classmethod
    def resume(cls, verify):
        node = _node()
        cursor = node.altval(0)
        if not cursor:
            raise ValueError("No saved session.")
        try:
            stream = zlib.decompressobj()
            raw = stream.decompress(node.getblob(0, "B"), 256 * 1024 * 1024)
            if not stream.eof:
                raise ValueError("Invalid session size.")
            group, depth, rows, candidates = json.loads(raw)
            if not 1 <= cursor <= len(rows) or node.getblob(0, "G") != group.encode():
                raise ValueError("Invalid session cursor.")
            session = cls((lumina_bulk.Change(*row) for row in rows), verify)
            session.group = group
            session._depth = depth
            session._cursor = cursor
            session._bind({int(k): v for k, v in candidates.items()})
            session._guard()
            for i in range(1, cursor):
                ordinal = node.altval(i)
                if not 1 <= ordinal <= len(rows):
                    raise ValueError("Invalid session history.")
                session._pending.pop(rows[ordinal - 1][0])
            return session
        except Exception as exc:
            raise ValueError(
                "Cannot resume this session. Discard and preview again."
            ) from exc

    def _guard(self):
        if (
            _node().altval(0) != self._cursor
            or lumina_bulk._node().altval(0) != self._depth + self._cursor - 1
            or (self._cursor > 1 and lumina_bulk.top_group() != self.group)
        ):
            raise ValueError("Undo history changed. Discard and preview again.")

    def search(self, query, limit=100):
        key = query.strip().casefold()
        return list(
            islice(
                (c for ea, c in self._pending.items() if key in self._index[ea][1]),
                limit,
            )
        )

    @property
    def remaining(self):
        return len(self._pending)

    def __contains__(self, address):
        return address in self._pending

    def stop(self):
        self._pending.clear()

    def visit(self, address):
        change = self._pending.pop(address, None)
        if change is None:
            return False
        try:
            if self._database != lumina_bulk._journal_path():
                raise ValueError("IDB changed. Preview again.")
            if self.candidates is not None:
                self._guard()
            self._verify(address)
            lumina_bulk.apply((change,), group=self.group)
            if self.candidates is not None:
                if not self.remaining:
                    self.discard()
                else:
                    node = _node()
                    if not node.altset(
                        self._cursor, self._index[address][0]
                    ) or not node.altset(0, self._cursor + 1):
                        raise ValueError("Name imported but cannot save progress.")
                    self._cursor += 1
        except Exception:
            self.stop()
            raise
        return True
