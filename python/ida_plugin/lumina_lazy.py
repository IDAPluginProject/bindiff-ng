"""One journaled import per visited function, scoped to the current preview."""

from . import lumina_bulk


class LazyNames:
    def __init__(self, changes, verify):
        self._pending = {}
        for change in changes:
            if change.field != "name" or change.address in self._pending:
                raise ValueError("Preview unique names only.")
            self._pending[change.address] = change
        if not self._pending:
            raise ValueError("No names to import.")
        self._verify = verify
        self._database = lumina_bulk._journal_path()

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
            self._verify(address)
            lumina_bulk.apply((change,))
        except Exception:
            self.stop()
            raise
        return True
