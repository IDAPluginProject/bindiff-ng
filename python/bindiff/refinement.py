"""Refine one manual function match using the comparison's native block steps."""
import atexit
import json
import os
import subprocess
import sys
import threading

from .database import _to_signed, _to_unsigned

_IDLE_SECONDS = 300


class _ProfileWorker:
    """Keep process-global confidence weights out of the service."""

    def __init__(self, paths, options):
        from .headless import worker_environment

        self.process = subprocess.Popen(
            [sys.executable, "-m", "bindiff.refinement"], env=worker_environment(),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            self._write([paths, options])
        except BaseException:
            self.close()
            raise

    def _write(self, payload):
        self.process.stdin.write(json.dumps(payload).encode() + b"\n")
        self.process.stdin.flush()

    def refine(self, *args):
        self._write(args)
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError("Native match refinement failed.")
        result = json.loads(line)
        if "error" in result:
            raise ValueError(result["error"])
        return result["match"]

    def close(self):
        try:
            self.process.stdin.close()
        except BrokenPipeError:
            pass
        self.process.stdout.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()


def _identity(path):
    stat = os.stat(path)
    return (path, stat.st_dev, stat.st_ino, stat.st_ctime_ns, stat.st_mtime_ns, stat.st_size)


class _Sessions:
    """One parsed pair per service process, released after five idle minutes."""

    def __init__(self):
        self.lock = threading.Lock()
        self.current = self.key = self.timer = None

    def _clear(self):
        if self.timer:
            self.timer.cancel()
        if isinstance(self.current, _ProfileWorker):
            self.current.close()
        self.current = self.key = self.timer = None

    def close(self):
        with self.lock:
            self._clear()

    def _expire(self):
        with self.lock:
            # A cancelled timer may already be waiting for this lock.
            if threading.current_thread() is self.timer:
                self._clear()

    def _schedule(self):
        self.timer = threading.Timer(_IDLE_SECONDS, self._expire)
        self.timer.daemon = True
        self.timer.start()

    def compare(self, primary, secondary, database, progress):
        from . import core

        paths = (primary, secondary)
        key = (tuple(map(_identity, paths)), None, True, core.get_config())
        self.close()
        retained = []
        code = core.diff(primary, secondary, database, progress=progress, _review=retained)
        if not code and retained:
            with self.lock:
                self._clear()
                self.key, self.current = key, retained[0]
                self._schedule()
        return code

    def refine(self, paths, args, options, config_id):
        from . import core

        with self.lock:
            key = (tuple(map(_identity, paths)), config_id, options is None, core.get_config())
            if self.timer:
                self.timer.cancel()
            try:
                if (key != self.key or
                        isinstance(self.current, _ProfileWorker)
                        and self.current.process.poll() is not None):
                    self._clear()
                    self.current = (core._Refinement(*paths) if options is None
                                    else _ProfileWorker(paths, options))
                    self.key = key
                return self.current.refine(*args)
            except ValueError:
                # Invalid seeds and missing functions leave the session clean.
                raise
            except BaseException:
                self._clear()
                raise
            finally:
                if self.current is not None:
                    self._schedule()


_sessions = _Sessions()
atexit.register(_sessions.close)


def _refine(args, options, config_id):
    if options is not None:
        from .matching import validate_config
        from .server import digest_of

        validate_config(options)
        snapshot = json.dumps(options, sort_keys=True, allow_nan=False)
        if digest_of(snapshot.encode()) != config_id:
            raise ValueError("Matching profile changed. Reopen the comparison.")
    return _sessions.refine(args[:2], args[2:], options, config_id)


def refine_manual_match(service, body, sql, match, primary, secondary):
    algorithms = dict(sql.execute("SELECT name, id FROM basicblockalgorithm ORDER BY id"))
    seeds = [(_to_unsigned(a), _to_unsigned(b)) for a, b in sql.execute(
        "SELECT address1, address2 FROM function WHERE id<>?", (match,))]
    args = (str(service.exports.get(body["primary"])),
            str(service.exports.get(body["secondary"])), primary, secondary,
            seeds, list(algorithms))
    similarity, flags, edges, blocks = _refine(args, body.get("options"), body.get("config_id"))
    sql.execute("UPDATE function SET similarity=?, flags=?, edges=?, basicblocks=?, "
                "instructions=? WHERE id=?",
                (similarity, flags, edges, len(blocks), sum(len(b[3]) for b in blocks), match))
    highest = sql.execute("SELECT highest_block FROM review_state").fetchone()[0]
    for offset, (a, b, step, instructions) in enumerate(blocks, start=1):
        block = highest + offset
        sql.execute("INSERT INTO basicblock VALUES (?,?,?,?,?,0)",
                    (block, match, _to_signed(a), _to_signed(b), algorithms[step]))
        sql.executemany("INSERT INTO instruction VALUES (?,?,?)",
                        ((block, _to_signed(i), _to_signed(j)) for i, j in instructions))
    sql.execute("UPDATE review_state SET highest_block=?", (highest + len(blocks),))


if __name__ == "__main__":
    from . import core

    paths, options = json.loads(sys.stdin.buffer.readline())
    core.set_config({**core.get_config(), **options})
    session = core._Refinement(*paths)
    for line in sys.stdin.buffer:
        try:
            print(json.dumps({"match": session.refine(*json.loads(line))}), flush=True)
        except ValueError as exc:
            print(json.dumps({"error": str(exc)}), flush=True)
