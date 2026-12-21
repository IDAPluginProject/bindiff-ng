"""Download one committed comparison without the browser's private undo payloads."""
from contextlib import closing
from pathlib import Path
from shutil import copyfileobj
import sqlite3
from tempfile import TemporaryDirectory

from .web_review import reviewed_path, migrate_undo
from .database import BinDiffDatabase


def _snapshot(path: Path, destination: Path):
    source = reviewed_path(path)
    uri = source.absolute().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(destination)) as saved:
        # Include committed WAL pages and release the reader before servicing
        # a potentially slow download. Keep the result off the Python heap.
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.backup(saved)
        saved.execute("PRAGMA journal_mode=DELETE")
        if source != path:
            with saved:
                cursor = saved.execute("SELECT cursor FROM review_state").fetchone()[0]
                migrate_undo(BinDiffDatabase(saved, str(destination), False), cursor)
                saved.execute("DROP TABLE review_undo")
                saved.execute("DROP TABLE review_state")
                # Input counts and aggregate engine scores describe the run.
                saved.execute("UPDATE metadata SET modified=DATETIME('now')")
            # DROP alone may leave deleted rows on free pages.
            saved.execute("VACUUM")


def download_review(handler, path: Path):
    with TemporaryDirectory() as directory:
        result = Path(directory) / "comparison.BinDiff"
        _snapshot(path, result)
        try:
            with result.open("rb") as stream:
                handler.send_response(200)
                handler.send_header("Content-Type", "application/octet-stream")
                handler.send_header("Content-Disposition", f'attachment; filename="{result.name}"')
                handler.send_header("Content-Length", str(result.stat().st_size))
                handler.send_header("Cache-Control", "no-store")
                handler.send_header("X-Content-Type-Options", "nosniff")
                handler.end_headers()
                copyfileobj(stream, handler.wfile)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            handler.close_connection = True
