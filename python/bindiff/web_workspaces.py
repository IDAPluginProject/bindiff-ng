"""Named collections of exports in the local workbench cache."""
from contextlib import closing
import re
import sqlite3


def _name(value):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 120 or not value.strip().isprintable():
        raise ValueError("Use 1–120 printable characters for names and labels.")
    return value.strip()


def _change(db, service, body):
    if not isinstance(body, dict):
        raise ValueError("Expected a workspace change.")
    name = _name(body.get("name"))
    action = body.get("action")
    if action == "create":
        db.execute("INSERT INTO workspaces VALUES (?)", (name,))
    elif action == "delete":
        if not db.execute("DELETE FROM workspaces WHERE name=?", (name,)).rowcount:
            raise ValueError("Workspace no longer exists.")
    elif action in ("add", "remove"):
        label = _name(body.get("label"))
        export_id = body.get("id")
        if not isinstance(export_id, str) or not re.fullmatch("[0-9a-f]{64}", export_id):
            raise ValueError("Expected a BinExport ID.")
        values = (name, label, export_id)
        if action == "add":
            if not service.exports.contains(export_id):
                raise ValueError("Upload this export first.")
            db.execute("INSERT INTO versions VALUES (?, ?, ?)", values)
        elif not db.execute(
                "DELETE FROM versions WHERE workspace=? AND label=? AND id=?", values).rowcount:
            raise ValueError("Version changed. Reopen Workspaces.")
    else:
        raise ValueError("Unknown workspace action.")


def workspaces(service, body=None):
    """Apply one mutation and return a consistent snapshot, even across servers."""
    with closing(sqlite3.connect(service._cache_dir / "workspaces.sqlite3")) as db, db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("CREATE TABLE IF NOT EXISTS workspaces(name TEXT PRIMARY KEY)")
        db.execute("""CREATE TABLE IF NOT EXISTS versions(
            workspace TEXT REFERENCES workspaces(name), label TEXT, id TEXT,
            PRIMARY KEY(workspace, label), UNIQUE(workspace, id))""")
        if body is not None:
            try:
                _change(db, service, body)
            except sqlite3.IntegrityError as exc:
                if body["action"] == "delete":
                    raise ValueError("Remove all versions before deleting a workspace.") from exc
                raise ValueError("Workspace, label or export conflicts with saved data. "
                                 "Reopen Workspaces to refresh.") from exc
        groups = {}
        for name, label, export_id in db.execute("""
                SELECT w.name, v.label, v.id FROM workspaces w
                LEFT JOIN versions v ON w.name=v.workspace ORDER BY w.name, v.rowid"""):
            versions = groups.setdefault(name, [])
            if label is not None:
                versions.append(dict(label=label, id=export_id))
        return dict(workspaces=[dict(name=name, versions=versions)
                                for name, versions in groups.items()])
