# Lumina database maintenance

The server uses one SQLite file. Before upgrading an existing library, take
a verified backup. Use a new snapshot filename each time. The following
commands run without starting listeners.

```sh
export PYTHONPATH=python
db="$HOME/.bindiff/lumina.sqlite"
snapshot="$HOME/.bindiff/lumina-backup.sqlite"
python3 -m bindiff.lumina_server --database "$db" --check
python3 -m bindiff.lumina_server --database "$db" --backup "$snapshot"
```

Checking and backing up do not migrate the source. The backup uses SQLite's
snapshot API and includes committed WAL pages. It verifies the temporary
copy before publishing it as a private file. The destination filesystem
must support hard links. Keep the snapshot somewhere protected.

For recovery, stop the service and choose a fresh database path. Existing
database files and SQLite sidecars at the destination block restoration.
Preserve the damaged database for diagnosis.

```sh
restored="$HOME/.bindiff/lumina-recovered.sqlite"
python3 -m bindiff.lumina_server --database "$restored" --restore "$snapshot"
python3 -m bindiff.lumina_server --database "$restored" --check
python3 -m bindiff.lumina_server --database "$restored"
```

The first server startup migrates legacy schema 0 to schema 1 in a single
transaction. It creates missing revision, review-identity and batch-history
tables, and backfills native revisions where no history exists. Historical
records lost before the snapshot cannot be reconstructed. A failed migration
rolls back. Newer unsupported versions fail closed. Verification covers
SQLite page integrity, expected table layouts, selected cross-table references
and JSON container types. It cannot establish semantic accuracy of analyst
data or reconstruct missing records. IDB edits and IDB-local undo are separate
from the service database.
