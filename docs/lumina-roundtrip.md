# Local Lumina library

BinDiff-NG includes a local Python server backed by SQLite. The native
adapter implements the IDA 9.4 push and pull operations exercised here.
It does not implement every Lumina command, remote replication, TLS,
authentication, or migration of an existing Dazhbog database.

## Start the service

From the repository root in an environment with the Python package built:

```sh
PYTHONPATH=python python3 -m bindiff.lumina_server
```

The default database is `~/.bindiff/lumina.sqlite`. Use `--database PATH`
to isolate a project. Run on a trusted single-user machine. Both listeners
are plaintext and accessible to other local processes. Leave the service
bound to loopback. It has no upstream. Native records contain opaque
metadata from IDA. Protect the database as you would the original IDB.

- Port 31244 accepts IDA's binary protocol. For this session set
  `LUMINA_TLS=false` in the process environment and pass
  `-Olumina:host=127.0.0.1:port=31244` when launching IDA 9.4.
  Do not add LUMINA_HOST to ida.cfg.
- Port 31245 serves the two inspectors. They call the local Python API
  directly or through the workbench backend. No native Lumina settings
  are needed to use this feature.

For native interoperability testing, start the service with **a fresh
database** and run `python3 tools/scripts/lumina_roundtrip.py` on macOS
with clang, sandbox-exec and configured IDA Professional 9.4. It compiles a
tiny test program, pushes a random name and repeatable comment, then checks
both in a separate fresh database. The client profiles are disposable.
A repeat with a new random marker in the same store would create a conflict.
The server keeps distinct native payloads and abstains on a conflicting key.
It never serves an extension suggestion as a native pull. IDA's own pull
can apply changes independently of the inspectors' review workflow.

## Review a function

1. Open a comparison and select a matched pair. Open the match inspector.
   Look up candidates for the primary function. Nothing is applied on lookup.
2. Publish a primary observation explicitly. IDA reads the current name,
   stored prototype and repeatable comment. In the browser edit the draft
   before publishing. The service stores the matching algorithm, confidence,
   input fingerprints, addresses and source. Distinct observations are
   retained. Repeating an identical publication is idempotent.
3. Check the evidence and compare fields. Multiple observations are marked
   ambiguous even if they happen to agree. Source confidence belongs to
   the published BinDiff match. It is not the likelihood that an import is
   correct. Native pushes supply a name and key with no source score. Their
   raw metadata is reserved for native IDA pulls.
4. Accept or reject a specific candidate for the target function. Only an
   accepted candidate is eligible for an inspector import. Review state is
   shared. Imports and undo histories are separate. Changing a review
   decision does not undo an earlier import.
5. In IDA, import one field at a time. Undo uses IDB-local history and
   checks the current value and function key before restoring. Save the
   IDB to keep the history. In the browser, select one or more fields.
   The server persists the overlay by binary digest and address. Undo
   restores its prior state. Refresh after a conflicting edit. This overlay
   does not rewrite a BinExport, IDB or downloaded BinDiff database.

### How candidates are found

The native key comes from IDA. For a structural fingerprint, the inspector
orders blocks by address and hashes each block's mnemonic sequence plus
directed edges between block indices. This ignores absolute addresses and
operands. Common wrappers can share both fingerprints. See the
[key audit](lumina-audit.md), [held-out tests](lumina-heldout.md) and [27-pair rerun](lumina-extensions-benchmark.md).

Publishing records a comparison edge between two versions of the function.
Lineage lists connected binary and address pairs in stable order, without
assuming chronological order. Edges come from published comparisons only.
A key collision alone never joins two lineages. An incorrect published
comparison can introduce a bad link, so inspect its provenance. Review
decisions are per observation and target. They do not remove historical
edges.

### Optional native keys for the browser

Without a key map the browser still searches by structure and lineage.
To include native keys generate a map from the same primary binary or IDB
using IDA 9.4 idalib. From the checkout, for example:

```sh
export BINDIFF_LUMINA_KEYS="$HOME/.bindiff/lumina-keys"
mkdir -p "$BINDIFF_LUMINA_KEYS"
digest=$(sqlite3 -readonly comparison.BinDiff 'SELECT lower(hash) FROM file WHERE id=(SELECT file1 FROM metadata LIMIT 1)')
python3 tools/scripts/lumina_keys.py primary.i64 "$BINDIFF_LUMINA_KEYS/$digest.json"
```

Start the workbench from that shell. Keep the generated .metadata.json
beside the key map. The workbench checks the input hash and exact primary
address. Regenerate the map after rebasing or changing IDA analysis.
A binary fingerprint cannot detect those changes.

## Review freshness

Approval records the available native key, structural fingerprint and a
digest of instruction addresses and bytes. The byte digest covers operand
changes that can leave both other fingerprints intact. If a recorded
identifier changes or disappears, the inspector marks the approval stale.
Reopen the match, examine it and explicitly accept again if appropriate.
Approvals from before schema 1 have no proof and require a new review.
Bulk previews skip unverified legacy approvals and stop on stale inputs.

IDA reads the active IDB. The browser sees the exported bytes and optional
key map. Re-export after editing an IDB. The browser cannot detect a local
change that never reached the export. Already imported fields remain in
place until explicitly edited or undone.

[Maintenance and verified backups](lumina-maintenance.md) describes how
to check the store before upgrading and restore to a new path.

## Bulk review

In the IDA match inspector choose **Bulk metadata…**. In the browser,
find local metadata and choose **Preview bulk import**. Select names,
types or repeatable comments. The scope is all matched primary addresses
in this comparison, including rows hidden by text filters. Accept candidates
in individual inspectors first. Multiple accepted observations for an
address count as a conflict and are skipped. Missing values and unchanged
fields are omitted. The preview is checked again before applying.

IDA previews the current IDB values in a scrollable table. The plugin
preflights all changes, verifies each write and attempts to roll back on
failure. A rollback conflict leaves the recovery journal intact. Save the IDB to
persist the undo stack. **Undo last IDB batch** targets the last batch in
the active database. Changed fields or a changed image base block undo.
IDA writes on the main thread. During import, undo and cancellation rollback,
the dialog yields to the event loop after up to 256 fields or roughly 16 ms,
whichever comes first. A slow IDA call or disk write can exceed that target.
After yielding, the importer rechecks each field before writing it. Use **Cancel operation** to roll back a partial
import or undo. Rollback itself must finish before closing the dialog.

### Browse symbols

Open **Bulk metadata…** → **Browse symbols…** to search the native Names
list. For proposed aliases, first preview a names-only batch or browse a
saved session. A saved session takes priority over the preview. Opening it
here leaves import paused. **All** merges proposals and native entries by
address. When proposals exist the chooser starts in **Pending**. Select
**All** or **Native** to load IDA names. First access to a large native
list can pause IDA for several seconds. **Pending** includes proposals
with no native row. **Native**
matches only listed symbols. Type a substring or a hexadecimal address.
Exact addresses appear first. Narrow the query to see matches beyond
the first 500. IDA supplies native entries incrementally. Use **Refresh
native names** after external edits.

Double-click to navigate. If you explicitly activated **Import names on
visit**, navigation can rename a function. Pause first for read-only
browsing. **Overlay in Names** adds a pending label alongside the existing
name in IDA's Names window. This display-only label does not create rows,
change IDA search or update the decompiler. Use the BinDiff chooser to
find aliases. **Back to imports** removes the labels and returns to the
batch controls. Close the dialog to pause any armed import.

### Import names on visit

This IDA-only mode previews the whole comparison and writes names as
you explore. The session stores the reviewed candidates and progress in
the IDB. Save the database to keep that state across restarts.

1. Accept candidates in the inspector. Open **Bulk metadata…** with only
   **Name** selected and click **Preview batch**.
2. Review the proposed names and click **Import names on visit**. Starting
   a session saves its plan without renaming any functions.
3. Search the pending list by current name, proposed name or hexadecimal
   address. The filter matches case-insensitive substrings and shows the
   first 100 results. Double-click a row to visit it or navigate in IDA
   with the dialog open. Pending names appear in this filter only. Once
   imported they appear in IDA's native Names window.
4. **Pause** or close the dialog to suspend writes. Reopen the original
   comparison and click **Resume session** to continue. Reopening an IDB
   alone never starts writes. **Discard pending** drops the saved queue
   and leaves completed renames in place.

**Undo last IDB batch** restores all contiguous visits from the session,
including visits before a pause or restart. A successful group undo also
discards pending names. A conflicting manual edit blocks the whole undo.
Resolve any interrupted operation first. To perform a new batch import or
undo an unrelated batch, finish or discard the saved session.

The dialog polls the current function every 100 ms and asks the service to
recheck one accepted candidate in the background. Keep the service running.
A brief visit can be skipped if you navigate away before the response.
Return to that function to retry. The plugin checks the database, live
function evidence and local name again before each write. A changed review,
conflicting edit or failed check stops the queue. Resolve the conflict or discard the saved session and preview again.

Run `python3 tools/scripts/lumina_lazy_probe.py` on macOS with IDA 9.4
to check navigation, native name visibility, manual edits and undo on a
disposable fixture. The probe supplies its own review responses.

### Recovering an interrupted operation

Each batch of up to 256 fields is journaled before writing. Reopen the original IDB at the same
path and use **Bulk metadata… → Recover interrupted batch**. Recovery checks
the input digest, image base, undo depth and current values. If an edit
doesn't match either expected state, stop and inspect the conflict. The journal
includes the expected IDA spelling of each prototype before the first
write in a batch. Keep the journal under
`~/.bindiff/recovery` until recovery succeeds. It contains private metadata.

This protects bulk edits in a readable IDB. It cannot repair a corrupted
IDB or recover unrelated unsaved work. Keep a separate database backup.
The [IDA probe](../tools/scripts/lumina_recovery_probe.py) uses a disposable
600-function program. It clicks Cancel when the first partial import becomes
visible and records the number of writes (256 in our IDA 9.4 run). It verifies
all 600 names, starts a second import, checkpoints after 256 names and one normalized
prototype, then forces exit 73 inside the prototype write. A fresh IDA 9.4
process recovered all 257 changes and checked the original type and all
600 names.

Browser batches change the persistent overlay only. The preview shows up
to 50 functions per page. Apply covers all pages. **Undo bulk import**
restores the last batch for that primary binary in a SQLite transaction.
If a newer individual edit intervenes, undo that edit first. Reopen the
original comparison if the current one lacks any affected addresses.

The local service accepts up to 250,000 primary addresses per request,
with 8 MiB request and 64 MiB bulk response limits. See the
[protocol checks](lumina-probe.md) and [compatibility checklist](lumina-parity.md).

See [real binary results](lumina-real.md) for the libclang measurements.

## Generated names benchmark

One macOS IDA 9.4 trial on a generated dylib with 100,000 functions.
Each pass verifies every imported name, undoes the batch and checks every
original name. Times are in seconds. Application includes preflight,
readback and writing the compressed undo record.

| Names | Preview | Apply | Undo |
|---:|---:|---:|---:|
| 3,000 | 0.011 | 0.400 | 0.356 |
| 30,000 | 0.111 | 3.376 | 3.743 |
| 100,000 | 0.396 | 11.577 | 11.872 |

Run from the checkout with clang and configured IDA on macOS.

```sh
python3 tools/scripts/lumina_bulk_benchmark.py "/Applications/IDA Professional 9.4.app/Contents/MacOS/ida"
```

The benchmark feeds proposed names directly to the plugin. It excludes
initial analysis, service queries, UI rendering, saving the IDB to disk and
the separate verification loops. A separate loopback experiment fetching
accepted names from 100,000 generated SQLite observations took 0.19, 0.48
and 1.13 seconds respectively for one request at each size. These runs
do not reproduce the original slow real-world import report in issue #39.
