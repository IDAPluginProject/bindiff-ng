"""Read/write access to a .BinDiff result database.

Deliberately plain sqlite3 rather than Cython: this is the layer most likely to
change while building a UI on top, and it should be editable without rebuilding
an extension. The engine (the actual diffing) stays in C++ where it belongs.

Schema, from DatabaseWriter::PrepareDatabase:

    file                one row per input binary, id 1 = primary, 2 = secondary.
                        `functions` counts non-library functions only, with the
                        rest in `libfunctions`; a total is the two summed.
    function            THE MATCH TABLE. One row per matched function pair:
                        address1/name1 and address2/name2 side by side, plus
                        similarity, confidence, flags, algorithm (FK), evaluate,
                        commentsported and the pair's basicblocks/edges/
                        instructions counts. UNIQUE(address1, address2).
    basicblock          matched basic block pairs, FK functionid -> function.id
    instruction         matched instruction pairs, FK -> basicblock.id
    functionalgorithm   id -> step name, e.g. "function: manual"
    metadata            version, the two file ids, overall similarity/confidence

There is no functionmatch table and no per-input function list: unmatched
functions are not stored. Recovering them means comparing these matches against
the function lists in the two .BinExport inputs.

Two conventions worth knowing:

* A match is *manual* when its confidence is 1.0 and its algorithm name
  contains "manual" -- the rule FixedPointInfo::IsManual() applies. The
  `evaluate` column is not that flag; DatabaseWriter always writes 0 to it.
* Addresses are stored as signed BIGINTs. An address above 2**63 comes back
  negative from sqlite and has to be masked; see _to_unsigned.
"""

import sqlite3
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Sequence

MANUAL_ALGORITHM = "function: manual"

_UINT64_MASK = (1 << 64) - 1
_INT64_MIN = -(1 << 63)


def _to_unsigned(value: int) -> int:
    """sqlite stores addresses as signed 64-bit; undo that."""
    return value & _UINT64_MASK if value < 0 else value


def _to_signed(value: int) -> int:
    """Inverse of _to_unsigned, for values on their way back into sqlite."""
    value &= _UINT64_MASK
    return value + _INT64_MIN * 2 if value >= (1 << 63) else value


@dataclass
class FunctionMatch:
    """One row of the `function` table."""

    id: int
    address_primary: int
    name_primary: str
    address_secondary: int
    name_secondary: str
    similarity: float
    confidence: float
    flags: int
    algorithm: str
    comments_ported: bool
    basic_blocks: int
    edges: int
    instructions: int

    @property
    def manual(self) -> bool:
        return self.confidence == 1.0 and "manual" in self.algorithm


@dataclass
class FileInfo:
    """One row of the `file` table. Counts include library code."""

    id: int
    filename: str
    exe_filename: str
    hash: str
    functions: int
    calls: int
    basic_blocks: int
    edges: int
    instructions: int


@dataclass(frozen=True)
class DiffMetadata:
    """The `metadata` row: what the engine concluded about the pair as a whole.

    Overall similarity and confidence live only here -- the `file` table has
    per-binary counts and the `function` table has per-match scores, so a
    caller wanting "how alike are these two binaries" has nowhere else to look.
    """

    version: str
    description: str
    created: str
    modified: str
    similarity: float
    confidence: float


def _ordered_file_rows(connection, columns):
    """Use the recorded side IDs, including when the secondary sorts first."""
    rows = connection.execute(f"SELECT {columns} FROM file ORDER BY id").fetchall()
    fields = {r[1] for r in connection.execute("PRAGMA table_info(metadata)")}
    if not {"file1", "file2"} <= fields:
        return rows
    sides = connection.execute("SELECT file1, file2 FROM metadata LIMIT 1").fetchone()
    if sides is None:
        return rows
    by_id = {row[0]: row for row in rows}
    if sides[0] == sides[1] or any(i not in by_id for i in sides):
        raise ValueError("Invalid primary or secondary file in comparison metadata")
    return [by_id[i] for i in sides]


class BinDiffDatabase:
    """A .BinDiff file, opened for reading or for editing.

    Edits are ordinary sqlite writes inside a transaction; call commit() to keep
    them or rollback() to discard. Nothing is buffered in a parallel Python
    structure, so there is no way for the object and the file to disagree.

        with BinDiffDatabase.open("a_vs_b.BinDiff", read_only=False) as db:
            db.add_manual_match(0x401000, 0x401050)
            db.commit()
    """

    def __init__(self, connection: sqlite3.Connection, path: str,
                 read_only: bool):
        self._connection = connection
        self._path = path
        self._read_only = read_only

    @classmethod
    def open(cls, path: str, read_only: bool = True) -> "BinDiffDatabase":
        """Opens `path`. Refuses to create one: sqlite would happily make an
        empty database out of a typo, and an empty .BinDiff reads as a diff that
        found nothing rather than as an error."""
        uri = f"file:{path}?mode={'ro' if read_only else 'rw'}"
        try:
            connection = sqlite3.connect(uri, uri=True)
        except sqlite3.OperationalError as exc:
            raise FileNotFoundError(f"cannot open {path}: {exc}") from exc
        connection.row_factory = sqlite3.Row
        db = cls(connection, path, read_only)
        try:
            db._check_schema()
        except Exception:
            connection.close()
            raise
        return db

    def _check_schema(self) -> None:
        names = {row["name"] for row in self._connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
        missing = {"function", "functionalgorithm", "file"} - names
        # BinDiff 7 results can predate the optional names on function rows.
        columns = {r[1] for r in self._connection.execute("PRAGMA table_info(function)")}
        self._has_names = {"name1", "name2"} <= columns
        self._names = "f.name1, f.name2" if self._has_names else "'' AS name1, '' AS name2"
        if missing:
            raise ValueError(
                f"{self._path} is not a .BinDiff database "
                f"(missing tables: {', '.join(sorted(missing))})")

    def __enter__(self) -> "BinDiffDatabase":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if exc_type is not None and not self._read_only:
            self.rollback()
        self.close()

    def close(self) -> None:
        self._connection.close()

    @property
    def has_unsaved_changes(self) -> bool:
        """True when this connection holds edits that commit() would keep.

        sqlite tracks it: a transaction is open exactly when a write has
        happened since the last commit or rollback. Asking it beats keeping a
        flag of our own, which would be a second thing to get wrong -- and
        would go stale the first time a new edit method forgot to set it.
        """
        return bool(self._connection.in_transaction)

    def commit(self) -> None:
        self._connection.commit()

    def rollback(self) -> None:
        self._connection.rollback()

    @property
    def path(self) -> str:
        return self._path

    # -- reading ------------------------------------------------------------

    def ambiguity_by_match(self):
        """Return (assignment route, other primary, other secondary) by match id."""
        from .ambiguity import ambiguity_sql

        fields, join = ambiguity_sql(self._connection)
        if not join:
            return {}
        rows = self._connection.execute(
            f"SELECT f.id, {fields} FROM function f {join} WHERE ma.via IS NOT NULL")
        return {row[0]: (row[1], row[2], row[3]) for row in rows}

    def matches(self, order_by_similarity: bool = True) -> List[FunctionMatch]:
        order = "ORDER BY f.similarity DESC" if order_by_similarity else "ORDER BY f.id"
        rows = self._connection.execute(f"""
            SELECT f.id, f.address1, f.address2, {self._names},
                   f.similarity, f.confidence, f.flags,
                   COALESCE(a.name, '') AS algorithm,
                   f.commentsported, f.basicblocks, f.edges, f.instructions
            FROM function AS f
            LEFT JOIN functionalgorithm AS a ON f.algorithm = a.id
            {order}
        """)
        return [self._row_to_match(row) for row in rows]

    def __iter__(self) -> Iterator[FunctionMatch]:
        return iter(self.matches())

    def __len__(self) -> int:
        return self.num_matches()

    @staticmethod
    def _row_to_match(row: sqlite3.Row) -> FunctionMatch:
        return FunctionMatch(
            id=row["id"],
            address_primary=_to_unsigned(row["address1"]),
            name_primary=row["name1"] or "",
            address_secondary=_to_unsigned(row["address2"]),
            name_secondary=row["name2"] or "",
            similarity=row["similarity"],
            confidence=row["confidence"],
            flags=row["flags"] or 0,
            algorithm=row["algorithm"],
            comments_ported=bool(row["commentsported"]),
            basic_blocks=row["basicblocks"] or 0,
            edges=row["edges"] or 0,
            instructions=row["instructions"] or 0,
        )

    def num_matches(self) -> int:
        return self._connection.execute(
            "SELECT COUNT(*) FROM function").fetchone()[0]

    def find_match(self, *, primary: Optional[int] = None,
                   secondary: Optional[int] = None) -> Optional[FunctionMatch]:
        """Returns the match involving an address, or None.

        A function participates in at most one match per side, so at most one
        row can come back.
        """
        if (primary is None) == (secondary is None):
            raise ValueError("pass exactly one of primary= or secondary=")
        column = "address1" if primary is not None else "address2"
        address = _to_signed(primary if primary is not None else secondary)
        return self._lookup_match(column, address)

    def match_by_id(self, match_id: int) -> Optional[FunctionMatch]:
        """Look up one selected row by its database ID."""
        return self._lookup_match("id", match_id)

    def _lookup_match(self, column: str, value: int) -> Optional[FunctionMatch]:
        row = self._connection.execute(f"""
            SELECT f.id, f.address1, f.address2, {self._names},
                   f.similarity, f.confidence, f.flags,
                   COALESCE(a.name, '') AS algorithm,
                   f.commentsported, f.basicblocks, f.edges, f.instructions
            FROM function AS f
            LEFT JOIN functionalgorithm AS a ON f.algorithm = a.id
            WHERE f.{column} = ?
        """, (value,)).fetchone()
        return self._row_to_match(row) if row else None

    def files(self) -> List[FileInfo]:
        """The two input binaries. Counts include library code."""
        rows = _ordered_file_rows(self._connection, """
            id, filename, exefilename, hash,
                   functions + libfunctions AS functions,
                   calls,
                   basicblocks + libbasicblocks AS basicblocks,
                   edges + libedges AS edges,
                   instructions + libinstructions AS instructions
        """)
        return [FileInfo(id=r["id"], filename=r["filename"],
                         exe_filename=r["exefilename"], hash=r["hash"],
                         functions=r["functions"], calls=r["calls"],
                         basic_blocks=r["basicblocks"], edges=r["edges"],
                         instructions=r["instructions"]) for r in rows]

    def metadata(self) -> Optional[DiffMetadata]:
        """The overall result, or None for a file that carries no metadata row.

        None rather than a zeroed record: a result written by an older tool may
        genuinely have nothing here, and reporting 0% similarity would be a
        claim rather than an absence.
        """
        row = self._connection.execute(
            "SELECT version, description, created, modified, similarity, "
            "confidence FROM metadata LIMIT 1").fetchone()
        if row is None:
            return None
        return DiffMetadata(
            version=row["version"] or "",
            description=row["description"] or "",
            created=str(row["created"] or ""),
            modified=str(row["modified"] or ""),
            similarity=row["similarity"] or 0.0,
            confidence=row["confidence"] or 0.0,
        )

    # SQLite takes far more bound variables than this, but a longer IN list
    # stops helping: the join is unindexed, so past a few hundred ids the
    # planner scans regardless and the parameters are pure overhead.
    _IN_CLAUSE_LIMIT = 400

    def instruction_matches(self, match_id: Optional[int] = None
                            ) -> List[tuple]:
        """Matched instruction address pairs, as (primary, secondary).

        These come from the `instruction` table, joined up through `basicblock`
        to the function match. They are what makes precise comment porting
        possible: a function-level match alone would only let you guess where
        inside the function a comment belongs.
        """
        query = """
            SELECT i.address1, i.address2
            FROM instruction AS i
            INNER JOIN basicblock AS b ON i.basicblockid = b.id
        """
        params: tuple = ()
        if match_id is not None:
            query += " WHERE b.functionid = ?"
            params = (match_id,)
        return [(_to_unsigned(row[0]), _to_unsigned(row[1]))
                for row in self._connection.execute(query, params)]

    def instruction_matches_for(self, match_ids: Optional[Sequence[int]] = None
                                ) -> Dict[int, List[tuple]]:
        """The same pairs, for many matches at once, grouped by match.

        One scan instead of one per match. `instruction` joins to the function
        match through `basicblock`, and upstream's schema indexes neither side
        of that join, so every call is a scan of a table with millions of rows
        in it. Called in a loop over a selection it is quadratic in disguise:
        planning comment ports for 1237 matches took **110 seconds** and
        froze the UI for all of it, to produce seven comments.

        Above a few hundred ids the IN clause stops paying for itself -- the
        scan happens either way -- so the filter is dropped and the grouping
        does the work.
        """
        wanted = None if match_ids is None else set(match_ids)
        query = """
            SELECT b.functionid, i.address1, i.address2
            FROM instruction AS i
            INNER JOIN basicblock AS b ON i.basicblockid = b.id
        """
        params: tuple = ()
        if wanted is not None and len(wanted) <= self._IN_CLAUSE_LIMIT:
            ids = sorted(wanted)
            query += f" WHERE b.functionid IN ({','.join('?' * len(ids))})"
            params = tuple(ids)

        grouped: Dict[int, List[tuple]] = {}
        for function_id, primary, secondary in self._connection.execute(
                query, params):
            if wanted is not None and function_id not in wanted:
                continue
            grouped.setdefault(function_id, []).append(
                (_to_unsigned(primary), _to_unsigned(secondary)))
        return grouped

    def match_evidence(self, match_id, *, with_pairs=False):
        """Read block assignments once, optionally reusing them for the graph."""
        from collections import Counter
        from .ambiguity import ambiguity_sql

        sql = self._connection
        columns, join = ambiguity_sql(sql)
        reasons = []
        if join:
            row = sql.execute(f"SELECT {columns} FROM function f {join} WHERE f.id=?",
                              (match_id,)).fetchone()
            if row and row[0]:
                if row[0] != "direct":
                    reasons.append("Multiple functions shared a call position.")
                if row[1] or row[2]:
                    reasons.append("Other eligible partners competed for this pair.")

        labels = {}
        if sql.execute("PRAGMA table_info(basicblockalgorithm)").fetchone():
            labels = dict(sql.execute("SELECT id, name FROM basicblockalgorithm"))
        counts = Counter()
        pairs = []
        fields = "algorithm" if labels else "NULL"
        if with_pairs:
            fields += ", address1, address2"
        for row in sql.execute(f"SELECT {fields} FROM basicblock WHERE functionid=?",
                               (match_id,)):
            counts[labels.get(row[0]) or "Unknown"] += 1
            if with_pairs:
                pairs.append((_to_unsigned(row[1]), _to_unsigned(row[2])))
        if not counts:
            reasons.append("No matched blocks were recorded.")
        evidence = dict(blocks=sorted(counts.items(), key=lambda x: (-x[1], x[0])),
                        review=reasons)
        evidence.update(self.match_details(match_id, preview=True))
        return (evidence, pairs) if with_pairs else evidence

    def match_details(self, match_id: int, *, preview=False) -> dict:
        """Optional NG records for a pair. Absent tables contribute no keys.

        The inspector asks for bounded previews. The default returns all stored
        values, including configuration and serialized feature vectors.
        """
        sql = self._connection
        tables = {name for (name,) in sql.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name IN "
            "('match_evidence','match_candidates','function_metadata',"
            "'diff_provenance','review_history')")}
        if not tables:
            return {}
        row = sql.execute("SELECT f.address1,f.address2,a.name FROM function f "
                          "LEFT JOIN functionalgorithm a ON a.id=f.algorithm WHERE f.id=?",
                          (match_id,)).fetchone()
        if not row:
            return {}
        left, right, algorithm = row
        pair = (left, right)
        result = {}
        limit = " LIMIT 64" if preview else ""

        def field(name):
            if not preview:
                return name
            return (f"CASE WHEN length({name})>512 THEN substr({name},1,512)||'…' "
                    f"ELSE {name} END")

        # A replacement can have exactly the original addresses or row ID.
        # Original engine evidence must not be presented as a manual decision.
        if algorithm and "manual" not in algorithm:
            if "match_evidence" in tables:
                result["facts"] = [tuple(r) for r in sql.execute(
                    f"SELECT {field('kind')},{field('value')} FROM match_evidence "
                    "WHERE address1=? AND address2=? ORDER BY kind" + limit, pair)]
            if "match_candidates" in tables:
                result["candidates"] = [
                    (hex(_to_unsigned(a)), hex(_to_unsigned(b)), step, score, reason)
                    for a, b, step, score, reason in sql.execute(
                        f"SELECT address1,address2,{field('algorithm')},score,{field('reason')} "
                        "FROM match_candidates WHERE address1=? OR address2=? "
                        "ORDER BY score DESC,address1,address2" + limit, pair)]
        if "function_metadata" in tables:
            result["metadata"] = [tuple(r) for r in sql.execute(
                f"SELECT side,{field('name')},{field('kind')},{field('value')} "
                "FROM function_metadata WHERE (side=1 AND address=?) OR (side=2 AND address=?) "
                "ORDER BY kind,side,name" + limit, pair)]
        if "diff_provenance" in tables:
            result["provenance"] = dict(sql.execute(
                f"SELECT {field('key')},{field('value')} FROM diff_provenance ORDER BY key" + limit))
        if "review_history" in tables and "address1" in {
                r[1] for r in sql.execute("PRAGMA table_info(review_history)")}:
            result["history"] = [tuple(r) for r in sql.execute(
                f"SELECT {field('action')},{field('created')} FROM review_history "
                "WHERE address1=? AND address2=? ORDER BY id DESC" + limit, pair)][::-1]
        return result

    def basic_block_matches(self, match_id: int) -> List[tuple]:
        """Matched basic block pairs for one function match.

        What makes a flow-graph diff possible: it says which blocks of the
        primary function were paired, and with what on the secondary side.
        Blocks absent from this list are what actually changed.
        """
        rows = self._connection.execute(
            "SELECT address1, address2 FROM basicblock WHERE functionid = ?",
            (match_id,))
        return [(_to_unsigned(r[0]), _to_unsigned(r[1])) for r in rows]

    def algorithms(self) -> dict:
        """Maps algorithm name -> id."""
        return {row["name"]: row["id"] for row in self._connection.execute(
            "SELECT id, name FROM functionalgorithm")}

    def algorithm_statistics(self) -> dict:
        """Return direct matches, share, exclusive time, calls and downstream pairs.

        Attribution follows the current result, including manual edits. Shares
        use separate function and basic-block totals, including implicit steps.
        Runtime counters describe the original run. Downstream counts pairs
        made by other nested algorithms at the same level. Multiple enclosing
        steps can see the same pair. Unrecorded counters are None.
        """
        tables = {row[0] for row in self._connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
        timings = {}
        if "algorithm_runtime" in tables:
            columns = {row[1] for row in self._connection.execute(
                "PRAGMA table_info(algorithm_runtime)")}
            field = "downstream_matches" if "downstream_matches" in columns else "NULL"
            timings = {name: (ns / 1_000_000, calls, downstream)
                       for name, ns, calls, downstream in self._connection.execute(
                           f"SELECT name, elapsed_ns, invocations, {field} FROM algorithm_runtime")}
        stats = {}
        for table in ("function", "basicblock"):
            if table not in tables or table + "algorithm" not in tables:
                continue
            # Aggregate once, then join the small result to the registered
            # steps so algorithms which matched nothing still get a row.
            counts = self._connection.execute(f"""
                SELECT a.name, COALESCE(c.n, 0)
                FROM {table}algorithm a
                LEFT JOIN (SELECT algorithm, COUNT(*) AS n FROM {table}
                           GROUP BY algorithm) c ON c.algorithm = a.id
                ORDER BY a.id
            """).fetchall()
            total = sum(n for _, n in counts)
            for name, n in counts:
                elapsed, calls, downstream = timings.get(name, (None, None, None))
                stats[name] = dict(matches=n, share=100.0 * n / total if total else 0.0,
                                   time=elapsed, calls=calls, downstream=downstream)
        return stats

    # -- writing ------------------------------------------------------------

    def _require_writable(self) -> None:
        if self._read_only:
            raise PermissionError(
                "database opened read-only; reopen with read_only=False")

    def _manual_algorithm_id(self) -> int:
        row = self._connection.execute(
            "SELECT id FROM functionalgorithm WHERE name = ?",
            (MANUAL_ALGORITHM,)).fetchone()
        if row is not None:
            return row["id"]
        # Every database DatabaseWriter produces has this row, but a
        # hand-assembled one might not.
        next_id = (self._connection.execute(
            "SELECT COALESCE(MAX(id), 0) FROM functionalgorithm"
        ).fetchone()[0]) + 1
        self._connection.execute(
            "INSERT INTO functionalgorithm VALUES (?, ?)",
            (next_id, MANUAL_ALGORITHM))
        return next_id

    def add_manual_match(self, primary_address: int, secondary_address: int,
                         *, name_primary: str = "",
                         name_secondary: str = "") -> FunctionMatch:
        """Records a manual match between two function entry points.

        Manual means confidence 1.0 against the "function: manual" algorithm,
        which is what makes IsManual() true on read-back.

        Raises ValueError if either function is already matched. The schema's
        UNIQUE(address1, address2) only stops the identical pair being inserted
        twice; it would happily let one function match two different ones, which
        is not a state the format is meant to represent.
        """
        self._require_writable()

        existing = self.find_match(primary=primary_address)
        if existing is not None:
            raise ValueError(
                f"primary 0x{primary_address:x} is already matched to "
                f"0x{existing.address_secondary:x}")
        existing = self.find_match(secondary=secondary_address)
        if existing is not None:
            raise ValueError(
                f"secondary 0x{secondary_address:x} is already matched to "
                f"0x{existing.address_primary:x}")

        algorithm_id = self._manual_algorithm_id()
        next_id = (self._connection.execute(
            "SELECT COALESCE(MAX(id), 0) FROM function").fetchone()[0]) + 1

        # Counts are left at 0: they describe how much of the two functions the
        # differ managed to pair up, and a manual match has paired nothing at
        # the basic block level. Running an incremental diff would fill them in.
        fields = [next_id, _to_signed(primary_address), _to_signed(secondary_address)]
        if self._has_names:
            fields.insert(2, name_primary)
            fields.append(name_secondary)
        fields.extend([1.0, 1.0, 0, algorithm_id, 0, 0, 0, 0, 0])
        placeholders = ",".join("?" * len(fields))
        self._connection.execute(f"INSERT INTO function VALUES ({placeholders})", fields)
        self._record_review("add", [next_id])
        return self.find_match(primary=primary_address)

    def _record_review(self, action, ids):
        """Append address-based decisions in the same transaction as the edit."""
        sql = self._connection
        if not sql.in_transaction:
            sql.execute("BEGIN")
        sql.execute("""CREATE TABLE IF NOT EXISTS review_history(
            id INTEGER PRIMARY KEY, action TEXT NOT NULL, address1 INTEGER NOT NULL,
            address2 INTEGER NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP)""")
        sql.execute("CREATE INDEX IF NOT EXISTS review_history_pair ON review_history(address1,address2)")
        if ids:
            marks = ",".join("?" * len(ids))
            sql.execute("INSERT INTO review_history(action,address1,address2) "
                        f"SELECT ?,address1,address2 FROM function WHERE id IN ({marks})",
                        [action, *ids])

    def delete_matches(self, ids: Sequence[int], *, _event="remove") -> int:
        """Deletes matches by row id, with their basic block and instruction
        rows. Returns how many were deleted."""
        self._require_writable()
        ids = list(ids)
        if not ids:
            return 0
        placeholders = ",".join("?" * len(ids))
        self._record_review(_event, ids)
        # instruction -> basicblock -> function, so unwind in that order;
        # sqlite does not enforce these foreign keys by default.
        self._connection.execute(
            f"DELETE FROM instruction WHERE basicblockid IN "
            f"(SELECT id FROM basicblock WHERE functionid IN ({placeholders}))",
            ids)
        self._connection.execute(
            f"DELETE FROM basicblock WHERE functionid IN ({placeholders})", ids)
        cursor = self._connection.execute(
            f"DELETE FROM function WHERE id IN ({placeholders})", ids)
        return cursor.rowcount

    def confirm_matches(self, ids: Sequence[int], *, _event="confirm") -> int:
        """Marks matches as manually confirmed: full confidence against the
        manual algorithm. Returns how many rows changed."""
        self._require_writable()
        ids = list(ids)
        if not ids:
            return 0
        algorithm_id = self._manual_algorithm_id()
        placeholders = ",".join("?" * len(ids))
        self._record_review(_event, ids)
        cursor = self._connection.execute(
            f"UPDATE function SET confidence = 1.0, algorithm = ? "
            f"WHERE id IN ({placeholders})", [algorithm_id] + ids)
        return cursor.rowcount

    def set_primary_names(self, names) -> int:
        """Records ported names on the primary side of each match.

        A .BinDiff stores the names the differ saw. Porting renames the
        function in IDA and, without this, leaves the result file describing a
        function that no longer answers to that name: the matched-functions
        table goes on showing sub_1300B17C0 after it has become
        mba_remove_insn, and a result reopened later disagrees with the
        database it came from.

        Upstream does the same thing -- ida/results.cc updates its call graph's
        name for the vertex right after set_name -- so a saved result reflects
        the porting either way.

        `names` maps match id to the new primary name. Staged like every other
        edit; commit() keeps it.
        """
        self._require_writable()
        updates = [(name, match_id) for match_id, name in dict(names).items()
                   if name]
        if not updates or not self._has_names:
            return 0
        self._connection.executemany(
            "UPDATE function SET name1 = ? WHERE id = ?", updates)
        return len(updates)

    def set_comments_ported(self, ids: Sequence[int],
                            ported: bool = True) -> int:
        """Records whether comments have been ported for these matches.

        This is bookkeeping only -- it does not move any comment. The caller is
        what actually reads and writes them in the disassembler.
        """
        self._require_writable()
        ids = list(ids)
        if not ids:
            return 0
        placeholders = ",".join("?" * len(ids))
        cursor = self._connection.execute(
            f"UPDATE function SET commentsported = ? "
            f"WHERE id IN ({placeholders})", [1 if ported else 0] + ids)
        return cursor.rowcount
