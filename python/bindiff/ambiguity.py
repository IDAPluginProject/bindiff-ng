"""Read optional neighbor assignment evidence without attaching it to manual edits."""
import sqlite3


def ambiguity_sql(db: sqlite3.Connection) -> tuple[str, str]:
    """Return additional SELECT expressions and a LEFT JOIN for function alias f."""
    fields = ("via", "eligible_other_left", "eligible_other_right")
    columns = {row[1] for row in db.execute("PRAGMA table_info(match_ambiguity)")}
    if not {"address1", "address2", *fields} <= columns:
        return ", ".join(f"NULL AS {name}" for name in fields), ""
    return ", ".join(f"ma.{name}" for name in fields), """
        LEFT JOIN match_ambiguity AS ma
          ON ma.address1 = f.address1 AND ma.address2 = f.address2
         AND f.algorithm IN (
             SELECT id FROM functionalgorithm
             WHERE name = 'function: call graph neighbour assignment')
    """
