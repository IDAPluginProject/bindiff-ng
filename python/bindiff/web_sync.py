"""One expiring browser selection per loopback service, shared by IDA views."""
from dataclasses import dataclass
from pathlib import Path
import re
from threading import Lock
from time import monotonic

from .database import BinDiffDatabase
from .web_api import _export_id
from .web_review import reviewed_path

_lock = Lock()
_TTL = 5


@dataclass
class _Selection:
    session: str
    path: Path
    match: int
    browser_seen: float
    ida_seen: float = float("-inf")


def sync_request(service, body):
    """Only explicit selection changes write. Heartbeats read the latest match."""
    with _lock:
        now = monotonic()
        current = getattr(service, "_navigation", None)
        if current and now - current.browser_seen > _TTL:
            current = service._navigation = None
        if body.get("client") == "browser":
            session = body.get("session")
            if not isinstance(session, str) or not re.fullmatch("[0-9a-f]{32}", session):
                raise ValueError("Invalid sync session.")
            if body.get("stop") is True:
                if current and current.session == session:
                    service._navigation = None
                return {}
            primary = _export_id(body.get("primary"))
            secondary = _export_id(body.get("secondary"))
            config = body.get("config_id")
            path = service.database_for(primary, secondary, config)
            if current and (current.session != session or current.path != path):
                raise ValueError("Another browser comparison is syncing with IDA.")
            if "match" in body:
                match = body["match"]
                if type(match) is not int or not 0 < match < 2**63 or not path.is_file():
                    raise ValueError("Invalid sync target.")
                with BinDiffDatabase.open(str(reviewed_path(path))) as db:
                    if not db.match_by_id(match):
                        raise ValueError("Unknown match.")
                if current is None:
                    current = service._navigation = _Selection(session, path, match, now)
                current.match = match
            if not current:
                return dict(connected=False, match=None)
            current.browser_seen = now
            return dict(connected=now - current.ida_seen <= _TTL, match=current.match)
        if body.get("client") != "ida":
            raise ValueError("Unknown sync client.")
        hashes = body.get("hashes")
        if (not isinstance(hashes, list) or not 1 <= len(hashes) <= 2
                or not all(isinstance(h, str) and re.fullmatch("[0-9a-f]{32}([0-9a-f]{32})?", h)
                           for h in hashes)):
            raise ValueError("Invalid binary hashes.")
        address = body.get("address")
        if address is not None and (not isinstance(address, str)
                                    or not re.fullmatch("0x[0-9a-f]{1,16}", address)):
            raise ValueError("Invalid function address.")
        if not current or not current.path.is_file():
            return {}
        with BinDiffDatabase.open(str(reviewed_path(current.path))) as db:
            sides = [(side, file.hash.lower()) for side, file in
                     zip(("primary", "secondary"), db.files())
                     if file.hash and file.hash.lower() in hashes]
            if len(sides) != 1:
                return {}
            side, digest = sides[0]
            current.ida_seen = now
            if address is not None:
                row = db.find_match(**{side: int(address, 16)})
                if not row:
                    return {}
                current.match = row.id
            else:
                row = db.match_by_id(current.match)
            if not row:
                return {}
            return dict(hash=digest, address=hex(getattr(row, "address_" + side)),
                        session=current.session, match=row.id)
