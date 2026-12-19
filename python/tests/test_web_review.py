"""Review a real engine result and reopen its edit history."""
from pathlib import Path
from shutil import copyfile

import pytest

from bindiff.database import BinDiffDatabase
from bindiff.server import BinDiffService
from bindiff.web_review import review_request, reviewed_path


@pytest.fixture
def pair(tmp_path):
    service = BinDiffService(tmp_path)
    fixtures = Path(__file__).resolve().parents[2] / "fixtures" / "insider"
    a, b = (service.upload((fixtures / f"insider_{c}.BinExport").read_bytes())
            for c in ("gcc", "lcc"))
    service.diff(a, b)
    return dict(primary=a, secondary=b)


@pytest.mark.requires_extension
def test_review(tmp_path, pair):
    def review(action, **kwargs):
        return review_request(BinDiffService(tmp_path), dict(pair, action=action, **kwargs))

    service = BinDiffService(tmp_path)
    a, b = pair.values()
    original = service.database_for(a, b)
    before = original.read_bytes()
    with BinDiffDatabase.open(str(original)) as db:
        row = next(m for m in db if m.name_secondary == "_xor")
        blocks = db.basic_block_matches(row.id)
        instructions = db.instruction_matches(row.id)
    addresses = dict(address_primary=hex(row.address_primary),
                     address_secondary=hex(row.address_secondary))
    assert review("list")["revision"] == 0
    assert reviewed_path(original) == original
    with pytest.raises(ValueError):
        review("add", revision=0, **addresses)
    assert reviewed_path(original) == original
    review("confirm", revision=0, match=row.id)
    with BinDiffDatabase.open(str(reviewed_path(original))) as db:
        assert db.match_by_id(row.id).manual
    with pytest.raises(ValueError):
        review("remove", revision=0, match=row.id)
    removed = review("remove", revision=1, match=row.id)
    assert addresses["address_primary"] in [c["address"] for c in removed["primary"]]
    assert addresses["address_secondary"] in [c["address"] for c in removed["secondary"]]
    preview = review("preview", **addresses)
    assert preview["primary"] and preview["secondary"]
    added = review("add", revision=2, **addresses)
    assert added["match"] != row.id
    assert review("undo", revision=3)["redo"]
    assert review("undo", revision=4)["match"] == row.id
    assert not review("undo", revision=5)["undo"]
    with BinDiffDatabase.open(str(reviewed_path(original))) as db:
        assert db.match_by_id(row.id) == row
        assert db.basic_block_matches(row.id) == blocks
        assert db.instruction_matches(row.id) == instructions
    review("redo", revision=6)
    review("redo", revision=7)
    assert review("redo", revision=8)["match"] == added["match"]
    review("undo", revision=9)
    branch = review("add", revision=10, **addresses)
    assert branch["match"] > added["match"] and not branch["redo"]
    with pytest.raises(ValueError):
        review("redo", revision=11)
    assert original.read_bytes() == before
    for isolated in (service.database_for(b, a), service.database_for(a, b, "a" * 64)):
        copyfile(original, isolated)
        assert reviewed_path(isolated) == isolated
