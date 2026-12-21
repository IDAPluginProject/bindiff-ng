"""Review a real engine result and reopen its edit history."""
import os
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
    with pytest.raises(ValueError, match="unmatched"):
        review("preview", graph_side="primary", **addresses)
    review("confirm", revision=0, match=row.id)
    with BinDiffDatabase.open(str(reviewed_path(original))) as db:
        assert db.match_by_id(row.id).manual
    with pytest.raises(ValueError):
        review("remove", revision=0, match=row.id)
    removed = review("remove", revision=1, match=row.id)
    assert addresses["address_primary"] in [c["address"] for c in removed["primary"]]
    assert addresses["address_secondary"] in [c["address"] for c in removed["secondary"]]
    for side in ("primary", "secondary"):
        key = "address_" + side
        graph = review("preview", graph_side=side, **{key: addresses[key]})
        assert addresses[key] in {block["address"] for block in graph["blocks"]}
    assert review("list")["revision"] == removed["revision"]
    preview = review("preview", **addresses)
    assert preview["primary"] and preview["secondary"]
    added = review("add", revision=2, **addresses)
    assert added["match"] != row.id
    with BinDiffDatabase.open(str(reviewed_path(original))) as db:
        assert db.basic_block_matches(added["match"]) == blocks
        assert db.instruction_matches(added["match"]) == instructions
        last_block = db._connection.execute("SELECT MAX(id) FROM basicblock").fetchone()[0]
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
    with BinDiffDatabase.open(str(reviewed_path(original))) as db:
        first_block = db._connection.execute(
            "SELECT MIN(id) FROM basicblock WHERE functionid=?", (branch["match"],)).fetchone()[0]
        assert first_block > last_block
    with pytest.raises(ValueError):
        review("redo", revision=11)
    assert original.read_bytes() == before
    for isolated in (service.database_for(b, a), service.database_for(a, b, "a" * 64)):
        copyfile(original, isolated)
        assert reviewed_path(isolated) == isolated


@pytest.mark.requires_extension
def test_refine_unmatched_pair(tmp_path, pair):
    service = BinDiffService(tmp_path)
    path = service.database_for(pair["primary"], pair["secondary"])

    def review(action, revision, **kwargs):
        return review_request(service, dict(pair, action=action, revision=revision, **kwargs))

    with BinDiffDatabase.open(str(path)) as db:
        assert not db.find_match(primary=0x401970)
        assert not db.find_match(secondary=0x401020)
        keep = next(m for m in db if m.name_secondary == "_xor")
        original_count = len(db.matches())
        original_instructions = db.instruction_matches(keep.id)
    review("confirm", 0, match=keep.id)
    args = dict(address_primary="0x401970", address_secondary="0x401020")
    match = review("add", 1, **args)["match"]

    def mappings():
        with BinDiffDatabase.open(str(reviewed_path(path))) as db:
            assert len(db.matches()) == original_count + 1
            assert db.match_by_id(keep.id).manual
            assert db.instruction_matches(keep.id) == original_instructions
            assert not db._connection.execute("PRAGMA foreign_key_check(basicblock)").fetchall()
            assert not db._connection.execute("PRAGMA foreign_key_check(instruction)").fetchall()
            return db.match_by_id(match), db.basic_block_matches(match), db.instruction_matches(match)

    row, blocks, instructions = mappings()
    assert row.manual
    # Independent oracle: native incremental_diff seeded with this pair.
    assert row.similarity == pytest.approx(0.1623992757)
    assert (row.basic_blocks, row.edges, row.instructions, row.flags) == (6, 4, 8, 55)
    assert len(blocks) == 6 and (0x4019D9, 0x401066) in blocks
    assert len(instructions) == 8 and (0x40197D, 0x401036) in instructions
    review("undo", 2)
    with BinDiffDatabase.open(str(reviewed_path(path))) as db:
        assert not db.match_by_id(match)
        assert not db.basic_block_matches(match)
        assert not db._connection.execute("PRAGMA foreign_key_check(instruction)").fetchall()
    assert review("redo", 3)["match"] == match
    assert mappings() == (row, blocks, instructions)


@pytest.fixture
def missing_graph(monkeypatch):
    from bindiff import refinement

    native = refinement._refine

    def fail(args, options, config_id):
        if os.getenv("SUPERLITE_REAL") == "1":
            return native((*args[:2], 0, *args[3:]), options, config_id)
        raise ValueError("Function missing from BinExport")

    monkeypatch.setattr(refinement, "_refine", fail)


@pytest.mark.requires_extension
def test_refinement_rollback(tmp_path, pair, missing_graph):
    service = BinDiffService(tmp_path)
    path = service.database_for(pair["primary"], pair["secondary"])
    args = dict(pair, action="add", revision=0,
                address_primary="0x401970", address_secondary="0x401020")

    with pytest.raises(ValueError, match="Function missing"):
        review_request(service, args)
    assert reviewed_path(path) == path
    with BinDiffDatabase.open(str(path)) as db:
        keep = next(m for m in db if m.name_secondary == "_xor")
    review_request(service, dict(pair, action="confirm", revision=0, match=keep.id))
    with pytest.raises(ValueError, match="Function missing"):
        review_request(service, dict(args, revision=1))
    assert review_request(service, dict(pair, action="list"))["revision"] == 1
    with BinDiffDatabase.open(str(reviewed_path(path))) as db:
        assert not db.find_match(primary=0x401970)
        assert db.match_by_id(keep.id).manual


@pytest.mark.requires_extension
def test_refine_configured_pair(tmp_path, pair):
    from bindiff import core
    from bindiff.matching import BLOCK, preset_config

    service = BinDiffService(tmp_path)
    options = preset_config("Default")
    options[BLOCK] = [{"name": "basicBlock: entry point matching", "confidence": 1.0}]
    result = service.diff(pair["primary"], pair["secondary"], options=options)
    path = Path(result.database)
    args = dict(pair, action="add", revision=0, config_id=result.config_id,
                address_primary="0x401384", address_secondary="0x401020")
    before = core.get_config()
    with pytest.raises(ValueError, match="Matching profile changed"):
        review_request(service, dict(args, options=preset_config("Default")))
    assert reviewed_path(path) == path
    match = review_request(service, dict(args, options=options))["match"]
    assert core.get_config() == before
    with BinDiffDatabase.open(str(reviewed_path(path))) as db:
        row = db.match_by_id(match)
        assert row.manual
        assert row.similarity == pytest.approx(0.1448516746)
        assert db.basic_block_matches(match) == [(0x401384, 0x401020)]
        assert len(db.instruction_matches(match)) == 3

    # Older clients supply the profile ID alone. The database still records
    # the ordered block steps, even though it lacks their custom weights.
    review_request(service, dict(pair, action="undo", revision=1, config_id=result.config_id))
    legacy = review_request(service, dict(args, revision=2))["match"]
    with BinDiffDatabase.open(str(reviewed_path(path))) as db:
        assert db.basic_block_matches(legacy) == [(0x401384, 0x401020)]


@pytest.mark.requires_extension
def test_legacy_review_reserves_removed_block_ids(tmp_path, pair):
    service = BinDiffService(tmp_path)
    path = service.database_for(pair["primary"], pair["secondary"])
    with BinDiffDatabase.open(str(path)) as db:
        last, match = db._connection.execute(
            "SELECT id, functionid FROM basicblock ORDER BY id DESC LIMIT 1").fetchone()
    review_request(service, dict(pair, action="remove", match=match, revision=0))
    with BinDiffDatabase.open(str(reviewed_path(path)), read_only=False) as db:
        db._connection.execute("CREATE TABLE legacy AS SELECT revision, cursor, highest "
                               "FROM review_state")
        db._connection.execute("DROP TABLE review_state")
        db._connection.execute("ALTER TABLE legacy RENAME TO review_state")
        db.commit()
    assert review_request(service, dict(pair, action="list"))["revision"] == 1
    added = review_request(service, dict(pair, action="add", revision=1,
                                         address_primary="0x401970", address_secondary="0x401020"))
    with BinDiffDatabase.open(str(reviewed_path(path))) as db:
        first = db._connection.execute(
            "SELECT MIN(id) FROM basicblock WHERE functionid=?", (added["match"],)).fetchone()[0]
        assert first > last
    review_request(service, dict(pair, action="undo", revision=2))
    assert review_request(service, dict(pair, action="undo", revision=3))["match"] == match


@pytest.mark.requires_extension
def test_reused_graphs_follow_current_seeds(tmp_path, pair):
    from bindiff import core
    from bindiff.refinement import _refine, _sessions

    service = BinDiffService(tmp_path)
    paths = tuple(str(service.exports.get(x)) for x in pair.values())
    with BinDiffDatabase.open(str(service.database_for(*pair.values()))) as db:
        seeds = [(m.address_primary, m.address_secondary) for m in db
                 if m.address_primary != 0x4015C0 and m.address_secondary != 0x404584]
        steps = [r[0] for r in db._connection.execute(
            "SELECT name FROM basicblockalgorithm ORDER BY id")]
    args = (*paths, 0x4015C0, 0x404584, seeds, steps)
    empty = (*args[:4], [], steps)
    seeded = core.refine_match(*args)
    unseeded = core.refine_match(*empty)
    assert seeded != unseeded
    assert _refine(args, None, None) == seeded
    session = _sessions.current
    assert _refine(empty, None, None) == unseeded
    with pytest.raises(ValueError, match="already matched"):
        _refine((*args[:4], seeds + [seeds[0]], steps), None, None)
    with pytest.raises(ValueError, match="Unknown block"):
        _refine((*args[:5], ["bad step"]), None, None)
    assert _refine(args, None, None) == seeded
    assert _sessions.current is session
    reversed_args = (paths[1], paths[0], args[3], args[2], [], steps)
    assert _refine(reversed_args, None, None) == core.refine_match(*reversed_args)
    assert _sessions.current is not session
    session = _sessions.current
    stat = Path(paths[0]).stat()
    os.utime(paths[0], ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
    assert _refine(reversed_args, None, None) == core.refine_match(*reversed_args)
    assert _sessions.current is not session
    _sessions.close()
    assert _sessions.current is None


@pytest.mark.requires_extension
def test_refinement_profile_reuse_and_expiry(insider_pair, monkeypatch):
    import json
    from bindiff import core, refinement
    from bindiff.matching import BLOCK, preset_config
    from bindiff.server import digest_of

    step = "basicBlock: entry point matching"
    args = (*map(str, insider_pair), 0x401384, 0x401020, [], [step])
    before = core.get_config()
    options = preset_config("Default")

    def refine(confidence, params=args):
        options[BLOCK] = [{"name": step, "confidence": confidence}]
        profile = digest_of(json.dumps(options, sort_keys=True).encode())
        return refinement._refine(params, options, profile)

    cache = refinement._sessions
    try:
        first = refine(1.0)
        worker = cache.current.process
        with pytest.raises(ValueError, match="Function missing"):
            refine(1.0, (*args[:2], 0, *args[3:]))
        assert refine(1.0) == first
        assert cache.current.process is worker
        assert refine(0.3) != first
        assert worker.poll() is not None
        assert refine(1.0) == first
        worker = cache.current.process
        worker.terminate()
        worker.wait(timeout=5)
        assert refine(1.0) == first
        assert cache.current.process is not worker
        assert core.get_config() == before
        monkeypatch.setattr(refinement, "_IDLE_SECONDS", 0.05)
        assert refine(1.0) == first
        worker = cache.current.process
        timer = cache.timer
        if timer:
            timer.join(timeout=10)
        assert cache.current is None
        assert worker.poll() is not None
    finally:
        cache.close()


@pytest.mark.requires_extension
def test_refinement_reloads_changed_limits(insider_pair):
    from bindiff import core
    from bindiff.refinement import _refine, _sessions

    args = (*map(str, insider_pair), 0x401384, 0x401020, [],
            ["basicBlock: entry point matching"])
    before = core.get_config()
    first = _refine(args, None, None)
    try:
        core.set_config({"flow_graph_limits": {"max_instructions": 1}})
        with pytest.raises(ValueError, match="no flow graph"):
            _refine(args, None, None)
    finally:
        core.set_config(before)
    assert _refine(args, None, None) == first
    _sessions.close()


@pytest.mark.requires_extension
def test_workbench_reuses_comparison_for_first_edit(tmp_path, pair):
    from bindiff import core
    from bindiff.refinement import _sessions, _refine
    from bindiff.server import make_server

    service = BinDiffService(tmp_path)
    a, b = pair.values()
    paths = tuple(str(service.exports.get(key)) for key in (a, b))
    args = (*paths, 0x4015C0, 0x404584, [],
            [step["name"] for step in core.get_config()["basic_block_matching"]])
    expected = core.refine_match(*args)
    _sessions.close()
    try:
        with make_server(service, workbench=True):
            service.compare_file(a, b, force=True)
            session = _sessions.current
            assert session is not None
            assert _refine(args, None, None) == expected
            assert _sessions.current is session
    finally:
        _sessions.close()


def test_undo_removal_restores_hidden_ambiguity():
    import sqlite3
    from bindiff.web_review import _snapshot, _replay
    from bindiff.database import BinDiffDatabase
    from bindiff.web_api import _ambiguities

    sql = sqlite3.connect(":memory:")
    sql.executescript("""
        CREATE TABLE function(id,address1,address2,algorithm);
        CREATE TABLE basicblock(id,functionid);
        CREATE TABLE instruction(basicblockid);
        CREATE TABLE functionalgorithm(id,name);
        INSERT INTO functionalgorithm VALUES (1,'function: call graph neighbour assignment'),
            (2,'function: manual');
        INSERT INTO function VALUES (1,10,20,2);
        CREATE TABLE match_ambiguity(address1,address2,via,eligible_other_left,eligible_other_right);
        INSERT INTO match_ambiguity VALUES (10,20,'exact',1,0);
        CREATE TRIGGER clear_match_ambiguity AFTER DELETE ON function
            BEGIN DELETE FROM match_ambiguity WHERE address1=OLD.address1 AND address2=OLD.address2; END;
    """)
    snapshot = _snapshot(sql, 1)
    sql.execute("DELETE FROM function")
    database = BinDiffDatabase(sql, ":memory:", False)
    _replay(database, "remove", 1, snapshot, True)
    assert _ambiguities(database) == {}
    sql.execute("UPDATE function SET algorithm=1")
    assert _ambiguities(database)[1]["eligible_other_left"] == 1
    sql.close()


def test_browser_preserves_noncontiguous_block_order(tmp_path):
    from bindiff.binexport import _load_pb2
    from bindiff.web_api import _side
    from ida_plugin.paired_graph import load_graph

    path = tmp_path / "merged.BinExport"
    proto = _load_pb2().BinExport2()
    proto.mnemonic.add(name="mov")
    for address in (100, 200, 300):
        proto.instruction.add(address=address, raw_bytes=b"x")
    block = proto.basic_block.add()
    block.instruction_index.add(begin_index=2)
    block.instruction_index.add(begin_index=0, end_index=2)
    proto.flow_graph.add(entry_basic_block_index=0, basic_block_index=[0])
    path.write_bytes(proto.SerializeToString())
    graph = _side(load_graph(path, 300), set())
    assert [line["address"] for line in graph["blocks"][0]["lines"]] == ["0x12c", "0x64", "0xc8"]
