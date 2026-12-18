"""Algorithm browser help and query semantics, independent of Qt."""

import pytest

from ida_plugin.algorithm_info import describe, matches_query


@pytest.mark.requires_extension
def test_catalog_has_detailed_help(bindiff_module):
    from bindiff.matching import catalog

    for steps in catalog().values():
        for step in steps:
            info = describe(step["name"])
            assert info["category"] != "Other", step
            for key in ("description", "requirements", "limitations", "usage", "architecture"):
                assert info[key].strip(), step
    assert "AArch64" in describe("function: code similarity")["architecture"]
    assert "vendor/test" in describe("function: feature vendor/test")["requirements"]


@pytest.fixture
def row():
    return dict(name="function: hash matching (with callees)",
                description="Uses the targets of outgoing calls.", category="Call graph",
                enabled=True, priority=3, preset="Experimental", changed=False,
                confidence=0.9, time=1.25, matches=3, share=12.5, calls=300)


@pytest.mark.parametrize("query", [
    "", "hshmtch", "CALLEES hash", "trgts", "enabled:true confidence:>=0.9 callee",
    'category:"Call graph" preset:experimental changed:false', "name:hash priority:3",
    "confidence:0.5..0.9 time:<2 matches:>2 share:<=12.5 calls:=300",
])
def test_queries_match(row, query):
    assert matches_query(query, row)


@pytest.mark.parametrize("query", [
    "enabled:false", "changed:true", "callees confidence:>0.9", "category:graphical",
    "name:targets", "priority:4..2", "time:nan", "calls:", "unknown:true", "calls:0..inf",
    'category:"Call graph', "enabled:maybe", "matches:!=0 time:>=2", "share:>12.5",
])
def test_queries_exclude_or_are_malformed(row, query):
    assert not matches_query(query, row)


def test_unavailable_is_distinct_from_zero(row):
    assert not matches_query("time:<=0", dict(row, time=None))
    assert matches_query("time:<=0", dict(row, time=0))
