from ida_plugin.lumina_symbols import Symbol, SymbolIndex


def test_union_and_filters():
    index = SymbolIndex({1: "Pending_alias", 2: "OnlyPending"})
    index.add(1, "native")
    index.add(3, "OnlyNative")
    assert index.search("") == [
        Symbol(1, "native", "Pending_alias"),
        Symbol(2, "", "OnlyPending"),
        Symbol(3, "OnlyNative", ""),
    ]
    assert index.search("ALIAS", "Native") == []
    assert index.search("native", "Pending") == []
    assert index.search("onlypending", "Pending") == [Symbol(2, "", "OnlyPending")]
    assert index.search("0x3") == [Symbol(3, "OnlyNative", "")]
    assert len(index.search("", limit=1)) == 1


def test_materialized_and_reindexed():
    index = SymbolIndex({1: "New"})
    index.add(1, "old")
    index.imported(1, "New")
    assert index.search("", "Pending") == []
    assert not index.search("old")
    assert index.search("new") == [Symbol(1, "New", "")]
    assert not index.pending.get(1)


def test_exact_address_is_first_even_behind_capped_results():
    index = SymbolIndex({0x123000 + i: "Pending" for i in range(600)})
    index.add(0x123, "Native")
    assert index.search("0X123", limit=1) == [Symbol(0x123, "Native", "")]
    assert index.search("00000123", limit=1) == [Symbol(0x123, "Native", "")]
    assert index.search("0x123", "Pending", 1)[0].ea == 0x123000
    assert index.search("0x123", "Native", 1)[0].ea == 0x123
    assert index.search("0x123", limit=0) == []
