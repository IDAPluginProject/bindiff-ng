from types import SimpleNamespace

import pytest

from ida_plugin import lumina_overlay as overlay


class Index:
    def __init__(self, address):
        self.address = address

    def siblingAtColumn(self, column):
        assert column == 1
        return SimpleNamespace(data=lambda: self.address)


@pytest.mark.parametrize("address", ["0000FF10", "0xff10", "text:FF10"])
def test_overlay_matches_address(address):
    index = Index(address)
    lookup = {0xFF10: "reviewed"}.get
    assert overlay._alias(index, lookup) == "reviewed"
    index.address = "ff11"
    assert overlay._alias(index, lookup) is None


@pytest.mark.parametrize("address", [None, "", "unknown", "0x", "-1"])
def test_unknown_address_ignored(address):
    assert overlay._alias(Index(address), pytest.fail) is None


@pytest.mark.parametrize("replace", [False, True])
def test_restore_only_owned_delegate(replace):
    obj = overlay.NamesOverlay(lambda ea: None)
    previous = object()
    deleted = []
    current = SimpleNamespace(deleteLater=lambda: deleted.append(True))
    other = object()
    columns = [other if replace else current]
    obj._view = SimpleNamespace(
        itemDelegateForColumn=columns.__getitem__,
        setItemDelegateForColumn=columns.__setitem__,
        viewport=lambda: SimpleNamespace(update=lambda: None),
    )
    obj._delegate = current
    obj._previous = previous
    obj.close()
    obj.close()
    assert columns == [other if replace else previous]
    assert deleted == [True]


@pytest.mark.parametrize("existing", [False, True])
def test_show_preserves_native_selection(monkeypatch, existing):
    import sys

    class Tree:
        def model(self):
            return SimpleNamespace(
                headerData=lambda i, orientation: ["Name", "Address"][i]
            )

        def itemDelegateForColumn(self, column):
            return getattr(self, "delegate", None)

        def setItemDelegateForColumn(self, column, delegate):
            self.delegate = delegate

        def viewport(self):
            return SimpleNamespace(update=lambda: None)

    view = Tree()
    opened = []

    def open_names(index):
        opened.append(index)
        return view

    ida = SimpleNamespace(
        find_widget=lambda title: view if existing else None,
        open_names_window=open_names,
        PluginForm=SimpleNamespace(TWidgetToPyQtWidget=lambda widget: widget),
    )
    qt = SimpleNamespace(
        QtWidgets=SimpleNamespace(QTreeView=Tree),
        QtCore=SimpleNamespace(Qt=SimpleNamespace(Horizontal=1)),
    )
    monkeypatch.setitem(sys.modules, "ida_kernwin", ida)
    monkeypatch.setitem(sys.modules, "bindiff.qt_shim", qt)
    monkeypatch.setattr(
        overlay,
        "_make_delegate",
        lambda *args: SimpleNamespace(deleteLater=lambda: None),
    )
    obj = overlay.NamesOverlay(lambda ea: None)
    assert obj.show()
    assert view.delegate is obj._delegate
    assert opened == ([] if existing else [0])
    obj.close()
    assert view.delegate is None
