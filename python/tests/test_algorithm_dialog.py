"""Exercise the real matching dialog without starting IDA."""

import importlib.util
import sys
from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.requires_extension


@pytest.fixture
def ui(monkeypatch, bindiff_module):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    from PySide6 import QtCore, QtGui, QtWidgets
    from bindiff import ida_env

    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    monkeypatch.setattr(ida_env, "qt_widgets_usable", lambda: True)
    for name in ("ida_bytes", "ida_funcs"):
        monkeypatch.setitem(sys.modules, name, SimpleNamespace())
    monkeypatch.setitem(sys.modules, "bindiff.qt_shim", SimpleNamespace(
        Qt=QtCore.Qt, QtCore=QtCore, QtGui=QtGui, QtWidgets=QtWidgets,
        exec_widget=lambda widget: widget.exec()))
    # Load separately so the normal headless import stays untouched.
    spec = importlib.util.find_spec("ida_plugin.panels")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    warnings = []
    monkeypatch.setattr(QtWidgets.QMessageBox, "warning",
                        lambda *args: warnings.append(args[-1]))
    yield SimpleNamespace(dialog=module.AlgorithmConfigDialog,
                          qt=QtCore.Qt, warnings=warnings,
                          defaults=bindiff_module.get_default_config())
    app.processEvents()


def test_catalog_presets_and_restore(ui):
    applied = []
    dialog = ui.dialog(ui.defaults, applied.append)
    table = dialog._function_list
    assert table.rowCount() > len(ui.defaults["function_matching"])
    from bindiff.matching import catalog, preset_config
    for key, view in (("function_matching", table),
                      ("basic_block_matching", dialog._basic_block_list)):
        assert sorted(view.item(i, 0).text() for i in range(view.rowCount())) == (
            sorted(s["name"] for s in catalog()[key]))
    assert dialog.preset_name == "Default"
    dialog._preset.setCurrentText("Experimental")
    assert dialog._selected_steps(table) == preset_config("Experimental")["function_matching"]
    dialog._restore.click()
    assert dialog.preset_name == "Default"
    assert not applied
    dialog._apply()
    assert applied == [preset_config("Default")]


def test_custom_survives_switching_and_reopening(ui):
    applied = []
    dialog = ui.dialog(ui.defaults, applied.append)
    table = dialog._function_list
    original = dialog._selected_steps(table)
    table.item(1, 1).setText("0.3125")
    assert dialog.preset_name == "Custom"
    table.selectRow(1)
    dialog._up.click()
    table.item(1, 0).setCheckState(ui.qt.CheckState.Unchecked)
    expected = [dict(original[1], confidence=0.3125), *original[2:]]
    dialog._preset.setCurrentText("Experimental")
    dialog._apply()
    assert dialog.custom_config["function_matching"] == expected
    reopened = ui.dialog(applied[0], applied.append, preset="Experimental",
                         custom=dialog.custom_config)
    reopened._preset.setCurrentText("Custom")
    reopened._apply()
    assert applied[-1]["function_matching"] == expected


def test_invalid_input_and_save_failure_keep_dialog_open(ui):
    def fail(_changes):
        raise OSError("disk full")

    dialog = ui.dialog(ui.defaults, fail)
    table = dialog._basic_block_list
    table.item(0, 1).setText("nan")
    dialog._apply()
    assert "confidence" in ui.warnings.pop().lower()
    table.item(0, 1).setText("0.6")
    dialog._apply()
    assert "disk full" in ui.warnings.pop()
    for row in range(table.rowCount()):
        table.item(row, 0).setCheckState(ui.qt.CheckState.Unchecked)
    dialog._apply()
    assert "disk full" not in ui.warnings.pop()
    assert not dialog.result()


def test_enable_inactive_row_and_reorder_without_losing_weights(ui):
    applied = []
    dialog = ui.dialog(ui.defaults, applied.append)
    table = dialog._function_list
    row = len(ui.defaults["function_matching"])
    table.item(row, 0).setCheckState(ui.qt.CheckState.Checked)
    table.item(row, 1).setText("0.8125")
    table.selectRow(row)
    dialog._up.click()
    assert table.currentRow() == row - 1
    dialog._down.click()
    assert table.currentRow() == row
    dialog._apply()
    assert dialog.preset_name == "Custom"
    assert applied[0]["function_matching"] == [
        *ui.defaults["function_matching"],
        {"name": table.item(row, 0).text(), "confidence": 0.8125},
    ]


def visible_rows(table):
    return [i for i in range(table.rowCount()) if not table.isRowHidden(i)]


def test_search_filters_both_tabs_without_changing_priority(ui):
    applied = []
    dialog = ui.dialog(ui.defaults, applied.append)
    functions, blocks = dialog._function_list, dialog._basic_block_list
    before = dialog._changes()
    dialog._search.setText("  HASH   Callees ")
    assert len(visible_rows(functions)) == 2
    assert not visible_rows(blocks)
    assert not dialog._up.isEnabled() and not dialog._down.isEnabled()
    dialog._tabs.setCurrentIndex(1)
    assert dialog._empty.isVisibleTo(dialog)
    dialog._search.setText("hash")
    assert len(visible_rows(blocks)) == 1
    assert not dialog._empty.isVisibleTo(dialog)
    dialog._search.clear()
    assert len(visible_rows(blocks)) == blocks.rowCount()
    assert dialog.preset_name == "Default"
    dialog._search.setText("no results")
    dialog._apply()
    assert applied == [before]


def test_status_filter_tracks_presets_and_edits(ui):
    applied = []
    dialog = ui.dialog(ui.defaults, applied.append)
    table = dialog._function_list
    dialog._search.setText("similarity")
    dialog._status.setCurrentText("Disabled")
    row, = visible_rows(table)
    dialog._preset.setCurrentText("Experimental")
    assert not visible_rows(table)
    dialog._status.setCurrentText("Enabled")
    row, = visible_rows(table)
    assert table.item(row, 0).text() == "function: code similarity"
    table.item(row, 0).setCheckState(ui.qt.CheckState.Unchecked)
    assert not visible_rows(table)
    dialog._apply()
    assert len(applied[0]["function_matching"]) == 21
    assert applied[0]["basic_block_matching"] == ui.defaults["basic_block_matching"]


def test_display_sort_never_changes_execution_order(ui):
    names = [s["name"] for s in ui.defaults["function_matching"]]
    stats = {names[0]: dict(matches=2, time=12, share=20, calls=4),
             names[1]: dict(matches=8, time=2, share=80, calls=1),
             "function: manual": dict(matches=1, time=None, share=10, calls=None)}
    dialog = ui.dialog(ui.defaults, lambda _: None, stats=stats)
    table = dialog._function_list
    before = dialog._changes()
    assert "manual" in dialog._other.text()
    assert table.item(2, 6).text() == "—"
    table.horizontalHeader().sectionClicked.emit(6)
    assert table.verticalHeader().logicalIndex(0) == 1
    assert not dialog._down.isEnabled()
    assert dialog._changes() == before
    assert dialog.preset_name == "Default"
    table.item(1, 1).setText("0.45")
    assert table.item(1, 0).font().bold()
    assert dialog._changes()["function_matching"][1]["confidence"] == 0.45
    assert [s["name"] for s in dialog._changes()["function_matching"]] == names
    dialog._order.click()
    assert table.verticalHeader().logicalIndex(0) == 0
    assert dialog._down.isEnabled()


def test_compound_column_filters_and_details(ui):
    dialog = ui.dialog(ui.defaults, lambda _: None)
    table = dialog._function_list
    dialog._origin.setCurrentText("Experimental")
    assert len(visible_rows(table)) == 3
    assert [i for i in range(table.rowCount()) if table.item(i, 0).font().bold()] == []
    dialog._minimum.setText("0.9")
    assert len(visible_rows(table)) == 2
    dialog._maximum.setText("0.93")
    assert not visible_rows(table)
    dialog._clear.click()
    assert len(visible_rows(table)) == table.rowCount()
    categories = list(dialog._categories)
    for category in categories[:2]:
        dialog._categories[category].setChecked(True)
    assert set(table.item(i, 3).text() for i in visible_rows(table)) <= set(categories[:2])
    dialog._clear.click()
    dialog._search.setText("enabled:true confidence:>=0.9")
    assert visible_rows(table)
    assert all(float(table.item(i, 1).text()) >= 0.9 for i in visible_rows(table))
    assert "Requirements" in dialog._details.toPlainText()
    dialog._clear.click()
    dialog._changed.setChecked(True)
    assert not visible_rows(table)
    dialog._preset.setCurrentText("Experimental")
    assert len(visible_rows(table)) == 3


def test_each_runtime_metric_sorts_and_filters_numerically(ui):
    names = [s["name"] for s in ui.defaults["function_matching"]]
    stats = {names[i]: dict(matches=v, time=v, share=v, calls=v)
             for i, v in enumerate((12, 2, 4))}
    dialog = ui.dialog(ui.defaults, lambda _: None, stats=stats)
    before = dialog._changes()
    table = dialog._function_list
    for column, field in enumerate(("matches", "time", "share", "calls"), 5):
        table.horizontalHeader().sectionClicked.emit(column)
        assert [table.verticalHeader().logicalIndex(i) for i in range(3)] == [1, 2, 0]
        table.horizontalHeader().sectionClicked.emit(column)
        assert [table.verticalHeader().logicalIndex(i) for i in range(3)] == [0, 2, 1]
        dialog._metrics.setCurrentIndex(dialog._metrics.findData(field))
        dialog._minimum.setText("4")
        assert visible_rows(table) == [0, 2]
        dialog._maximum.setText("9")
        assert visible_rows(table) == [2]
        dialog._clear.click()
        assert dialog._changes() == before
    assert "exclusive" in table.horizontalHeaderItem(6).toolTip().lower()
