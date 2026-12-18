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
    from PySide6.QtWidgets import QLabel
    assert "Requirements" in [label.text() for label in dialog._details.findChildren(QLabel)]
    dialog._clear.click()
    dialog._changed.setChecked(True)
    assert not visible_rows(table)
    dialog._preset.setCurrentText("Experimental")
    assert len(visible_rows(table)) == 3


def test_each_runtime_metric_sorts_and_filters_numerically(ui):
    names = [s["name"] for s in ui.defaults["function_matching"]]
    stats = {names[i]: dict(matches=v, time=v, share=v, calls=v, downstream=v)
             for i, v in enumerate((12, 2, 4))}
    dialog = ui.dialog(ui.defaults, lambda _: None, stats=stats)
    before = dialog._changes()
    table = dialog._function_list
    for column, field in enumerate(("matches", "time", "share", "calls", "downstream"), 5):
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


def test_names_wrap_after_resize_filter_and_preset_change(ui):
    from PySide6.QtWidgets import QApplication

    dialog = ui.dialog(ui.defaults, lambda _: None)
    dialog.show()
    dialog._preset.setCurrentText("Experimental")
    before = dialog._changes()
    for tab, table in enumerate((dialog._function_list, dialog._basic_block_list)):
        dialog._tabs.setCurrentIndex(tab)
        QApplication.processEvents()
        row = max(range(table.rowCount()), key=lambda i: len(table.item(i, 0).text()))
        name = table.item(row, 0).text()
        table.setColumnWidth(0, 700)
        QApplication.processEvents()
        baseline = table.rowHeight(row)
        dialog._search.setText("no results")
        table.setColumnWidth(0, 155)
        dialog._search.clear()
        QApplication.processEvents()
        assert table.rowHeight(row) > baseline
        assert table.rowHeight(row) >= table.sizeHintForRow(row)
        assert table.item(row, 0).text() == name
        assert table.textElideMode() == ui.qt.TextElideMode.ElideNone
    assert dialog._changes() == before
    dialog.close()


def test_custom_feature_wraps_unbroken_tokens_and_uses_extra_width(ui):
    from PySide6.QtWidgets import QApplication

    name = "function: feature " + "x" * 110
    ui.defaults["function_matching"].append({"name": name, "confidence": 0.9})
    dialog = ui.dialog(ui.defaults, lambda _: None)
    table = dialog._function_list
    dialog.show()
    QApplication.processEvents()
    row = len(ui.defaults["function_matching"]) - 1
    assert table.item(row, 0).font().bold()
    width = table.columnWidth(0)
    dialog.resize(dialog.width() + 300, dialog.height())
    QApplication.processEvents()
    assert table.columnWidth(0) > width
    table.setColumnWidth(0, 160)
    QApplication.processEvents()
    assert table.rowHeight(row) >= 5 * table.fontMetrics().height()
    assert dialog._changes()["function_matching"][-1]["name"] == name
    dialog.close()


def test_forwarding_setting_survives_presets_and_reopening(ui):
    applied = []
    dialog = ui.dialog(ui.defaults, applied.append)
    assert not dialog._forward.isEnabled()
    dialog._preset.setCurrentText("Experimental")
    assert dialog._forward.isEnabled() and dialog._forward.isChecked()
    dialog._forward.click()
    assert dialog.preset_name == "Custom"
    dialog._preset.setCurrentText("Experimental")
    assert dialog._forward.isChecked()
    dialog._preset.setCurrentText("Custom")
    assert not dialog._forward.isChecked()
    dialog._apply()
    step = next(s for s in applied[0]["function_matching"]
                if s["name"] == "function: code similarity")
    assert step["forward_subgroups"] is False
    reopened = ui.dialog(applied[0], lambda _: None)
    assert reopened.preset_name == "Custom"
    assert not reopened._forward.isChecked()


def test_independent_forwarding_and_downstream_filter(ui):
    name = "function: subgroup forwarding"
    stats = {name: dict(matches=0, share=0, downstream=2)}
    dialog = ui.dialog(ui.defaults, lambda _: None, stats=stats)
    table = dialog._function_list
    dialog._search.setText("name:subgroup matches:0 downstream:>0")
    row, = visible_rows(table)
    assert table.item(row, 0).text() == name
    assert table.item(row, 9).text() == "2"
    table.item(row, 0).setCheckState(ui.qt.CheckState.Checked)
    steps = dialog._changes()["function_matching"]
    names = [s["name"] for s in steps]
    assert names.index(name) + 1 == names.index("function: address sequence")
    assert "function: code similarity" not in names
    row, = visible_rows(table)
    assert table.item(row, 0).text() == name
    dialog._search.clear()
    dialog._move(-1)
    custom = dialog._changes()
    assert custom["function_matching"] != steps
    reopened = ui.dialog(custom, lambda _: None)
    assert reopened._changes() == custom


def test_forwarding_without_a_following_step_warns(ui):
    from bindiff.matching import preset_config
    config = preset_config("Default")
    steps = config["function_matching"]
    steps.remove(next(s for s in steps if s["name"] == "function: address sequence"))
    dialog = ui.dialog(config, lambda _: None)
    table = dialog._function_list
    dialog._search.setText("name:subgroup")
    row, = visible_rows(table)
    table.item(row, 0).setCheckState(ui.qt.CheckState.Checked)
    assert "Move subgroup forwarding" in dialog._description.text()
    dialog._search.clear()
    # Other disabled catalog rows can sit between the last two active rows.
    while dialog._changes()["function_matching"][-1]["name"] == "function: subgroup forwarding":
        assert table.currentRow() > 0
        dialog._move(-1)
    assert "Move subgroup forwarding" not in dialog._description.text()


def test_details_use_borderless_labels_and_follow_selection(ui):
    from PySide6.QtWidgets import QFrame, QLabel, QTextEdit

    dialog = ui.dialog(ui.defaults, lambda _: None)
    details = dialog._details
    assert not isinstance(details, QTextEdit)
    assert details.frameShape() == QFrame.Shape.NoFrame
    assert not details.viewport().autoFillBackground()
    for tab in (0, 1):
        dialog._tabs.setCurrentIndex(tab)
        table = dialog._tabs.currentWidget()
        table.selectRow(1)
        labels = [label.text() for label in details.findChildren(QLabel)]
        assert table.item(1, 0).text() in labels
        assert dialog._rows[table][1]["description"] in labels
    dialog._search.setText("no such algorithm exists")
    assert details.isHidden()
    dialog._clear.click()
    assert not details.isHidden()
