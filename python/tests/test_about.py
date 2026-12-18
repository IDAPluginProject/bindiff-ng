"""About must work even when only the Python UI can load."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from ida_plugin.about import build_dialog, version_text


def test_versions_and_manifest_agree():
    import bindiff
    from ida_plugin.bindiff_plugin import PLUGIN_VERSION

    manifest = Path(__file__).resolve().parents[2] / "ida-plugin.json"
    assert json.loads(manifest.read_text())["plugin"]["version"] == PLUGIN_VERSION
    assert bindiff.__version__ == PLUGIN_VERSION
    text = version_text(PLUGIN_VERSION, "older", "9.4", "6.8")
    assert f"BinDiff-NG {PLUGIN_VERSION}" in text
    assert "older" in text and "9.4" in text and "6.8" in text
    assert str(Path.home()) not in text


def test_about_and_credits(monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    from PySide6 import QtCore, QtGui, QtWidgets

    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    qt = SimpleNamespace(QtCore=QtCore, QtGui=QtGui, QtWidgets=QtWidgets)
    dialog = build_dialog(qt, None, "8.4.0", "8.4.0", "9.4")
    assert dialog.windowTitle() == "About BinDiff-NG"
    assert not dialog.findChild(QtWidgets.QLabel, "logo").pixmap().isNull()
    labels = dialog.findChildren(QtWidgets.QLabel)
    assert any("mahmoudimus/bindiff-ng/issues" in x.text() and x.openExternalLinks()
               for x in labels)
    credits = dialog.findChild(QtWidgets.QPushButton, "credits")
    credits.click()
    assert any("oriori1703" in x.text() and x.isVisibleTo(dialog) for x in labels)
    credits.click()
    assert not any("oriori1703" in x.text() and x.isVisibleTo(dialog) for x in labels)
    dialog.close()
    app.processEvents()
