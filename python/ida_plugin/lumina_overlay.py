"""Read-only pending labels on existing IDA Names rows."""

import re

_ADDRESS = re.compile(r"(?:0x)?([a-f0-9]{1,16})", re.I)


def _alias(index, lookup):
    # Resolve the displayed address even after sorting or filtering.
    address = index.siblingAtColumn(1).data()
    if isinstance(address, str):
        match = _ADDRESS.fullmatch(address.rsplit(":", 1)[-1].strip())
        if match:
            return lookup(int(match[1], 16))
    return None


def _make_delegate(view, lookup):
    from bindiff.qt_shim import QtWidgets

    class PendingLabel(QtWidgets.QStyledItemDelegate):
        def label(self, index):
            try:
                alias = _alias(index, lookup)
                if alias and alias != index.data():
                    return f"{alias} [pending] · {index.data()}"
            except Exception:
                # A closing IDB or unloaded session must not break Qt painting.
                return None

        def paint(self, painter, option, index):
            text = self.label(index)
            if text is None:
                return super().paint(painter, option, index)
            styled = QtWidgets.QStyleOptionViewItem(option)
            self.initStyleOption(styled, index)
            styled.text = text
            styled.widget.style().drawControl(
                QtWidgets.QStyle.CE_ItemViewItem, styled, painter, styled.widget
            )

    return PendingLabel(view)


class NamesOverlay:
    """One opt-in, removable delegate. The chooser retains its own model."""

    def __init__(self, lookup):
        self._lookup = lookup
        self._view = self._previous = self._delegate = None

    def show(self):
        import ida_kernwin
        from bindiff.qt_shim import QtCore, QtWidgets

        self.close()
        try:
            widget = ida_kernwin.find_widget("Names")
            if not widget:
                widget = ida_kernwin.open_names_window(0)
            if not widget:
                raise ValueError("Could not open Names.")
            view = ida_kernwin.PluginForm.TWidgetToPyQtWidget(widget)
            if not isinstance(view, QtWidgets.QTreeView):
                raise ValueError("Unsupported Names view.")
            model = view.model()
            if [model.headerData(i, QtCore.Qt.Horizontal) for i in (0, 1)] != [
                "Name",
                "Address",
            ]:
                raise ValueError("Unsupported Names columns.")
            self._previous = view.itemDelegateForColumn(0)
            self._delegate = _make_delegate(view, self._lookup)
            self._view = view
            view.setItemDelegateForColumn(0, self._delegate)
            self.refresh()
            return True
        except Exception as exc:
            self.close()
            raise ValueError(f"Names overlay unavailable. {exc}") from exc

    def refresh(self):
        if self._view is not None:
            try:
                self._view.viewport().update()
            except RuntimeError:
                self.close()

    def close(self):
        view, delegate, previous = self._view, self._delegate, self._previous
        self._view = self._previous = self._delegate = None
        if view is None:
            return
        try:
            if view.itemDelegateForColumn(0) is delegate:
                try:
                    view.setItemDelegateForColumn(0, previous)
                except RuntimeError:
                    view.setItemDelegateForColumn(0, None)
                view.viewport().update()
            delegate.deleteLater()
        except RuntimeError:
            # Qt already destroyed the view and its child delegate.
            pass
