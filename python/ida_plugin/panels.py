"""Qt views for the BinDiff plugin.

What is left here are the tables and the flow-graph view: they render the view
objects from ui_logic and forward user actions back, holding no presentation
logic of their own, so what is worth testing is testable headless. The dock
forms that used to live here are workbench.py and inspector.py now. Widgets are
only defined when IDA is importable, which keeps this module importable in the
test harness -- the same guard d810 and Gepetto use.

Qt5 and Qt6 both work: everything goes through bindiff.qt_shim, which picks
PySide6 (IDA 9.2+) or PyQt5 (IDA 9.1) and papers over the differences.
"""

from __future__ import annotations

from typing import Callable, List, Optional, Sequence

from ida_plugin.porting import OUTCOME_REPLACES_YOURS
from ida_plugin.theme import semantic_tints
from ida_plugin.ui_logic import (
    COLUMNS,
    ColumnVisibility,
    FlowGraphDiff,
    MatchRow,
    STATE_BY_HAND,
    STATE_VERIFIED,
    UNMATCHED_COLUMNS,
    UnmatchedRow,
    build_flow_graph_diff,
    cell_values,
    column_index,
    describe_change_flags,
    is_generated_name,
    sort_unmatched,
    unmatched_cell_values,
)

from bindiff.ida_env import ida_kernwin_if_loaded, qt_widgets_usable

# Widgets need a running GUI, which is a stronger condition than "ida_kernwin
# can be imported": in an idalib process it imports fine and there is still no
# QApplication and no display. Probing for it is also unsafe -- see
# bindiff.ida_env -- so this asks whether IDA already loaded it.
IDA_AVAILABLE = qt_widgets_usable()
ida_kernwin = ida_kernwin_if_loaded()

if IDA_AVAILABLE:
    import ida_bytes
    import ida_funcs


if IDA_AVAILABLE:
    from bindiff.qt_shim import (Qt, QtCore, QtGui, QtWidgets,
                             exec_widget)

    def _set_interactive(header) -> None:
        """Columns the user can drag, spelled for either Qt binding."""
        try:
            header.setSectionResizeMode(
                QtWidgets.QHeaderView.ResizeMode.Interactive)
        except AttributeError:
            header.setSectionResizeMode(QtWidgets.QHeaderView.Interactive)

    def _show_sort(header, section: int, descending: bool) -> None:
        """Draws the sort arrow on `section`.

        The views sort through ui_logic rather than through Qt, so Qt never
        sets the indicator itself -- and a header with no arrow reads as one
        that does not sort, whatever a click actually does.
        """
        try:
            order = (Qt.SortOrder.DescendingOrder if descending
                     else Qt.SortOrder.AscendingOrder)
        except AttributeError:
            order = Qt.DescendingOrder if descending else Qt.AscendingOrder
        header.setSortIndicatorShown(True)
        header.setSortIndicator(section, order)

    class _SizesColumnsOnce:
        """Sizes columns to their contents the first time rows arrive.

        Once only: doing it on every set_rows would undo a width the user had
        dragged, every time the filter box changed the visible set. The point
        of Interactive columns is that the widths are theirs after that.
        """

        def _size_columns_once(self) -> None:
            if getattr(self, "_columns_sized", False):
                return
            if not self._model.rows:
                return
            self._columns_sized = True
            self.resizeColumnsToContents()

    def show_action_menu(view, actions, on_action, position) -> None:
        """Pops up a menu of IDA action names and runs the chosen one.

        Shared by both list views. They had a copy each, and a copy each is
        how the matched menu got its dispatch fixed while the unmatched one
        had no menu at all.

        The chosen action is called directly rather than handed to
        ida_kernwin.process_ui_action, which does not dispatch from inside a
        Qt menu on our own widget and fails silently when it does not.
        """
        if not actions:
            return
        menu = QtWidgets.QMenu(view)
        for name in actions:
            if name is None:
                menu.addSeparator()
                continue
            entry = menu.addAction(name.split(":", 1)[-1].replace("_", " "))
            entry.setData(name)
        chosen = exec_widget(menu, view.viewport().mapToGlobal(position))
        if chosen is None:
            return
        if on_action is not None:
            on_action(chosen.data())
        else:
            ida_kernwin.process_ui_action(chosen.data())

    def debounced(parent, callback, interval: int = 150):
        """A single-shot timer that restarts on every call.

        Typing arrives faster than a filtered result can be read, so both
        search boxes wait for a pause rather than filtering per keystroke.
        Returns the timer; the caller connects a textChanged to its start.
        """
        timer = QtCore.QTimer(parent)
        timer.setSingleShot(True)
        timer.setInterval(interval)
        timer.timeout.connect(callback)
        return timer

    def _no_edit_triggers():
        """QAbstractItemView.NoEditTriggers, spelled for either binding."""
        view = QtWidgets.QAbstractItemView
        try:
            return view.EditTrigger.NoEditTriggers
        except AttributeError:
            return view.NoEditTriggers

    def _select_rows():
        view = QtWidgets.QAbstractItemView
        try:
            return view.SelectionBehavior.SelectRows
        except AttributeError:
            return view.SelectRows

    def _extended_selection():
        view = QtWidgets.QAbstractItemView
        try:
            return view.SelectionMode.ExtendedSelection
        except AttributeError:
            return view.ExtendedSelection

    def palette_rgb(colour) -> tuple:
        return (colour.red(), colour.green(), colour.blue())

    def _palette_role(palette, name: str):
        """One QPalette colour, spelled for either Qt binding."""
        try:
            role = getattr(QtGui.QPalette.ColorRole, name)
        except AttributeError:
            role = getattr(QtGui.QPalette, name)
        return palette.color(role)

    def tints_for(widget) -> dict:
        """The verdict tints for this widget's palette, as QColors.

        Read at call time, never stored at import: IDA can switch theme
        while the plugin is loaded, and a colour computed once is a colour
        that is wrong after that.
        """
        palette = widget.palette()
        text = palette_rgb(_palette_role(palette, "Text"))
        base = palette_rgb(_palette_role(palette, "Base"))
        return {name: QtGui.QColor(*rgb)
                for name, rgb in semantic_tints(text, base).items()}

    def _align_left():
        """Qt.AlignVCenter | Qt.AlignLeft, spelled for either binding."""
        try:
            flag = Qt.AlignmentFlag
        except AttributeError:
            flag = Qt
        return flag.AlignVCenter | flag.AlignLeft

    def _fixed_font_family() -> str:
        """The platform's monospace family, or "" if Qt will not name one.

        Asked of QFontDatabase rather than hardcoded: "Menlo" exists on macOS
        and nowhere else, so naming it left Windows and Linux falling through
        to the style hint. Read once by the delegate, not per paint.
        """
        try:
            try:
                fixed = QtGui.QFontDatabase.SystemFont.FixedFont
            except AttributeError:
                fixed = QtGui.QFontDatabase.FixedFont
            return QtGui.QFontDatabase.systemFont(fixed).family()
        except Exception:
            return ""

    class MatchTableModel(QtCore.QAbstractTableModel):
        """Serves MatchRow objects to a view on demand.

        A model rather than a QTableWidget: 10,000 rows by 26 columns is a
        quarter of a million items built per repopulate. The view asks for
        the thirty it paints. Formatting is ui_logic.cell_values; this is
        the adapter, plus the roles that carry the verdict tints.
        """

        def __init__(self, parent=None) -> None:
            super().__init__(parent)
            self._rows: List[MatchRow] = []
            # data() is called once per visible cell, so the same row is
            # formatted once per column. One slot of memory removes the rest.
            self._cached_index = -1
            self._cached_values: tuple = ()
            self._tints: dict = {}
            self._annotations: dict = {}   # column name -> {match_id: text}

        # -- Qt model interface ---------------------------------------------

        def rowCount(self, parent=None) -> int:
            if parent is not None and parent.isValid():
                return 0
            return len(self._rows)

        def columnCount(self, parent=None) -> int:
            if parent is not None and parent.isValid():
                return 0
            return len(COLUMNS)

        def _values(self, index: int) -> tuple:
            if index != self._cached_index:
                self._cached_index = index
                self._cached_values = cell_values(self._rows[index])
            return self._cached_values

        def data(self, index, role=None):
            if not index.isValid() or index.row() >= len(self._rows):
                return None
            if role is None:
                role = Qt.DisplayRole
            row = self._rows[index.row()]
            column = COLUMNS[index.column()][0]

            if role == Qt.DisplayRole:
                annotated = self._annotations.get(column)
                if annotated is not None:
                    return annotated.get(row.match_id, "")
                return self._values(index.row())[index.column()]
            if role == Qt.UserRole:
                return row.match_id
            if role == Qt.ForegroundRole and self._tints:
                if column == "trust" or (column == "similarity"
                                         and row.trust != "strong"):
                    tint = self._tints.get(row.trust)
                    return QtGui.QBrush(tint) if tint is not None else None
                return None
            if role == Qt.BackgroundRole and self._tints:
                outcome = self._annotations.get("outcome", {}).get(row.match_id)
                if outcome == OUTCOME_REPLACES_YOURS:
                    return QtGui.QBrush(self._tints["replaces"])
                return None
            if role == Qt.ToolTipRole and column == "ambiguity":
                if row.ambiguity is None:
                    return "No neighbor assignment evidence recorded."
                via, left, right = row.ambiguity
                route = "No positional tie" if via == "direct" else f"Positional tie ({via})"
                return (f"{route}\nEligible alternatives before assignment\n"
                        f"This database: {left}\nOther binary: {right}")
            if role == Qt.ToolTipRole and column == "changed":
                changed = describe_change_flags(row.change_flags)
                return ", ".join(changed) if changed else "Nothing differs"
            if role == Qt.FontRole and row.state in (STATE_VERIFIED,
                                                     STATE_BY_HAND):
                font = QtGui.QFont()
                font.setBold(True)
                return font
            return None

        def headerData(self, section, orientation, role=None):
            if role is None:
                role = Qt.DisplayRole
            if orientation != Qt.Horizontal or not 0 <= section < len(COLUMNS):
                return None
            if role == Qt.DisplayRole:
                return COLUMNS[section][1]
            return None

        # -- our interface ---------------------------------------------------

        def set_rows(self, rows: Sequence[MatchRow]) -> None:
            self.beginResetModel()
            self._rows = list(rows)
            self._cached_index = -1
            self.endResetModel()

        def set_tints(self, tints: dict) -> None:
            self._tints = dict(tints)
            self._repaint_everything()

        def set_annotations(self, column: str, values: dict) -> None:
            self._annotations[column] = dict(values)
            self._repaint_everything()

        def _repaint_everything(self) -> None:
            """A colour or an annotation changes every cell at once.

            dataChanged over the whole rectangle rather than a reset: a reset
            drops the selection, and both of these arrive while the analyst is
            looking at rows they picked.
            """
            if self._rows:
                self.dataChanged.emit(self.index(0, 0),
                                      self.index(len(self._rows) - 1,
                                                 len(COLUMNS) - 1))

        @property
        def rows(self) -> List[MatchRow]:
            return self._rows

    class SideCellDelegate(QtWidgets.QStyledItemDelegate):
        """Paints "ADDR  name": address dim and monospaced, name in the
        item's own colour. The named side is the source of a port, so it
        is the side that reads brighter; a generated name on this side is
        dimmed to make the direction legible without an arrow per row."""

        def __init__(self, table, generated_side: str, parent=None) -> None:
            super().__init__(parent)
            self._table = table
            self._generated_side = generated_side  # "primary" | "secondary"
            self._mono_family = _fixed_font_family()

        def paint(self, painter, option, index) -> None:
            text = index.data(Qt.DisplayRole) or ""
            address, _, name = text.partition("  ")
            tints = self._table.current_tints()
            self.initStyleOption(option, index)
            option.text = ""
            style = (option.widget.style() if option.widget
                     else QtWidgets.QApplication.style())
            try:
                item_view_item = QtWidgets.QStyle.ControlElement.CE_ItemViewItem
            except AttributeError:
                item_view_item = QtWidgets.QStyle.CE_ItemViewItem
            style.drawControl(item_view_item, option, painter, option.widget)

            row = self._table.row_at(index)
            dim_name = (row is not None and is_generated_name(
                row.name_primary if self._generated_side == "primary"
                else row.name_secondary))
            # The highlight is already painted, so on a selected row both pens
            # are the palette's highlighted text. Keeping the tints there put
            # dim grey on the selection colour -- light on light in IDA's dark
            # theme -- which made the one row being looked at the least
            # readable on screen.
            try:
                selected = QtWidgets.QStyle.StateFlag.State_Selected
            except AttributeError:
                selected = QtWidgets.QStyle.State_Selected
            if option.state & selected:
                address_pen = option.palette.highlightedText().color()
                name_pen = address_pen
            else:
                address_pen = tints.get("dim") or option.palette.text().color()
                name_pen = (address_pen if dim_name
                            else option.palette.text().color())

            painter.save()
            rect = option.rect.adjusted(4, 0, -4, 0)
            mono = QtGui.QFont(option.font)
            if self._mono_family:
                mono.setFamily(self._mono_family)
            try:
                monospace = QtGui.QFont.StyleHint.Monospace
            except AttributeError:
                monospace = QtGui.QFont.Monospace
            mono.setStyleHint(monospace)
            painter.setFont(mono)
            painter.setPen(address_pen)
            metrics = QtGui.QFontMetrics(mono)
            painter.drawText(rect, _align_left(), address)

            painter.setFont(option.font)
            painter.setPen(name_pen)
            offset = metrics.horizontalAdvance(address + "  ")
            painter.drawText(rect.adjusted(offset, 0, 0, 0),
                             _align_left(), name)
            painter.restore()

    class MatchTable(_SizesColumnsOnce, QtWidgets.QTableView):
        """The judgement surface: selection, bulk action, jumping IDA.

        Sorting and filtering happen in the workbench through ui_logic, so
        the order is the same whether it came from a click or a test. The
        context menu is built by the workbench too -- the table only says
        where the click was.
        """

        def __init__(self, parent=None) -> None:
            super().__init__(parent)
            self._model = MatchTableModel(self)
            self.setModel(self._model)
            self.setEditTriggers(_no_edit_triggers())
            self.setSelectionBehavior(_select_rows())
            self.setSelectionMode(_extended_selection())
            self.setAlternatingRowColors(False)
            self.verticalHeader().setVisible(False)
            self.setShowGrid(False)

            header = self.horizontalHeader()
            # Interactive, not ResizeToContents. ResizeToContents locks the
            # header: the columns are sized for the widest cell and cannot be
            # dragged, so one long mangled name makes its column unmanageable
            # and there is nothing to be done about it. Interactive plus a
            # one-off sizing gives sensible defaults that can then be changed.
            _set_interactive(header)
            header.setStretchLastSection(True)
            header.setSectionsClickable(True)
            header.sectionClicked.connect(self._on_header_clicked)
            try:
                custom_menu = Qt.ContextMenuPolicy.CustomContextMenu
            except AttributeError:
                custom_menu = Qt.CustomContextMenu
            # The header carries its own menu: which columns to show is a
            # property of the table, not an IDA-wide action.
            header.setContextMenuPolicy(custom_menu)
            self.setContextMenuPolicy(custom_menu)
            header.customContextMenuRequested.connect(self.show_column_menu)
            self.customContextMenuRequested.connect(
                lambda position: self.on_context_menu(position)
                if self.on_context_menu else None)

            self._sort_column = "similarity"
            self._sort_descending = True
            _show_sort(header, column_index(self._sort_column),
                       self._sort_descending)
            self.on_activated: Optional[Callable[[MatchRow], None]] = None
            self.on_selection_changed: Optional[Callable[[list], None]] = None
            self.on_context_menu: Optional[Callable] = None
            self.on_sort_changed: Optional[Callable[[str, bool], None]] = None
            self.on_visibility_changed: Optional[Callable[[], None]] = None
            self.doubleClicked.connect(self._on_double_clicked)
            self.selectionModel().selectionChanged.connect(
                lambda *_: self.on_selection_changed(self.selected_ids())
                if self.on_selection_changed else None)

            # Density. The default row height leaves a table that shows a
            # dozen rows where it could show thirty, and a diff is a list you
            # scan rather than read. Sized from the font rather than a
            # constant so it follows IDA's own scaling.
            metrics = self.fontMetrics()
            self.verticalHeader().setDefaultSectionSize(metrics.height() + 6)
            self.setWordWrap(False)
            self._visibility = ColumnVisibility()
            self._tints: dict = {}
            self.setItemDelegateForColumn(
                column_index("this_database"),
                SideCellDelegate(self, "primary", self))
            self.setItemDelegateForColumn(
                column_index("other_binary"),
                SideCellDelegate(self, "secondary", self))
            self._apply_visibility()

        # -- palette --------------------------------------------------------

        def current_tints(self) -> dict:
            return self._tints

        def refresh_tints(self) -> None:
            self._tints = tints_for(self)
            self._model.set_tints(self._tints)

        def showEvent(self, event) -> None:
            super().showEvent(event)
            self.refresh_tints()

        def changeEvent(self, event) -> None:
            super().changeEvent(event)
            try:
                palette_change = QtCore.QEvent.Type.PaletteChange
            except AttributeError:
                palette_change = QtCore.QEvent.PaletteChange
            if event.type() == palette_change:
                self.refresh_tints()

        # -- columns --------------------------------------------------------

        @property
        def visibility(self) -> ColumnVisibility:
            return self._visibility

        def set_columns(self, names: Sequence[str]) -> None:
            self._visibility = ColumnVisibility(names)
            self._apply_visibility()

        def _apply_visibility(self) -> None:
            for index, (name, _label) in enumerate(COLUMNS):
                self.setColumnHidden(index, not self._visibility.is_visible(name))

        def show_column_menu(self, position) -> None:
            menu = QtWidgets.QMenu(self)
            for name, label in COLUMNS:
                action = menu.addAction(label)
                action.setCheckable(True)
                action.setChecked(self._visibility.is_visible(name))
                action.setData(name)
            menu.addSeparator()
            show_all = menu.addAction("Show all")
            reset = menu.addAction("Reset to defaults")

            chosen = exec_widget(
                menu,
                self.horizontalHeader().mapToGlobal(position))
            if chosen is None:
                return
            if chosen is show_all:
                self._visibility.show_all()
            elif chosen is reset:
                self._visibility.reset()
            elif not self._visibility.set_visible(chosen.data(),
                                                  chosen.isChecked()):
                # Refused: this was the last visible column.
                QtWidgets.QMessageBox.information(
                    self, "BinDiff", "At least one column must stay visible.")
                return
            self._apply_visibility()
            if self.on_visibility_changed is not None:
                self.on_visibility_changed()

        # -- rows -----------------------------------------------------------

        def set_rows(self, rows: Sequence[MatchRow]) -> None:
            selected = set(self.selected_ids())
            self._model.set_rows(rows)
            self._size_columns_once()
            if selected:
                self.select_ids(selected)
            # Announced unconditionally, because both halves of the restore
            # can be silent. The model reset clears Qt's selection through
            # QItemSelectionModel::reset(), which emits nothing, and the
            # select() above changes nothing -- and so emits nothing -- when
            # none of the old ids are among the new rows. Without this the
            # session would keep ids that are not on screen: the status bar
            # would say "0 selected" while Unmatch deleted a row nobody could
            # see. The handler routes to DiffSession.set_selection, which
            # returns early when the tuple is unchanged, so a refresh that
            # kept the selection costs one comparison.
            if self.on_selection_changed is not None:
                self.on_selection_changed(self.selected_ids())

        def set_annotations(self, column: str, values: dict) -> None:
            self._model.set_annotations(column, values)

        @property
        def rows(self) -> List[MatchRow]:
            return self._model.rows

        def row_at(self, index) -> Optional[MatchRow]:
            rows = self._model.rows
            if not index.isValid() or index.row() >= len(rows):
                return None
            return rows[index.row()]

        def selected_rows(self) -> List[MatchRow]:
            rows = self._model.rows
            indexes = {index.row() for index in self.selectedIndexes()}
            return [rows[i] for i in sorted(indexes) if i < len(rows)]

        def selected_ids(self) -> list:
            return [row.match_id for row in self.selected_rows()]

        def select_ids(self, ids) -> None:
            """Selects the rows carrying these match ids, in one operation.

            One QItemSelection built from contiguous runs, not a select() per
            row: every select() emits selectionChanged, whose handler asks for
            selected_ids(), which walks selectedIndexes() -- so restoring N
            rows one at a time is quadratic. set_rows restores the selection
            on every refresh, and the search field refreshes per keystroke
            over a lens where the whole shown set can be selected.
            """
            wanted = set(ids)
            rows = self._model.rows
            last_column = len(COLUMNS) - 1
            selection = QtCore.QItemSelection()
            run_start = None
            for position, row in enumerate(rows):
                if row.match_id in wanted:
                    if run_start is None:
                        run_start = position
                    continue
                if run_start is not None:
                    selection.select(self._model.index(run_start, 0),
                                     self._model.index(position - 1,
                                                       last_column))
                    run_start = None
            if run_start is not None:
                selection.select(self._model.index(run_start, 0),
                                 self._model.index(len(rows) - 1, last_column))
            try:
                flag = QtCore.QItemSelectionModel.SelectionFlag
            except AttributeError:
                flag = QtCore.QItemSelectionModel
            # ClearAndSelect rather than a clearSelection() first, so an empty
            # selection is one signal too rather than two.
            self.selectionModel().select(selection,
                                         flag.ClearAndSelect | flag.Rows)

        def set_sort(self, column: str, descending: bool) -> None:
            """The order the rows are in, set from outside -- a lens brings
            its own, and the next header click has to toggle from that rather
            than from whatever was clicked under the previous lens."""
            self._sort_column, self._sort_descending = column, descending
            _show_sort(self.horizontalHeader(), column_index(column),
                       descending)

        def _on_header_clicked(self, section: int) -> None:
            column = COLUMNS[section][0]
            if column == self._sort_column:
                self._sort_descending = not self._sort_descending
            else:
                self._sort_column = column
                # Scores read best highest-first; names and addresses ascending.
                self._sort_descending = column in ("similarity", "confidence",
                                                   "trust")
            _show_sort(self.horizontalHeader(), section, self._sort_descending)
            if self.on_sort_changed:
                self.on_sort_changed(self._sort_column, self._sort_descending)

        def _on_double_clicked(self, index) -> None:
            row = self.row_at(index)
            if self.on_activated and row is not None:
                self.on_activated(row)

    # -- flow graph diff ---------------------------------------------------

    # IDA's own graph widget rather than the Java UI: it docks like every other
    # view, needs no second process, and colours nodes directly.
    try:
        import ida_graph
        import ida_gdl
        import ida_lines

        GRAPH_AVAILABLE = True
    except Exception:
        GRAPH_AVAILABLE = False

    # Node colours are BGR, which is what IDA expects -- not RGB.
    _COLOUR_MATCHED = 0x90EE90      # light green
    _COLOUR_UNMATCHED = 0x9090EE    # light red
    _COLOUR_IDENTICAL = 0xD0D0D0    # grey, for a block that matched exactly

    def primary_flow_graph(address: int):
        """Reads the open database's control flow for one function.

        Taken from IDA rather than the .BinExport: it is live, so it reflects
        any analysis or patching done since the export, and it is what the
        analyst is actually looking at.
        """
        function = ida_funcs.get_func(address)
        if function is None:
            raise ValueError(f"no function at 0x{address:X}")

        blocks = []
        edges = []
        for block in ida_gdl.FlowChart(function, flags=ida_gdl.FC_PREDS):
            lines = []
            current = block.start_ea
            while current < block.end_ea and len(lines) < 64:
                lines.append(ida_lines.tag_remove(
                    ida_lines.generate_disasm_line(current) or ""))
                nxt = ida_bytes.get_item_end(current)
                if nxt <= current:
                    break
                current = nxt
            blocks.append((block.start_ea, lines))
            for successor in block.succs():
                edges.append((block.start_ea, successor.start_ea))
        return blocks, edges

    if GRAPH_AVAILABLE:

        class FlowGraphDiffViewer(ida_graph.GraphViewer):
            """The primary function's CFG, coloured by what the differ paired.

            Only the primary side is drawn. A single GraphViewer cannot show
            two graphs side by side, and the useful part is knowing which of
            *these* blocks changed -- each matched node names its counterpart,
            so the secondary address is one glance away.
            """

            def __init__(self, title: str, diff: FlowGraphDiff) -> None:
                super().__init__(title, True)
                self._diff = diff

            def OnRefresh(self) -> bool:
                self.Clear()
                for node in self._diff.nodes:
                    self.AddNode(node)
                for source, target in self._diff.edges:
                    self.AddEdge(source, target)
                return True

            def OnGetText(self, node_id):
                node = self[node_id]
                body = "\n".join(node.lines) if node.lines else "(no code)"
                colour = _COLOUR_MATCHED if node.matched else _COLOUR_UNMATCHED
                return (f"{node.title}\n{body}", colour)

            def OnDblClick(self, node_id) -> bool:
                ida_kernwin.jumpto(self[node_id].address)
                return True

        def show_flow_graph_diff(match_row, database) -> None:
            """Builds and shows the diff view for one match."""
            blocks, edges = primary_flow_graph(match_row.address_primary)
            diff = build_flow_graph_diff(
                blocks, edges,
                database.basic_block_matches(match_row.match_id))

            name = match_row.name_primary or f"0x{match_row.address_primary:X}"
            viewer = FlowGraphDiffViewer(f"BinDiff - {name}", diff)
            viewer.Show()
            ida_kernwin.msg(f"[BinDiff] {diff.summary}\n")
            return viewer

    class UnmatchedTableModel(QtCore.QAbstractTableModel):
        """Serves UnmatchedRow objects to a view on demand.

        Same reasoning as MatchTableModel: on a real binary the unmatched
        list is not a short one -- a diff that matches 5956 functions can
        leave thousands unaccounted for on either side -- and a widget per
        cell makes the panel slow to open and slow to filter.
        """

        def __init__(self, parent=None) -> None:
            super().__init__(parent)
            self._rows: List[UnmatchedRow] = []
            self._cached_index = -1
            self._cached_values: tuple = ()

        def rowCount(self, parent=None) -> int:
            if parent is not None and parent.isValid():
                return 0
            return len(self._rows)

        def columnCount(self, parent=None) -> int:
            if parent is not None and parent.isValid():
                return 0
            return len(UNMATCHED_COLUMNS)

        def data(self, index, role=None):
            if not index.isValid():
                return None
            if role is None:
                role = Qt.DisplayRole
            if role != Qt.DisplayRole or index.row() >= len(self._rows):
                return None
            if index.row() != self._cached_index:
                self._cached_index = index.row()
                self._cached_values = unmatched_cell_values(
                    self._rows[index.row()])
            return self._cached_values[index.column()]

        def headerData(self, section, orientation, role=None):
            if role is None:
                role = Qt.DisplayRole
            if role != Qt.DisplayRole or orientation != Qt.Horizontal:
                return None
            if 0 <= section < len(UNMATCHED_COLUMNS):
                return UNMATCHED_COLUMNS[section][1]
            return None

        def set_rows(self, rows: Sequence[UnmatchedRow]) -> None:
            self.beginResetModel()
            self._rows = list(rows)
            self._cached_index = -1
            self.endResetModel()

        @property
        def rows(self) -> List[UnmatchedRow]:
            return self._rows

    class UnmatchedTable(_SizesColumnsOnce, QtWidgets.QTableView):
        """Functions on one side that no match refers to."""

        def __init__(self, parent=None) -> None:
            super().__init__(parent)
            self._model = UnmatchedTableModel(self)
            self.setModel(self._model)
            self.setEditTriggers(_no_edit_triggers())
            self.setSelectionBehavior(_select_rows())
            self.setSelectionMode(_extended_selection())
            self.setAlternatingRowColors(True)
            self.verticalHeader().setVisible(False)

            metrics = self.fontMetrics()
            self.verticalHeader().setDefaultSectionSize(metrics.height() + 4)
            self.setWordWrap(False)

            header = self.horizontalHeader()
            # Interactive, not ResizeToContents. ResizeToContents locks the
            # header: the columns are sized for the widest cell and cannot be
            # dragged, so one long mangled name makes its column
            # unmanageable and there is nothing to be done about it.
            # Interactive plus a one-off sizing gives sensible defaults that
            # can then be changed.
            _set_interactive(header)
            header.setStretchLastSection(True)
            header.setSectionsClickable(True)
            header.sectionClicked.connect(self._on_header_clicked)

            self._sort_column = "address"
            self._sort_descending = False
            _show_sort(header, 0, False)
            self.on_activated: Optional[Callable[[UnmatchedRow], None]] = None
            self.doubleClicked.connect(self._on_double_clicked)

            # This panel had no context menu at all, so the actions the plugin
            # registers for it -- add a match, copy an address -- were
            # registered and unreachable.
            self.context_actions: Sequence[str] = ()
            self.on_action: Optional[Callable[[str], None]] = None
            self.setContextMenuPolicy(Qt.CustomContextMenu)
            self.customContextMenuRequested.connect(self._show_context_menu)

        def _show_context_menu(self, position) -> None:
            show_action_menu(self, self.context_actions, self.on_action,
                             position)

        def set_rows(self, rows: Sequence[UnmatchedRow]) -> None:
            self._model.set_rows(
                sort_unmatched(rows, self._sort_column, self._sort_descending))
            self._size_columns_once()

        @property
        def _rows(self) -> List[UnmatchedRow]:
            return self._model.rows

        def selected_rows(self) -> List[UnmatchedRow]:
            rows = self._model.rows
            indexes = {index.row() for index in self.selectedIndexes()}
            return [rows[i] for i in sorted(indexes) if i < len(rows)]

        def _on_header_clicked(self, section: int) -> None:
            column = UNMATCHED_COLUMNS[section][0]
            if column == self._sort_column:
                self._sort_descending = not self._sort_descending
            else:
                self._sort_column, self._sort_descending = column, False
            _show_sort(self.horizontalHeader(), section, self._sort_descending)
            self.set_rows(self._model.rows)

        def _on_double_clicked(self, index) -> None:
            rows = self._model.rows
            if self.on_activated and index.isValid() and index.row() < len(rows):
                self.on_activated(rows[index.row()])

    class _AlgorithmNameDelegate(QtWidgets.QStyledItemDelegate):
        def initStyleOption(self, option, index):
            super().initStyleOption(option, index)
            # Qt wraps at spaces but a feature identifier can be a single
            # long word. Provide break opportunities only for the renderer,
            # never in the name passed to search, persistence or the engine.
            table = self.parent()
            style = QtWidgets.QStyle
            metric = getattr(style, "PixelMetric", style)
            width = table.columnWidth(0) - table.style().pixelMetric(
                metric.PM_IndicatorWidth, None, table) - 16
            option.text = " ".join(
                "\u200b".join(word) if option.fontMetrics.horizontalAdvance(word) > width
                else word for word in option.text.split(" "))

    class _AlgorithmTable(QtWidgets.QTableWidget):
        _last_width = 0

        def resizeEvent(self, event):
            super().resizeEvent(event)
            if self.width() == self._last_width:
                return  # Filtering can hide a scrollbar. Keep manual widths.
            self._last_width = self.width()
            # Let users drag the column, and put spare space into the name
            # when the window itself grows.
            header = self.horizontalHeader()
            available = self.viewport().width() - header.length() + self.columnWidth(0)
            self.setColumnWidth(0, max(240, available))

    class _AlgorithmDetails(QtWidgets.QScrollArea):
        """Native labels on the dialog background, scrollable in a short splitter."""

        def __init__(self):
            super().__init__()
            self.setAccessibleName("Algorithm details")
            self.setWidgetResizable(True)
            frame = QtWidgets.QFrame
            self.setFrameShape(getattr(frame, "Shape", frame).NoFrame)
            self.viewport().setAutoFillBackground(False)
            self.setMinimumHeight(108)
            content = QtWidgets.QWidget()
            self.setWidget(content)
            content.setAutoFillBackground(False)
            grid = QtWidgets.QGridLayout(content)
            grid.setContentsMargins(6, 6, 6, 4)
            grid.setHorizontalSpacing(16)
            grid.setVerticalSpacing(4)
            grid.setColumnStretch(1, 1)
            top = getattr(Qt, "AlignmentFlag", Qt).AlignTop
            grid.setAlignment(top)
            bold = self.font()
            bold.setBold(True)
            self._values = {}
            fields = (("name", ""), ("description", "Summary"), ("usage", "Use when"),
                      ("requirements", "Requirements"), ("architecture", "Architecture"),
                      ("limitations", "Limitations"))
            for row, (key, title) in enumerate(fields):
                value = QtWidgets.QLabel()
                value.setTextFormat(getattr(Qt, "TextFormat", Qt).PlainText)
                value.setTextInteractionFlags(
                    getattr(Qt, "TextInteractionFlag", Qt).TextSelectableByMouse)
                value.setWordWrap(True)
                self._values[key] = value
                if title:
                    caption = QtWidgets.QLabel(title)
                    caption.setFont(bold)
                    grid.addWidget(caption, row, 0, top)
                    grid.addWidget(value, row, 1)
                else:
                    value.setFont(bold)
                    grid.addWidget(value, row, 0, 1, 2)

        def show_row(self, info):
            self.setVisible(info is not None)
            if info is None:
                return
            for key, value in self._values.items():
                value.setText(info[key])
            self.verticalScrollBar().setValue(0)

    class AlgorithmConfigDialog(QtWidgets.QDialog):
        """Edit ordered matching lists without changing the engine until OK."""

        def __init__(self, config: dict, on_apply: Callable[[dict], None],
                     parent=None, *, preset=None, custom=None, stats=None) -> None:
            super().__init__(parent)
            from bindiff.matching import (CODE_SIMILARITY, SUBGROUP_FORWARDING, catalog,
                                          identify_preset, preset_config)
            from ida_plugin.algorithm_info import describe

            self.setWindowTitle("BinDiff — Matching algorithms")
            self.resize(1150, 790)
            self._on_apply = on_apply
            self._catalog = catalog()
            self._similarity = CODE_SIMILARITY
            self._forward_name = SUBGROUP_FORWARDING
            self._stats = stats or {}
            self._info = {s["name"]: describe(s["name"])
                          for steps in self._catalog.values() for s in steps}
            self._defaults = {step["name"]: (i, step["confidence"])
                              for steps in preset_config("Default").values()
                              for i, step in enumerate(steps, 1)}
            self._experimental = {step["name"]
                                  for steps in preset_config("Experimental").values()
                                  for step in steps}
            self._ranges = {}
            self._metric = "confidence"
            self._sorts = {}
            self._rows = {}
            self.custom_config = custom
            self.preset_name = preset or identify_preset(config)

            self._preset = QtWidgets.QComboBox()
            self._preset.addItems(["Default", "Experimental", "Custom"])
            self._preset.setCurrentText(self.preset_name)
            self._preset.currentTextChanged.connect(self._switch)
            self._description = QtWidgets.QLabel()
            self._description.setWordWrap(True)
            header = QtWidgets.QHBoxLayout()
            header.addWidget(QtWidgets.QLabel("Preset"))
            header.addWidget(self._preset)
            header.addWidget(self._description, 1)

            self._search = QtWidgets.QLineEdit()
            self._search.setPlaceholderText("Search algorithms or try enabled:true confidence:>=0.9 callee")
            self._search.setToolTip(
                "Search names and descriptions. Combine filters such as "
                "matches:0 downstream:>0 or preset:Experimental time:1..5")
            self._search.setClearButtonEnabled(True)
            self._search.setAccessibleName("Search algorithms")
            self._status = QtWidgets.QComboBox()
            self._status.addItems(["All", "Enabled", "Disabled"])
            self._status.setAccessibleName("Filter by algorithm status")
            filters = QtWidgets.QHBoxLayout()
            filters.addWidget(self._search, 1)
            filters.addWidget(self._status)
            self._origin = QtWidgets.QComboBox()
            self._origin.addItems(["All presets", "Default", "Experimental", "Custom"])
            self._origin.setToolTip("First preset containing a step. Custom includes optional steps.")
            filters.addWidget(self._origin)
            self._category = QtWidgets.QToolButton()
            self._category.setMinimumWidth(132)
            menu = QtWidgets.QMenu(self._category)
            self._category.setMenu(menu)
            button = QtWidgets.QToolButton
            self._category.setPopupMode(getattr(button, "ToolButtonPopupMode", button).InstantPopup)
            self._categories = {}
            for category in sorted({info["category"] for info in self._info.values()}):
                action = menu.addAction(category)
                action.setCheckable(True)
                self._categories[category] = action
                action.toggled.connect(self._filter_rows)
            filters.addWidget(self._category)
            self._changed = QtWidgets.QCheckBox("Changed only")
            self._changed.setToolTip("Show differences from the Default preset")
            filters.addWidget(self._changed)
            self._clear = QtWidgets.QPushButton("Clear filters")
            self._clear.setAutoDefault(False)
            self._clear.clicked.connect(self._reset_filters)
            filters.addWidget(self._clear)

            ranges = QtWidgets.QHBoxLayout()
            self._metrics = QtWidgets.QComboBox()
            for field, title in self._columns:
                if field in ("confidence", "priority", "matches", "time", "share", "calls", "downstream"):
                    self._metrics.addItem(title, field)
            ranges.addWidget(self._metrics)
            self._minimum = QtWidgets.QLineEdit()
            self._maximum = QtWidgets.QLineEdit()
            for edit, label in ((self._minimum, "Minimum"), (self._maximum, "Maximum")):
                edit.setMaximumWidth(100)
                edit.setPlaceholderText(label)
                edit.setAccessibleName(label)
                ranges.addWidget(edit)
                edit.textChanged.connect(self._range_changed)
            self._range_note = QtWidgets.QLabel()
            self._range_note.setWordWrap(True)
            ranges.addWidget(self._range_note, 1)
            self._metrics.currentIndexChanged.connect(self._choose_metric)

            self._empty = QtWidgets.QLabel("No matching algorithms on this tab.")

            self._tabs = QtWidgets.QTabWidget()
            self._function_list = self._build_list()
            self._basic_block_list = self._build_list()
            self._tabs.addTab(self._function_list, "Functions")
            self._tabs.addTab(self._basic_block_list, "Basic blocks")

            actions = QtWidgets.QHBoxLayout()
            self._order = QtWidgets.QPushButton("Priority order")
            self._order.setAutoDefault(False)
            self._order.clicked.connect(self._reset_order)
            actions.addWidget(self._order)
            self._up = QtWidgets.QPushButton("Move up")
            self._down = QtWidgets.QPushButton("Move down")
            for button in (self._up, self._down):
                button.setAutoDefault(False)
                actions.addWidget(button)
            self._up.clicked.connect(lambda: self._move(-1))
            self._down.clicked.connect(lambda: self._move(1))
            self._tabs.currentChanged.connect(self._update_controls)
            self._search.textChanged.connect(self._filter_rows)
            self._status.currentTextChanged.connect(self._filter_rows)
            self._origin.currentIndexChanged.connect(self._filter_rows)
            self._changed.toggled.connect(self._filter_rows)
            self._forward = QtWidgets.QCheckBox(
                "Forward unmatched subgroups from code similarity to the next step")
            self._forward.setToolTip(
                "When unchecked, unmatched groups stop at code similarity. Removing "
                "the step may give different results. For forwarding alone, "
                "enable the subgroup forwarding row and move it before the target step.")
            self._forward.clicked.connect(lambda: self._edited())
            self._other = QtWidgets.QLabel()
            self._other.setTextFormat(getattr(Qt, "TextFormat", Qt).PlainText)
            self._other.setWordWrap(True)
            self._details = _AlgorithmDetails()
            note = QtWidgets.QLabel(
                "Bold names differ from Default. Double-click confidence to edit. "
                "Sorting never changes execution priority.")
            note.setWordWrap(True)
            actions.addWidget(note, 1)

            box = QtWidgets.QDialogButtonBox
            standard = getattr(box, "StandardButton", box)
            buttons = box(standard.Ok | standard.Cancel | standard.RestoreDefaults)
            self._restore = buttons.button(standard.RestoreDefaults)
            self._restore.clicked.connect(lambda: self._switch("Default"))
            buttons.accepted.connect(self._apply)
            buttons.rejected.connect(self.reject)

            layout = QtWidgets.QVBoxLayout(self)
            layout.addLayout(header)
            layout.addLayout(filters)
            layout.addLayout(ranges)
            splitter = QtWidgets.QSplitter(getattr(Qt, "Orientation", Qt).Vertical)
            splitter.addWidget(self._tabs)
            splitter.addWidget(self._details)
            splitter.setSizes([400, 170])
            layout.addWidget(splitter, 1)
            layout.addWidget(self._forward)
            layout.addWidget(self._other)
            layout.addWidget(self._empty)
            layout.addLayout(actions)
            layout.addWidget(buttons)
            self._populate(config)
            self._search.setFocus()

        def keyPressEvent(self, event) -> None:
            keys = getattr(Qt, "Key", Qt)
            if self._search.hasFocus() and event.key() in (keys.Key_Return, keys.Key_Enter):
                self._tabs.currentWidget().setFocus()
                return
            super().keyPressEvent(event)

        _columns = (("name", "Algorithm"), ("confidence", "Confidence"),
                    ("priority", "Priority"), ("category", "Category"),
                    ("preset", "Preset"), ("matches", "Matches"),
                    ("time", "Time (ms)"), ("share", "Share (%)"), ("calls", "Calls"),
                    ("downstream", "Downstream"))

        def _build_list(self) -> QtWidgets.QTableWidget:
            table = _AlgorithmTable(0, len(self._columns))
            table.setItemDelegateForColumn(0, _AlgorithmNameDelegate(table))
            table.setWordWrap(True)
            table.setTextElideMode(getattr(Qt, "TextElideMode", Qt).ElideNone)
            table.setHorizontalHeaderLabels([title for _, title in self._columns])
            table.setSelectionBehavior(_select_rows())
            view = QtWidgets.QAbstractItemView
            table.setSelectionMode(getattr(view, "SelectionMode", view).SingleSelection)
            table.verticalHeader().hide()
            vertical = table.verticalHeader()
            vertical.setMinimumSectionSize(vertical.defaultSectionSize())
            vertical.setSectionResizeMode(
                getattr(QtWidgets.QHeaderView, "ResizeMode", QtWidgets.QHeaderView).ResizeToContents)
            header = table.horizontalHeader()
            _set_interactive(header)
            header.moveSection(2, 0)
            header.moveSection(2, 3)
            for i, width in enumerate((345, 106, 76, 106, 106, 78, 90, 86, 68, 119)):
                table.setColumnWidth(i, width)
            for column, tip in (
                (2, "Execution priority for enabled steps"),
                (4, "First preset that includes this step"),
                (5, "Matches credited to this algorithm in the open result"),
                (6, "Exclusive elapsed milliseconds, excluding nested matchers"),
                (7, "Percentage of all matches at this level, including manual matches"),
                (8, "Number of matcher invocations in the open result"),
                (9, "Pairs found by other matchers nested under this step at the same "
                    "level. Counts can overlap across rows."),
            ):
                table.horizontalHeaderItem(column).setToolTip(tip)
            header.setSectionsClickable(True)
            header.sectionClicked.connect(lambda col: self._sort(table, col))
            table.itemChanged.connect(self._edited)
            table.currentCellChanged.connect(self._update_controls)
            return table

        def _sort(self, table, column):
            previous, descending = self._sorts.get(table, (None, False))
            self._sorts[table] = (column, previous == column and not descending)
            self._sort_view(table)
            self._update_controls()

        def _reset_order(self):
            table = self._tabs.currentWidget()
            self._sorts.pop(table, None)
            self._sort_view(table)
            self._update_controls()

        def _sort_view(self, table):
            # Vertical header sections control display order only. Logical
            # row indices remain the sole execution order for edits and saves.
            rows = self._rows[table]
            order = list(range(len(rows)))
            if table in self._sorts:
                column, descending = self._sorts[table]
                key = self._columns[column][0]
                known = [i for i in order if rows[i].get(key) is not None]
                known.sort(key=lambda i: rows[i][key], reverse=descending)
                order = known + [i for i in order if rows[i].get(key) is None]
                _show_sort(table.horizontalHeader(), column, descending)
            else:
                table.horizontalHeader().setSortIndicatorShown(False)
            header = table.verticalHeader()
            for pos, logical in enumerate(order):
                header.moveSection(header.visualIndex(logical), pos)

        def _choose_metric(self):
            self._metric = self._metrics.currentData()
            values = self._ranges.get(self._metric, ("", ""))
            for edit, value in zip((self._minimum, self._maximum), values):
                edit.blockSignals(True)
                edit.setText(value)
                edit.blockSignals(False)
            self._filter_rows()

        def _range_changed(self):
            bounds = (self._minimum.text().strip(), self._maximum.text().strip())
            if any(bounds):
                self._ranges[self._metric] = bounds
            else:
                self._ranges.pop(self._metric, None)
            self._filter_rows()

        def _reset_filters(self):
            self._search.clear()
            self._origin.setCurrentIndex(0)
            self._status.setCurrentIndex(0)
            self._changed.setChecked(False)
            for action in self._categories.values():
                action.setChecked(False)
            self._ranges.clear()
            self._choose_metric()

        def _populate(self, config: dict) -> None:
            self._forward.setChecked(next(
                (step.get("forward_subgroups", True) for step in config["function_matching"]
                 if step["name"] == self._similarity), True))
            flags = getattr(Qt, "ItemFlag", Qt)
            state = getattr(Qt, "CheckState", Qt)
            for key, table in (("function_matching", self._function_list),
                               ("basic_block_matching", self._basic_block_list)):
                # Preserve active priority. Append the other registered steps
                # unchecked so even algorithms omitted by a preset can be used.
                active = config[key]
                names = {step["name"] for step in active}
                steps = active + [step for step in self._catalog[key]
                                  if step["name"] not in names]
                table.blockSignals(True)
                table.setRowCount(len(steps))
                for row, step in enumerate(steps):
                    name = QtWidgets.QTableWidgetItem(step["name"])
                    name.setFlags((name.flags() & ~flags.ItemIsEditable)
                                  | flags.ItemIsUserCheckable)
                    name.setCheckState(state.Checked if row < len(active)
                                       else state.Unchecked)
                    table.setItem(row, 0, name)
                    weight = str(step.get("confidence", 0))
                    table.setItem(row, 1, QtWidgets.QTableWidgetItem(weight))
                table.setCurrentCell(0, 0)
                table.scrollToTop()
                table.blockSignals(False)
                self._render_rows(table)
            self._filter_rows()

        def _read_rows(self, table):
            from ida_plugin.algorithm_info import describe

            checked = getattr(Qt, "CheckState", Qt).Checked
            # Compare the relative order of common steps. Inserting a new
            # matcher must not highlight every default that follows it.
            common = [table.item(i, 0).text() for i in range(table.rowCount())
                      if table.item(i, 0).checkState() == checked
                      and table.item(i, 0).text() in self._defaults]
            original = sorted(common, key=lambda key: self._defaults[key][0])
            moved = {a for a, b in zip(common, original) if a != b}
            rows = []
            priority = 0
            for i in range(table.rowCount()):
                item = table.item(i, 0)
                name = item.text()
                enabled = item.checkState() == checked
                priority += int(enabled)
                try:
                    weight = float(table.item(i, 1).text())
                    if not 0 <= weight <= 1:
                        weight = None
                except ValueError:
                    weight = None
                default = self._defaults.get(name)
                changed = (enabled != bool(default) or name in moved
                           or (enabled and default is not None and weight != default[1]))
                preset = ("Default" if default else
                          "Experimental" if name in self._experimental else "Custom")
                if name not in self._info:
                    self._info[name] = describe(name)
                row = dict(self._info[name], name=name, enabled=enabled,
                           priority=priority if enabled else None, confidence=weight,
                           preset=preset, changed=changed)
                row.update(self._stats.get(name, {}))
                rows.append(row)
            return rows

        @staticmethod
        def _format(key, value):
            if value is None:
                return "—"
            if key == "time":
                return "<0.001" if 0 < value < .001 else f"{value:,.3f}"
            if key == "share":
                return f"{value:.2f}"
            return str(value)

        def _render_rows(self, table):
            flags = getattr(Qt, "ItemFlag", Qt)
            rows = self._read_rows(table)
            self._rows[table] = rows
            table.blockSignals(True)
            for index, row in enumerate(rows):
                item = table.item(index, 0)
                font = item.font()
                font.setBold(row["changed"])
                item.setFont(font)
                item.setToolTip(row["name"] + "\n" + row["description"])
                for col, (field, _) in enumerate(self._columns[2:], 2):
                    cell = QtWidgets.QTableWidgetItem(self._format(field, row.get(field)))
                    cell.setFlags(cell.flags() & ~flags.ItemIsEditable)
                    if field not in ("category", "preset"):
                        align = getattr(Qt, "AlignmentFlag", Qt)
                        cell.setTextAlignment(align.AlignRight | align.AlignVCenter)
                    table.setItem(index, col, cell)
            table.blockSignals(False)
            self._sort_view(table)

        def _filter_rows(self) -> None:
            import math
            from ida_plugin.algorithm_info import matches_query

            query = self._search.text().strip()
            categories = [name for name, action in self._categories.items() if action.isChecked()]
            self._category.setText(f"Categories ({len(categories)})" if categories else "Categories")
            self._category.setToolTip(", ".join(categories) or "Select one or more categories")
            origin = self._origin.currentText() if self._origin.currentIndex() else None
            status = self._status.currentText() if self._status.currentIndex() else None
            changed = self._changed.isChecked()
            self._filtered = bool(query or categories or status or origin or changed or self._ranges)
            bounds = {}
            ranges = []
            for key, (lo, hi) in self._ranges.items():
                try:
                    lower = float(lo) if lo else -math.inf
                    upper = float(hi) if hi else math.inf
                    if not lower <= upper:
                        raise ValueError
                except ValueError:
                    self._range_note.setText(f"Enter a valid range for {key}.")
                    bounds[key] = (1, 0)
                    break
                bounds[key] = (lower, upper)
                ranges.append(f"{key} {lower:g}–{upper:g}")
            else:
                self._range_note.setText("   •   ".join(ranges) or (
                    "Counts and timings reflect the open result. A dash means unavailable."
                    if self._stats else "Open a comparison to see match counts and timings."))
            for index, label in enumerate(("Functions", "Basic blocks")):
                table = self._tabs.widget(index)
                visible = []
                for i, row in enumerate(self._rows[table]):
                    show = ((not status or row["enabled"] == (status == "Enabled"))
                            and (not origin or row["preset"] == origin)
                            and (not categories or row["category"] in categories)
                            and (not changed or row["changed"])
                            and all(row.get(key) is not None and lo <= row[key] <= hi
                                    for key, (lo, hi) in bounds.items())
                            and (not query or matches_query(query, row)))
                    table.setRowHidden(i, not show)
                    if show:
                        visible.append(i)
                if table.currentRow() not in visible:
                    first = min(visible, key=table.visualRow, default=-1)
                    table.setCurrentCell(first, 0)
                self._tabs.setTabText(index, f"{label} ({len(visible)})")
            self._update_controls()

        def _update_controls(self) -> None:
            table = self._tabs.currentWidget()
            row = table.currentRow()
            self._forward.setVisible(table is self._function_list)
            self._forward.setEnabled(any(
                entry["name"] == self._similarity and entry["enabled"]
                for entry in self._rows[self._function_list]))
            sorted_view = table in self._sorts
            self._order.setEnabled(sorted_view)
            self._empty.setVisible(row < 0)
            can_move = not sorted_view and not self._filtered
            for button in (self._up, self._down):
                button.setToolTip("" if can_move else "Clear filters and restore Priority order to move rows.")
            self._up.setEnabled(can_move and row > 0)
            self._down.setEnabled(can_move and 0 <= row < table.rowCount() - 1)
            prefix = "function:" if table is self._function_list else "basicblock:"
            names = {entry["name"] for entry in self._rows[table]}
            more = []
            for name, stats in self._stats.items():
                if name.casefold().startswith(prefix) and name not in names:
                    detail = self._format("share", stats["share"]) + "%"
                    if stats.get("time") is not None:
                        detail += f", {self._format('time', stats['time'])} ms"
                    if stats.get("calls") is not None:
                        detail += f", {stats['calls']:,} calls"
                    more.append(f"{name.split(':', 1)[1].strip()}  {stats['matches']} ({detail})")
            self._other.setText("Other matches in result    " + "    •    ".join(more))
            self._other.setVisible(bool(more))
            self._details.show_row(self._rows[table][row] if row >= 0 else None)
            active = [e["name"] for e in self._rows[self._function_list] if e["enabled"]]
            if active and active[-1] == self._forward_name:
                self._description.setText(
                    "Move subgroup forwarding above another enabled function step. "
                    "It has no effect in last place.")
                return
            self._description.setText({
                "Default": "Standard matching order and confidence weights.",
                "Experimental": "Adds callee-aware hashes, AArch64 inlining "
                                "and code similarity.",
                "Custom": "Your own selection, priority order and confidence weights.",
            }[self.preset_name])

        def _move(self, offset: int) -> None:
            table = self._tabs.currentWidget()
            row = table.currentRow()
            target = row + offset
            if row < 0 or not 0 <= target < table.rowCount():
                return
            self._move_row(table, row, target)
            self._edited()

        @staticmethod
        def _move_row(table, row, target):
            table.blockSignals(True)
            direction = 1 if target > row else -1
            for col in (0, 1):
                item = table.takeItem(row, col)
                for i in range(row, target, direction):
                    table.setItem(i, col, table.takeItem(i + direction, col))
                table.setItem(target, col, item)
            table.setCurrentCell(target, 0)
            table.blockSignals(False)

        def _edited(self, item=None) -> None:
            self.preset_name = "Custom"
            self._preset.setCurrentText("Custom")
            table = item.tableWidget() if item is not None else self._tabs.currentWidget()
            # Catalog rows start after the enabled list. A forwarder in last
            # place would do nothing. Respect an existing position or preset.
            if (item is not None and item.column() == 0 and item.text() == self._forward_name
                    and item.checkState() == getattr(Qt, "CheckState", Qt).Checked):
                rows = self._rows[table]
                if not any(entry["enabled"] for entry in rows[item.row() + 1:]):
                    for i, entry in enumerate(rows):
                        if entry["enabled"] and entry["name"] == "function: address sequence":
                            self._move_row(table, item.row(), i)
                            break
            self._render_rows(table)
            self._filter_rows()

        def _switch(self, name: str) -> None:
            from bindiff.matching import preset_config

            if name == self.preset_name:
                return
            if self.preset_name == "Custom":
                # Keep a valid draft across preset changes. A broken draft
                # must never prevent restoring defaults or replace a good one.
                try:
                    self.custom_config = self._changes()
                except ValueError:
                    pass
            self.preset_name = name
            self._preset.setCurrentText(name)
            if name != "Custom":
                self._populate(preset_config(name))
            elif self.custom_config is not None:
                self._populate(self.custom_config)
            else:
                self._update_controls()

        def _selected_steps(self, table: QtWidgets.QTableWidget, *, strict=False) -> List[dict]:
            steps = []
            checked = getattr(Qt, "CheckState", Qt).Checked
            for row in range(table.rowCount()):
                item = table.item(row, 0)
                if item.checkState() != checked:
                    continue
                try:
                    confidence = float(table.item(row, 1).text())
                    if not 0 <= confidence <= 1:
                        raise ValueError
                except ValueError:
                    if strict:
                        raise ValueError(
                            f"Enter a confidence from 0 to 1 for {item.text()}.") from None
                    continue
                step = {"name": item.text(), "confidence": confidence}
                if item.text() == self._similarity and not self._forward.isChecked():
                    step["forward_subgroups"] = False
                steps.append(step)
            return steps

        def _changes(self) -> dict:
            from bindiff.matching import validate_config

            changes = {
                "function_matching": self._selected_steps(
                    self._function_list, strict=True),
                "basic_block_matching": self._selected_steps(
                    self._basic_block_list, strict=True),
            }
            validate_config(changes)
            return changes

        def _apply(self) -> None:
            try:
                changes = self._changes()
                if self.preset_name == "Custom":
                    self.custom_config = changes
                self._on_apply(changes)
            except Exception as exc:
                QtWidgets.QMessageBox.warning(
                    self, "BinDiff", f"Could not save matching settings.\n{exc}")
                return
            self.accept()
