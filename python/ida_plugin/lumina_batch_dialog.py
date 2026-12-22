"""Review all accepted Lumina observations in the current comparison."""

from queue import SimpleQueue
from threading import Thread

from bindiff.lumina import exchange
from bindiff.qt_shim import QtCore, QtWidgets
from . import lumina_bulk
from .lumina_lazy import LazyNames


_active = None


def show_batch(controller, check):
    """Keep one modeless job alive across inspector selection changes."""
    global _active
    if _active is None:
        dialog = BatchDialog(None, controller, check)
        dialog.setAttribute(QtCore.Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.finished.connect(_release)
        _active = dialog
        dialog.show()
    _active.raise_()
    _active.activateWindow()


def _release(*args):
    global _active
    _active = None


class Changes(QtCore.QAbstractTableModel):
    columns = ("Address", "Field", "Current", "Proposed")

    def __init__(self, table):
        super().__init__(table)
        self.changes = ()
        table.setModel(self)

    def replace(self, changes):
        # Keep the table's model and selection model alive across searches.
        self.beginResetModel()
        self.changes = changes
        self.endResetModel()

    def rowCount(self, parent=QtCore.QModelIndex()):
        return 0 if parent.isValid() else len(self.changes)

    def columnCount(self, parent=QtCore.QModelIndex()):
        return 4

    def headerData(self, section, orientation, role):
        if role == 0 and orientation == QtCore.Qt.Orientation.Horizontal:
            return self.columns[section]

    def data(self, index, role):
        if role == 0 and index.isValid():
            value = self.changes[index.row()][index.column()]
            return hex(value) if index.column() == 0 else value


def _current_function():
    import ida_funcs
    import ida_kernwin

    ea = ida_kernwin.get_screen_ea()
    if hasattr(ida_funcs, "get_func_start"):
        return ida_funcs.get_func_start(ea)
    func = ida_funcs.get_func(ea)
    return func.start_ea if func else None


def _request(body):
    queue = SimpleQueue()

    def fetch():
        try:
            queue.put(exchange(body))
        except Exception as exc:
            queue.put(exc)

    Thread(target=fetch, daemon=True).start()
    return queue


class BatchDialog(QtWidgets.QDialog):
    def __init__(self, parent, controller, check):
        super().__init__(parent)
        self.setWindowTitle("Reviewed Lumina imports")
        self.resize(850, 480)
        self.controller = controller
        self.check = check
        self.stack = QtWidgets.QStackedLayout(self)
        self.batch_page = QtWidgets.QWidget()
        self.stack.addWidget(self.batch_page)
        layout = QtWidgets.QVBoxLayout(self.batch_page)
        layout.addWidget(
            QtWidgets.QLabel(
                "Current comparison · one accepted candidate per primary function"
            )
        )
        options = QtWidgets.QHBoxLayout()
        layout.addLayout(options)
        self.fields = {}
        for field in ("name", "type", "comment"):
            box = QtWidgets.QCheckBox(field.title())
            box.setChecked(field == "name")
            box.toggled.connect(self.reset)
            self.fields[field] = box
            options.addWidget(box)
        self.symbols = None
        self.lazy = None
        self.lazy_timer = QtCore.QTimer(self)
        self.lazy_timer.timeout.connect(self.poll_lazy)
        self.arm_button = QtWidgets.QPushButton("Import names on visit")
        self.arm_button.setAutoDefault(False)
        self.arm_button.setToolTip(
            "Preview names only. While this dialog is open, visiting a reviewed "
            "function changes its IDB name. Undo visits as one group."
        )
        self.arm_button.clicked.connect(self.arm_lazy)
        options.addWidget(self.arm_button)
        self.stop_button = QtWidgets.QPushButton("Pause")
        self.stop_button.setAutoDefault(False)
        self.stop_button.clicked.connect(self.stop_lazy)
        options.addWidget(self.stop_button)
        self.resume_button = QtWidgets.QPushButton("Resume session")
        self.discard_button = QtWidgets.QPushButton("Discard pending")
        for button in (self.resume_button, self.discard_button):
            button.setAutoDefault(False)
            options.addWidget(button)
        self.resume_button.clicked.connect(lambda: self.arm_lazy(True))
        self.discard_button.clicked.connect(self.discard_lazy)
        self.search = QtWidgets.QLineEdit()
        self.search.setPlaceholderText(
            "Search pending names or addresses · first 100 results · double-click to visit"
        )
        self.search.textChanged.connect(self.filter_lazy)
        search_row = QtWidgets.QHBoxLayout()
        layout.addLayout(search_row)
        search_row.addWidget(self.search)
        symbols = QtWidgets.QPushButton("Browse symbols…")
        symbols.setAutoDefault(False)
        symbols.clicked.connect(self.open_symbols)
        search_row.addWidget(symbols)
        self.table = QtWidgets.QTableView()
        self.model = Changes(self.table)
        self.table.doubleClicked.connect(self.jump_lazy)
        self.table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.table)
        self.status = QtWidgets.QLabel()
        self.status.setTextFormat(QtCore.Qt.TextFormat.PlainText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        buttons = QtWidgets.QHBoxLayout()
        layout.addLayout(buttons)
        self.job = None
        self.controls = [symbols, *self.fields.values()]
        for label, callback in (
            ("Recover interrupted batch", self.recover),
            ("Cancel operation", self.cancel),
            ("Preview batch", lambda: self.load(False)),
            ("Import batch", lambda: self.load(True)),
            ("Undo last IDB batch", self.undo),
            ("Close", self.reject),
        ):
            button = QtWidgets.QPushButton(label)
            button.setAutoDefault(False)
            button.clicked.connect(callback)
            buttons.addWidget(button)
            if label == "Cancel operation":
                self.cancel_button = button
                button.setEnabled(False)
            else:
                self.controls.append(button)
            if label == "Recover interrupted batch":
                self.recover_button = button
            if label == "Undo last IDB batch":
                self.undo_button = button
            if label == "Import batch":
                self.apply = button
        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self.finish)
        self.reset()

    def open_symbols(self):
        try:
            self.check()
            if self.symbols is None:
                session = self.lazy
                if session is None and LazyNames.saved():
                    session = LazyNames.resume(self.verify_visit)
                    allowed = {
                        m.address_primary for m in self.controller.database.matches()
                    }
                    if not session.candidates.keys() <= allowed:
                        raise ValueError("Reopen the original comparison.")
                if session is not None:
                    pending = {
                        ea: item["fields"]["name"]
                        for ea, item in session.candidates.items()
                        if ea in session
                    }
                else:
                    pending = {
                        c.address: c.after
                        for c in self.model.changes
                        if c.field == "name"
                    }
                self.symbols = SymbolChooser(self, pending)
                self.stack.addWidget(self.symbols)
            self.stack.setCurrentWidget(self.symbols)
            self.symbols.search.setFocus()
        except Exception as exc:
            self.status.setText(str(exc))

    def _symbols_closed(self, *_):
        self.stack.setCurrentWidget(self.batch_page)
        self.stack.removeWidget(self.symbols)
        self.symbols = None

    def close_symbols(self):
        if self.symbols is not None:
            self.symbols.close()

    def session_controls(self):
        saved = LazyNames.saved()
        self.resume_button.setEnabled(
            saved and self.lazy is None and not lumina_bulk.pending()
        )
        self.undo_button.setEnabled(not lumina_bulk.pending() and LazyNames.can_undo())
        self.discard_button.setEnabled(saved and not lumina_bulk.pending())
        self.search.setEnabled(self.lazy is not None)

    def discard_lazy(self):
        try:
            self.check()
            LazyNames.discard()
            self.reset()
            self.status.setText(
                "Pending names discarded. Imported names remain in the IDB."
            )
        except Exception as exc:
            self.status.setText(str(exc))

    def filter_lazy(self):
        if self.lazy is not None:
            self.model.replace(self.lazy.search(self.search.text()))

    def jump_lazy(self, index):
        import ida_kernwin

        if self.lazy is not None and index.isValid():
            ea = self.model.changes[index.row()].address
            if ida_kernwin.jumpto(ea):
                self.last_function = None
                self.visit_queue = None
                self.poll_lazy()

    def arm_lazy(self, resume=False):
        try:
            self.check()
            if (
                not (self.resume_button if resume else self.arm_button).isEnabled()
                or lumina_bulk.pending()
            ):
                raise ValueError("Preview names only before starting.")
            if not resume and self.preview_path != lumina_bulk._journal_path():
                raise ValueError("IDB changed. Preview again.")
            self.close_symbols()
            self.last_function = _current_function()
            if resume:
                self.reset()
                self.lazy = LazyNames.resume(self.verify_visit)
                self.candidates = self.lazy.candidates
                allowed = {
                    m.address_primary for m in self.controller.database.matches()
                }
                if not self.candidates.keys() <= allowed:
                    raise ValueError("Reopen the original comparison.")
            else:
                self.lazy = LazyNames(
                    self.model.changes, self.verify_visit, candidates=self.candidates
                )
            self.session_controls()
            self.arm_button.setEnabled(False)
            self.apply.setEnabled(False)
            self.stop_button.setEnabled(True)
            self.lazy_status()
            self.lazy_timer.start(100)
        except Exception as exc:
            self.reset()
            self.status.setText(str(exc))

    def lazy_status(self):
        self.filter_lazy()
        self.status.setText(
            f"Import on visit · {self.lazy.remaining} pending · "
            "Undo restores this group. Save the IDB to keep pending names."
        )

    def stop_lazy(self):
        self.reset()
        self.status.setText("Paused. Resume to continue importing names.")

    def verify_visit(self, ea):
        from .lumina_fresh import verified_items

        self.check()
        next(verified_items([self.candidates[ea]], self.controller))

    def poll_lazy(self):
        if self.lazy is None:
            return
        try:
            current = _current_function()
            if self.visit_queue is not None:
                if self.visit_queue.empty():
                    return
                result = self.visit_queue.get()
                self.visit_queue = None
                if current == self.last_function:
                    if isinstance(result, Exception):
                        raise result
                    if result["candidates"] != [self.candidates[current]]:
                        raise ValueError("Review changed. Preview again.")
                    self.lazy.visit(current)
                    if self.symbols is not None:
                        self.symbols.imported(
                            current, self.candidates[current]["fields"]["name"]
                        )
                    self.session_controls()
                    if not self.lazy.remaining:
                        self.reset()
                        self.status.setText("All visited names imported.")
                        return
                    self.lazy_status()
            if current == self.last_function:
                return
            self.last_function = current
            if current in self.lazy:
                self.check()
                self.visit_queue = _request(
                    dict(
                        action="bulk_ida",
                        binary=self.controller.database.files()[0].hash.lower(),
                        selected=["name"],
                        addresses=[hex(current)],
                    )
                )
        except Exception as exc:
            self.reset()
            self.status.setText(f"Import on visit stopped. {exc}")

    def reset(self):
        self.close_symbols()
        self.lazy_timer.stop()
        if self.lazy is not None:
            self.lazy.stop()
            self.lazy = None
        self.visit_queue = None
        self.search.clear()
        self.session_controls()
        self.candidates = {}
        self.arm_button.setEnabled(False)
        self.stop_button.setEnabled(False)
        self.model.replace(())
        self.apply.setEnabled(False)
        self.recover_button.setEnabled(lumina_bulk.pending())
        self.status.setText(
            "Interrupted operation found. Recover before importing."
            if lumina_bulk.pending()
            else "Resume or discard the pending session before a new import."
            if LazyNames.saved()
            else ""
        )

    def load(self, applying):
        try:
            self.check()
            db = self.controller.database
            fields = [field for field, box in self.fields.items() if box.isChecked()]
            if not fields:
                raise ValueError("Select a field to preview.")
            body = dict(
                action="bulk_ida",
                binary=db.files()[0].hash.lower(),
                selected=fields,
                addresses=[hex(m.address_primary) for m in db.matches()],
            )
            if not applying:
                self.reset()
            self.status.setText("Checking accepted candidates…")
            self.applying = applying
            self.setEnabled(False)
            self.queue = _request(body)
            self.timer.start(40)
        except Exception as exc:
            self.setEnabled(True)
            self.reset()
            self.status.setText(str(exc))

    def finish(self):
        if self.job is not None:
            return self.tick()
        if self.queue.empty():
            return
        self.timer.stop()
        result = self.queue.get()
        try:
            self.check()
            if isinstance(result, Exception):
                raise result
            if self.applying and self.token != result["token"]:
                raise ValueError("Reviews changed. Preview again.")
            self.start(self.review(result))
        except Exception as exc:
            self.reset()
            self.status.setText(str(exc))
        finally:
            self.setEnabled(True)

    def review(self, result):
        from .lumina_fresh import verified_items

        items = verified_items(result["candidates"], self.controller)
        changes = yield from lumina_bulk.preview_steps(items, lambda: self.cancelled)
        if self.applying:
            if LazyNames.saved():
                raise ValueError("Discard the pending session before a new import.")
            if changes != self.model.changes:
                raise ValueError("Local edits detected. Preview again.")
            count = yield from lumina_bulk.steps(changes, lambda: self.cancelled)
            self.reset()
            return f"Imported {count} fields."
        self.preview_path = lumina_bulk._journal_path()
        self.candidates = {
            int(item["address"], 16): item for item in result["candidates"]
        }
        self.token = result["token"]
        self.model.replace(changes)
        self.table.setColumnWidth(0, 155)
        self.table.setColumnWidth(2, 260)
        return f"{len(changes)} changes · {result['conflicts']} conflicting functions skipped"

    def start(self, job, recovery=False):
        self.close_symbols()
        if self.lazy is not None:
            self.reset()
        self.arm_button.setEnabled(False)
        self.cancelled = False
        self.job = job
        self.resume_button.setEnabled(False)
        self.discard_button.setEnabled(False)
        for button in self.controls:
            button.setEnabled(False)
        self.cancel_button.setEnabled(not recovery)
        self.timer.start(1)

    def tick(self):
        self.timer.stop()
        try:
            phase, count, total = next(self.job)
        except StopIteration as result:
            message = result.value
        except Exception as exc:
            self.reset()
            message = str(exc)
        else:
            if phase == "Rolling back":
                self.cancel_button.setEnabled(False)
            self.status.setText(f"{phase} · {count}" + (f" / {total}" if total else ""))
            self.timer.start(1)
            return
        self.job = None
        for button in self.controls:
            button.setEnabled(True)
        self.session_controls()
        self.cancel_button.setEnabled(False)
        self.recover_button.setEnabled(lumina_bulk.pending())
        self.apply.setEnabled(
            bool(self.model.changes)
            and not lumina_bulk.pending()
            and not LazyNames.saved()
        )
        self.arm_button.setEnabled(
            self.apply.isEnabled()
            and not LazyNames.saved()
            and self.fields["name"].isChecked()
            and not self.fields["type"].isChecked()
            and not self.fields["comment"].isChecked()
        )
        self.status.setText(message)

    def cancel(self):
        self.cancelled = True
        self.cancel_button.setEnabled(False)

    def restore(self, recover):
        self.check()
        if recover:
            count = yield from lumina_bulk.recover_steps()
        else:
            if not LazyNames.can_undo():
                raise ValueError(
                    "Discard the pending session before undoing another batch."
                )
            count = yield from lumina_bulk.steps(None, lambda: self.cancelled)
            LazyNames.discard()
        self.reset()
        return f"Restored {count} fields."

    def undo(self):
        self.start(self.restore(False))

    def recover(self):
        self.start(self.restore(True), True)

    def closeEvent(self, event):
        if self.job is not None:
            self.cancel()
            event.ignore()
        else:
            super().closeEvent(event)

    def done(self, result):
        if self.job is not None:
            self.cancel()
            return
        self.table.clearFocus()
        self.close_symbols()
        self.timer.stop()
        if self.lazy is not None:
            self.reset()
        super().done(result)


class SymbolsModel(Changes):
    columns = ("Address", "Native name", "Pending name")

    @property
    def rows(self):
        return self.changes

    def columnCount(self, parent=QtCore.QModelIndex()):
        return len(self.columns)


class SymbolChooser(QtWidgets.QWidget):
    """Keep the native chooser model untouched. Only IDA's main thread reads it."""

    def __init__(self, parent, pending):
        from .lumina_overlay import NamesOverlay
        from .lumina_symbols import SymbolIndex

        super().__init__(parent)
        self.setWindowTitle("BinDiff symbols")
        self.resize(900, 480)
        self.index = SymbolIndex(pending)
        self.overlay = NamesOverlay(lambda ea: self.index.pending.get(ea))
        layout = QtWidgets.QVBoxLayout(self)
        self.mode = QtWidgets.QLabel()
        self.mode.setText(
            "Import on visit is active. Navigation can rename functions."
            if parent.lazy is not None
            else "Browse only. Navigation leaves names unchanged."
        )
        layout.addWidget(self.mode)
        controls = QtWidgets.QHBoxLayout()
        layout.addLayout(controls)
        self.search = QtWidgets.QLineEdit()
        self.search.setPlaceholderText("Search names or hexadecimal addresses")
        back = QtWidgets.QPushButton("Back to imports")
        back.setAutoDefault(False)
        back.clicked.connect(self.close)
        controls.addWidget(back)
        controls.addWidget(self.search)
        self.source = QtWidgets.QComboBox()
        self.source.addItems(["All", "Pending", "Native"])
        if pending:
            self.source.setCurrentText("Pending")
        controls.addWidget(self.source)
        self.overlay_button = QtWidgets.QPushButton("Overlay in Names")
        self.overlay_button.setCheckable(True)
        self.overlay_button.setEnabled(bool(pending))
        self.overlay_button.toggled.connect(self.toggle_overlay)
        refresh = QtWidgets.QPushButton("Refresh native names")
        refresh.clicked.connect(self.reload)
        for button in (self.overlay_button, refresh):
            button.setAutoDefault(False)
            controls.addWidget(button)
        self.table = QtWidgets.QTableView()
        self.table.horizontalHeader().setStretchLastSection(True)
        self.model = SymbolsModel(self.table)
        self.table.doubleClicked.connect(self.jump)
        layout.addWidget(self.table)
        self.status = QtWidgets.QLabel()
        self.status.setTextFormat(QtCore.Qt.TextFormat.PlainText)
        layout.addWidget(self.status)
        self.debounce = QtCore.QTimer(self)
        self.debounce.setSingleShot(True)
        self.debounce.timeout.connect(self.filter)
        self.search.textChanged.connect(self.queue_filter)
        self.source.currentTextChanged.connect(self.change_source)
        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self.scan)
        self.comparison = getattr(getattr(parent, "controller", None), "database", None)
        self.identity = lumina_bulk._identity()
        self.path = lumina_bulk._journal_path()
        self.watch = QtCore.QTimer(self)
        self.watch.timeout.connect(self.valid_session)
        self.loading = False
        self.loaded = False
        self.change_source()

        import ida_idp
        import weakref

        ref = weakref.ref(self)

        class DatabaseHook(ida_idp.IDB_Hooks):
            def closebase(self):
                chooser = ref()
                if chooser is not None:
                    chooser.close()

        self.hook = DatabaseHook()
        self.hook.hook()
        self.watch.start(500)

    def valid_session(self):
        try:
            controller = getattr(self.parent(), "controller", None)
            if (
                getattr(controller, "database", None) is self.comparison
                and self.identity == lumina_bulk._identity()
                and self.path == lumina_bulk._journal_path()
            ):
                return True
        except Exception:
            pass
        self.close()
        return False

    def toggle_overlay(self, enabled):
        if not enabled:
            self.overlay.close()
            return
        try:
            self.parent().check()
            self.search.setFocus()
            self.overlay.show()
        except Exception as exc:
            self.overlay_button.setChecked(False)
            self.status.setText(str(exc))

    def change_source(self):
        if (
            not self.loaded
            and not self.loading
            and self.source.currentText() != "Pending"
        ):
            self.reload()
        else:
            self.filter()

    def reload(self):
        from .lumina_symbols import SymbolIndex

        self.timer.stop()
        self.index = SymbolIndex(self.index.pending)
        self.loading = True
        self.cursor = 0
        self.total = None
        self.loaded = False
        self.filter()
        self.status.setText(
            "Opening the IDA Names list. First access can take several seconds…"
        )
        self.timer.start(1)

    def scan(self):
        import ida_name
        from time import perf_counter

        self.timer.stop()
        if not self.valid_session():
            return
        try:
            if self.total is None:
                self.total = ida_name.get_nlist_size()
            deadline = perf_counter() + 0.010
            while self.cursor < self.total:
                ea = ida_name.get_nlist_ea(self.cursor)
                name = ida_name.get_nlist_name(self.cursor)
                self.cursor += 1
                if name:
                    self.index.add(ea, name)
                if self.cursor % 128 == 0 and perf_counter() >= deadline:
                    break
            if self.cursor < self.total:
                self.status.setText(
                    f"Reading native names · {self.cursor:,} / {self.total:,}"
                )
                self.timer.start(1)
                return
            self.loading = False
            self.loaded = True
            self.filter()
        except Exception as exc:
            self.loading = False
            self.status.setText(str(exc))

    def queue_filter(self):
        if len(self.index.native) + len(self.index.pending) > 50000:
            self.debounce.start(120)
        else:
            self.filter()

    def filter(self):
        self.debounce.stop()
        rows = self.index.search(self.search.text(), self.source.currentText())
        self.model.replace(rows)
        self.table.setColumnWidth(0, 155)
        self.table.setColumnWidth(1, 315)
        hint = (
            ""
            if self.loaded or self.loading
            else " · Choose All or Native to load IDA names"
        )
        self.status.setText(
            f"{len(rows)} shown · first 500 · double-click to jump{hint}"
        )

    def imported(self, ea, name):
        self.index.imported(ea, name)
        self.overlay.refresh()
        if self.loading:
            self.reload()
        else:
            self.filter()

    def jump(self, index):
        import ida_kernwin

        if index.isValid():
            try:
                self.parent().check()
                if not ida_kernwin.jumpto(self.model.rows[index.row()].ea):
                    raise ValueError("Cannot navigate to this address.")
            except Exception as exc:
                self.status.setText(str(exc))

    def closeEvent(self, event):
        self.search.setFocus()
        self.table.clearFocus()
        self.watch.stop()
        self.debounce.stop()
        self.timer.stop()
        self.overlay.close()
        self.hook.unhook()
        self.parent()._symbols_closed()
        event.accept()
        self.deleteLater()
