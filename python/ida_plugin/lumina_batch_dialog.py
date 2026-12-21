"""Review all accepted Lumina observations in the current comparison."""

from queue import SimpleQueue
from threading import Thread

from bindiff.lumina import exchange
from bindiff.qt_shim import QtCore, QtWidgets
from . import lumina_bulk


class Changes(QtCore.QAbstractTableModel):
    columns = ("Address", "Field", "Current", "Proposed")

    def __init__(self, changes):
        super().__init__()
        self.changes = changes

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


class BatchDialog(QtWidgets.QDialog):
    def __init__(self, parent, controller, check):
        super().__init__(parent)
        self.setWindowTitle("Reviewed Lumina imports")
        self.resize(850, 480)
        self.controller = controller
        self.check = check
        layout = QtWidgets.QVBoxLayout(self)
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
        self.table = QtWidgets.QTableView()
        self.table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.table)
        self.status = QtWidgets.QLabel()
        self.status.setTextFormat(QtCore.Qt.TextFormat.PlainText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        buttons = QtWidgets.QHBoxLayout()
        layout.addLayout(buttons)
        for label, callback in (
            ("Preview batch", lambda: self.load(False)),
            ("Import batch", lambda: self.load(True)),
            ("Undo last IDB batch", self.undo),
            ("Close", self.reject),
        ):
            button = QtWidgets.QPushButton(label)
            button.setAutoDefault(False)
            button.clicked.connect(callback)
            buttons.addWidget(button)
            if label == "Import batch":
                self.apply = button
        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self.finish)
        self.reset()

    def reset(self):
        self.model = Changes(())
        self.table.setModel(self.model)
        self.apply.setEnabled(False)
        self.status.clear()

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
            queue = self.queue = SimpleQueue()

            def fetch():
                try:
                    queue.put(exchange(body))
                except Exception as exc:
                    queue.put(exc)

            Thread(target=fetch, daemon=True).start()
            self.timer.start(40)
        except Exception as exc:
            self.setEnabled(True)
            self.reset()
            self.status.setText(str(exc))

    def finish(self):
        if self.queue.empty():
            return
        self.timer.stop()
        result = self.queue.get()
        try:
            self.check()
            if isinstance(result, Exception):
                raise result
            if self.applying:
                if self.token != result["token"]:
                    raise ValueError("Reviews changed. Preview again.")
                count = lumina_bulk.apply(self.model.changes)
                self.reset()
                self.status.setText(f"Imported {count} fields.")
            else:
                self.token = result["token"]
                changes = lumina_bulk.preview(
                    (int(c["address"], 16), c["fields"]) for c in result["candidates"]
                )
                self.model = Changes(changes)
                self.table.setModel(self.model)
                self.table.setColumnWidth(0, 155)
                self.table.setColumnWidth(2, 260)
                self.apply.setEnabled(bool(changes))
                self.status.setText(
                    f"{len(changes)} changes · {result['conflicts']} conflicting functions skipped"
                )
        except Exception as exc:
            self.reset()
            self.status.setText(str(exc))
        finally:
            self.setEnabled(True)

    def undo(self):
        try:
            self.check()
            count = lumina_bulk.undo()
            self.reset()
            self.status.setText(f"Restored {count} fields.")
        except Exception as exc:
            self.status.setText(str(exc))

    def done(self, result):
        self.timer.stop()
        super().done(result)
