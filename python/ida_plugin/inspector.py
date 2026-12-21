"""The match inspector: everything true of exactly one pair.

Tier 2 of the vocabulary rule lives here -- every engine token is drawn
beside its expansion and its value, all three together, so the table can
stay at seven plain-English columns and still leave nothing unsayable.

The content is `inspection.build_inspection`; this module only renders it.
Nothing is computed here that a headless test could not have checked.

Widgets exist only when IDA does; the module imports headless.
"""

from __future__ import annotations

from typing import Callable, Dict, List, Optional

from bindiff.ida_env import ida_kernwin_if_loaded, qt_widgets_usable
from ida_plugin import session as actions
from ida_plugin.inspection import build_inspection
from ida_plugin.porting import DEFAULT_PORT_MIN_SIMILARITY
from ida_plugin.session import DiffSession

IDA_AVAILABLE = qt_widgets_usable()
ida_kernwin = ida_kernwin_if_loaded()

# The empty state. A sentence rather than a blank pane: an inspector with
# nothing in it otherwise reads as a match with nothing to say about it.
NOTHING_SELECTED = "Select a match to inspect it."

def _score(step, value):
    if step == "function: call graph neighbour assignment":
        try:
            votes = int(float(value))
        except (TypeError, ValueError, OverflowError):
            return f"Score {value}"
        return f"{votes} agreeing neighbours · assignment score {value}"
    if step == "function: code similarity":
        return f"Dice score {value}"
    return f"Score {value}"


def decision_lines(evidence):
    """Compact preview of recorded facts, distinct from the inspector's assessment."""
    lines = []

    def group(title, rows):
        if rows:
            lines.append(title)
            lines.extend(text[:180] + ("…" if len(text) > 180 else "") for text in rows[:8])
            if len(rows) > 8:
                lines.append("More rows available via match_details()")

    facts = evidence.get("facts", [])
    def decisive(key):
        return key in ("algorithm", "assignment") or key.startswith("score:")

    group("Matching decision", [_score(k[6:], v) if k.startswith("score:") else f"{k} · {v}"
                                for k, v in facts if decisive(k)])
    group("Observations · may not have influenced the match",
          [f"{k} · {v}" for k, v in facts if not decisive(k)])
    group("Rejected attempts · scores use each algorithm’s own scale",
          [f"{a} → {b} · {step} · {_score(step, score)} · {why}"
           for a, b, step, score, why in evidence.get("candidates", [])])
    group("Function metadata",
          [f"{'Primary' if side == 1 else 'Secondary'} · {name} ({kind}) · {value}"
           for side, name, kind, value in evidence.get("metadata", [])])
    group("Review history", [f"{action} · {created}" if created else action
                             for action, created in evidence.get("history", [])])
    run = evidence.get("provenance", {})
    if run.get("candidates_truncated") == "true":
        lines.append("Candidate trace limit reached. Later attempts may be missing.")
    group("Run details", [f"{k} · {v}" for k, v in run.items()
                          if k not in ("config", "candidates_truncated")])
    return lines


def _native_key(address):
    import ida_funcs
    import ida_lumina

    function = ida_funcs.get_func(address)
    if function is None or function.start_ea != address:
        raise ValueError("No function starts at the primary address in this IDB.")
    size, key = ida_lumina.calc_function_metadata(ida_lumina.func_info_t(), address)
    if size <= 0 or not key or len(key) != 16:
        raise ValueError("IDA could not calculate a Lumina key.")
    return key.hex()


def _refresh_preview(local, snapshot, response):
    """Keep the displayed values as the import guard if the request failed."""
    if isinstance(response, Exception):
        raise response
    candidates = response["candidates"]
    local.update(snapshot)
    return candidates


if IDA_AVAILABLE:
    from bindiff.qt_shim import QtCore, QtGui, QtWidgets
    from ida_plugin.panels import _fixed_font_family, tints_for

    # -- enum spellings ---------------------------------------------------
    #
    # Qt6 scopes its enums and Qt5 does not, so each of these is asked for
    # twice. Functions rather than module constants, because the module is
    # imported before a binding is chosen in some processes.

    def _window_text_role():
        try:
            return QtGui.QPalette.ColorRole.WindowText
        except AttributeError:
            return QtGui.QPalette.WindowText

    def _changed_letters(changed) -> str:
        letters = "".join(letter for letter, _name, differs in changed
                          if differs)
        return letters if letters else "nothing"

    def _lumina_panel(controller, match_id, address):
        from queue import SimpleQueue
        from threading import Thread
        from ida_plugin import lumina_review

        db = controller.database
        panel = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)

        def controls():
            row = QtWidgets.QHBoxLayout()
            layout.addLayout(row)
            return row

        def button(row, label, callback):
            item = QtWidgets.QPushButton(label)
            item.clicked.connect(lambda checked=False: callback())
            row.addWidget(item)
            return item

        top = controls()
        button(top, "Find Lumina candidates", lambda: query("lookup"))
        publish = button(top, "Publish to local library", lambda: query("publish"))
        publish.setToolTip("Share this primary function’s name, stored type and repeatable comment locally.")
        button(top, "Undo import", lambda: modify(True))

        def open_batch():
            from ida_plugin.lumina_batch_dialog import show_batch
            choices.clear()
            render()
            status.setText("Refresh candidates after bulk edits.")
            show_batch(controller, identity)

        button(top, "Bulk metadata…", open_batch)
        choices = QtWidgets.QComboBox()
        layout.addWidget(choices)
        preview = QtWidgets.QPlainTextEdit()
        preview.setReadOnly(True)
        preview.setMaximumHeight(140)
        layout.addWidget(preview)
        actions = controls()
        for label, decision in (("Accept", "accepted"), ("Reject", "rejected"), ("Reset", "pending")):
            button(actions, label, lambda d=decision: query("review", d))
        fields = QtWidgets.QComboBox()
        fields.addItems(["name", "type", "comment"])
        actions.addWidget(fields)
        apply = button(actions, "Import selected field", lambda: modify(False))
        status = QtWidgets.QLabel()
        status.setTextFormat(getattr(QtCore.Qt, "TextFormat", QtCore.Qt).PlainText)
        status.setWordWrap(True)
        layout.addWidget(status)
        responses = SimpleQueue()
        timer = QtCore.QTimer(panel)
        local = {}
        loaded_key = None
        loaded_code = None

        def identity():
            import ida_nalt
            if controller.database is not db or db is None:
                raise ValueError("Reopen this match.")
            digest = db.files()[0].hash.lower()
            if not digest or digest not in ((ida_nalt.retrieve_input_file_sha256() or b"").hex(),
                                            (ida_nalt.retrieve_input_file_md5() or b"").hex()):
                raise ValueError("Open the original primary IDB.")
            from ida_plugin.lumina_fresh import live_code
            if loaded_code and live_code(address) != loaded_code:
                raise ValueError("Function bytes changed. Reopen this match.")
            key = _native_key(address)
            if loaded_key and loaded_key != key:
                raise ValueError("Function changed. Reopen this match.")
            return key

        def render():
            candidate = choices.currentData()
            choices.setVisible(bool(candidate))
            preview.setVisible(bool(candidate))
            for i in range(actions.count()):
                actions.itemAt(i).widget().setVisible(bool(candidate))
            if not candidate:
                return
            field = fields.currentText()
            value = candidate["fields"].get(field)
            apply.setEnabled(bool(value and value != local[field] and candidate["review"] == "accepted"))
            preview.setPlainText(
                f'{candidate["source"]} · {candidate["binary"]} @ {candidate["address"]}\n'
                f'Evidence · {", ".join(candidate["evidence"])}\n'
                f'Lineage · {" · ".join(candidate["lineage"]) or "Unknown"}\n'
                f'Current {field} · {local[field] or "—"}\nProposed {field} · {value or "—"}')

        def modify(undo):
            try:
                key = identity()
                selection = None
                if not undo:
                    item = choices.currentData()
                    if item["review"] != "accepted":
                        raise ValueError("Accept this candidate first.")
                    field = fields.currentText()
                    selection = field, local[field], item["fields"][field]
                changed = lumina_review.review(address, key, selection)
                local.update(lumina_review.read(address))
                render()
                status.setText(("Restored " if undo else "Imported ") + changed)
            except Exception as exc:
                status.setText(str(exc))

        def poll():
            if responses.empty():
                return
            timer.stop()
            panel.setEnabled(True)
            result, selected, snapshot = responses.get()
            try:
                candidates = _refresh_preview(local, snapshot, result)
            except Exception as exc:
                status.setText(str(exc))
                return
            choices.clear()
            for i, c in enumerate(candidates):
                label = c["fields"].get("name") or c["address"]
                score = "unavailable" if c["confidence"] is None else f'{c["confidence"]:.1%}'
                choices.addItem(f'{label} · {c["source"]} · source confidence {score} · {c["review"]}', c)
                if c["id"] == selected:
                    choices.setCurrentIndex(i)
            render()
            status.setText(f'{choices.count()} candidates' + (" · Ambiguous" if result["ambiguous"] else ""))

        def query(action, decision=None):
            nonlocal loaded_key, loaded_code
            try:
                from bindiff.lumina import context, exchange
                from ida_plugin.paired_graph import load_graph
                from ida_plugin.lumina_fresh import live_code
                loaded_key = identity()
                loaded_code = live_code(address)
                snapshot = lumina_review.read(address)
                graph = None
                path = controller.resolve_binexports()[0]
                if path:
                    try:
                        graph = load_graph(path, address, db.files()[0].hash)
                    except (OSError, ValueError):
                        pass
                body = dict(context(db, match_id, loaded_key, graph), action=action)
                body["code"] = loaded_code
                if action == "publish":
                    body.update(source="IDA", fields=dict(snapshot))
                elif action == "review":
                    body.update(candidate=choices.currentData()["id"], decision=decision)
            except Exception as exc:
                status.setText(str(exc))
                return
            status.setText("Contacting the local library…")
            panel.setEnabled(False)

            def fetch():
                try:
                    result = exchange(body)
                except Exception as exc:
                    result = exc
                responses.put((result, body.get("candidate"), snapshot))

            Thread(target=fetch, daemon=True).start()
            timer.start(50)

        timer.timeout.connect(poll)
        fields.currentIndexChanged.connect(render)
        choices.currentIndexChanged.connect(render)
        render()
        return panel

    def _evidence_panel(database, match_id, ambiguity):
        # Legacy files lack a functionid index. Never scan on selection.
        panel = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        toggle = QtWidgets.QPushButton("Match evidence and review history")
        toggle.setCheckable(True)
        layout.addWidget(toggle)
        body = QtWidgets.QLabel()
        body.setWordWrap(True)
        body.setTextFormat(getattr(QtCore.Qt, "TextFormat", QtCore.Qt).PlainText)
        body.hide()
        layout.addWidget(body)

        def expand(opened):
            if opened and not body.text():
                evidence = database.match_evidence(match_id)
                lines = []
                if ambiguity:
                    lines.append(f"Assignment route · {ambiguity[0]}")
                lines.extend(f"Review · {reason}" for reason in evidence["review"])
                lines.extend(decision_lines(evidence))
                lines.extend(f"{count} × {name}" for name, count in evidence["blocks"])
                body.setText("\n".join(lines))
            body.setVisible(opened)

        toggle.toggled.connect(expand)
        return panel

    class InspectorForm(ida_kernwin.PluginForm):
        """Everything true of exactly one pair, engine vocabulary included.

        A second dock tab, closable and forgettable, re-openable from the
        table's own context menu. It is what lets the table drop to seven
        columns: detail has somewhere to live.
        """

        def __init__(self, session: DiffSession,
                     handlers: Dict[str, Callable]) -> None:
            super().__init__()
            self._session = session
            self._handlers = handlers
            self._threshold = DEFAULT_PORT_MIN_SIMILARITY
            self._current: Optional[int] = None
            # A widget, so it exists only between OnCreate and OnClose;
            # every entry point checks it rather than assuming a live form.
            self.parent = None
            self._subscriptions: List[tuple] = []

        # -- lifecycle -------------------------------------------------------

        def OnCreate(self, form) -> None:
            self.parent = self.FormToPyQtWidget(form)
            outer = QtWidgets.QVBoxLayout(self.parent)
            outer.setContentsMargins(0, 0, 0, 0)
            scroll = QtWidgets.QScrollArea()
            scroll.setWidgetResizable(True)
            self._body = QtWidgets.QWidget()
            self._layout = QtWidgets.QVBoxLayout(self._body)
            scroll.setWidget(self._body)
            outer.addWidget(scroll)
            self._subscribe()
            one = self._session.selected_ids
            self._render(one[0] if len(one) == 1 else None)

        def _subscribe(self) -> None:
            pairs = (
                (self._session.selection_changed, self._render),
                # An edit or a port does not change which match is shown, it
                # changes what is true of it -- the state, the name that
                # would be written, whether there is anything left to port.
                (self._session.matches_changed,
                 lambda _ids: self._render(self._current)),
                (self._session.ported, lambda _l: self._render(self._current)),
                (self._session.result_closed, lambda: self._render(None)),
            )
            for signal, handler in pairs:
                signal.connect(handler)
                self._subscriptions.append((signal, handler))

        def OnClose(self, form) -> None:
            # Disconnected, not left connected and guarded: a session that
            # outlives the tab would otherwise keep calling into widgets Qt
            # has already deleted, and hold this form alive for the session.
            for signal, handler in self._subscriptions:
                signal.disconnect(handler)
            self._subscriptions.clear()
            self.parent = None

        def Show(self):
            return ida_kernwin.PluginForm.Show(
                self, "Match inspector",
                options=(ida_kernwin.PluginForm.WOPN_PERSIST
                         | ida_kernwin.PluginForm.WCLS_SAVE
                         | ida_kernwin.PluginForm.WOPN_RESTORE
                         | ida_kernwin.PluginForm.WOPN_TAB),
            )

        # -- entry points ----------------------------------------------------

        def set_threshold(self, threshold: float) -> None:
            """The workbench's floor, so the "below the threshold" line here
            says the same number the footer does."""
            self._threshold = threshold
            self._render(self._current)

        # -- rendering -------------------------------------------------------

        @staticmethod
        def _tint(label, colour) -> None:
            """One label's text colour, through the palette.

            Not a stylesheet: a stylesheet colour is fixed at the moment it
            is written and survives a theme change, so the one thing it is
            used for here -- saying how much to trust a match -- would go
            unreadable the first time IDA switches to dark.
            """
            palette = label.palette()
            palette.setColor(_window_text_role(), colour)
            label.setPalette(palette)

        def _clear(self) -> None:
            while self._layout.count():
                item = self._layout.takeAt(0)
                widget = item.widget()
                if widget is not None:
                    widget.deleteLater()

        def _heading(self, text: str, colour=None):
            label = QtWidgets.QLabel(text)
            font = label.font()
            font.setBold(True)
            label.setFont(font)
            if colour is not None:
                self._tint(label, colour)
            return label

        def _token(self, text: str, colour=None):
            """The engine's own word for a value, beside the value.

            Monospace because it is a literal -- what the config file, the
            SQLite column and the log all call this thing -- and dim because
            it is the second reading, not the first.
            """
            label = QtWidgets.QLabel(text)
            font = label.font()
            family = _fixed_font_family()
            if family:
                font.setFamily(family)
            font.setPointSizeF(max(font.pointSizeF() - 1.0, 1.0))
            label.setFont(font)
            if colour is not None:
                self._tint(label, colour)
            return label

        def _render(self, match_id) -> None:
            # Called from four signals and from set_threshold, any of which
            # can arrive while the tab is closed.
            if self.parent is None:
                return
            self._current = match_id
            self._clear()
            row = self._session.row(match_id) if match_id is not None else None
            if row is None:
                # Also the path for an id the session no longer knows: an
                # unmatched pair is gone from rows() while the selection is
                # still remembered.
                self._layout.addWidget(QtWidgets.QLabel(NOTHING_SELECTED))
                self._layout.addStretch(1)
                return
            view = build_inspection(row, self._session.meta,
                                    threshold=self._threshold)
            tints = tints_for(self.parent)

            title = QtWidgets.QLabel(view.title)
            font = title.font()
            font.setBold(True)
            font.setPointSizeF(font.pointSizeF() * 1.3)
            title.setFont(font)
            title.setWordWrap(True)
            self._layout.addWidget(title)
            self._layout.addWidget(QtWidgets.QLabel(view.subtitle))

            self._layout.addWidget(self._buttons(view, match_id))
            # An unknown verdict is a reason to look, not a reason to trust:
            # tints_for has no entry for it, so it reads as "check".
            tint = tints.get(view.trust, tints["check"])
            self._layout.addWidget(
                self._heading(f"Trust · {view.trust}", tint))
            explanation = QtWidgets.QLabel(view.trust_explanation)
            explanation.setWordWrap(True)
            self._layout.addWidget(explanation)

            self._layout.addWidget(self._measures(view, tints))
            caveat = QtWidgets.QLabel(view.coverage_caveat)
            caveat.setWordWrap(True)
            self._layout.addWidget(caveat)
            self._layout.addWidget(_evidence_panel(
                self._session.controller.database, match_id, row.ambiguity))
            self._layout.addWidget(_lumina_panel(self._session.controller, match_id, row.address_primary))

            self._layout.addWidget(
                self._heading(f"Changed · {_changed_letters(view.changed)}"))
            self._layout.addWidget(self._changed(view, tints))

            self._layout.addWidget(self._heading("Would port"))
            for line in view.would_port:
                label = QtWidgets.QLabel(line)
                label.setWordWrap(True)
                self._layout.addWidget(label)

            self._layout.addWidget(
                self._token(f"Engine: {view.engine_algorithm}", tints["dim"]))
            self._layout.addStretch(1)

        def _buttons(self, view, match_id):
            """The four things there are to do to one pair.

            Port is the only one that writes, and it writes with both floors
            off on purpose: a row somebody opened and read is the judgement
            the floors stand in for, so applying them again here would refuse
            exactly the match the reader just decided about. Said with a
            keyword rather than by passing a threshold the handler has to
            read intent into -- the footer's slider reaches 0.00 too, and
            there it means the threshold and nothing else.
            """
            box = QtWidgets.QWidget()
            row = QtWidgets.QHBoxLayout(box)
            row.setContentsMargins(0, 0, 0, 0)

            port = QtWidgets.QPushButton(view.port_label)
            port.setEnabled(view.port_label != "Nothing to port"
                            and self._session.can(actions.PORT))
            port.setToolTip("Writes this pair, whatever the threshold says.")
            port.clicked.connect(
                lambda _c=False: self._handlers["port"](0.0, [match_id],
                                                        ignore_floors=True,
                                                        names_only=view.names_only))
            row.addWidget(port)

            for label, action, key in (
                    ("Verify", actions.VERIFY, "verify"),
                    ("Unmatch", actions.UNMATCH, "unmatch"),
                    ("Graphs", actions.GRAPHS, "graphs")):
                button = QtWidgets.QPushButton(label)
                button.setEnabled(self._session.can(action))
                button.clicked.connect(
                    lambda _c=False, name=key: self._handlers[name]())
                row.addWidget(button)
            row.addStretch(1)
            return box

        def _measures(self, view, tints):
            """Label, value and engine token, in that order, for every
            number the result carries about this pair."""
            box = QtWidgets.QWidget()
            form = QtWidgets.QFormLayout(box)
            form.setContentsMargins(0, 0, 0, 0)
            for measure in view.measures:
                field = QtWidgets.QWidget()
                line = QtWidgets.QHBoxLayout(field)
                line.setContentsMargins(0, 0, 0, 0)
                line.addWidget(QtWidgets.QLabel(measure.value))
                line.addWidget(self._token(measure.token, tints["dim"]))
                line.addStretch(1)
                form.addRow(QtWidgets.QLabel(measure.label), field)
            return box

        def _changed(self, view, tints):
            """Every change letter, set or not.

            The unset ones are drawn dim rather than left out: the letters
            are a fixed alphabet, and a reader who cannot see the ones that
            did not fire has no way to tell an unchanged pair from a letter
            this build does not know about.
            """
            box = QtWidgets.QWidget()
            grid = QtWidgets.QGridLayout(box)
            grid.setContentsMargins(0, 0, 0, 0)
            for index, (letter, name, differs) in enumerate(view.changed):
                value = QtWidgets.QLabel("differs" if differs else "unchanged")
                token = self._token(letter, None if differs else tints["dim"])
                expansion = QtWidgets.QLabel(name)
                if not differs:
                    self._tint(expansion, tints["dim"])
                    self._tint(value, tints["dim"])
                grid.addWidget(token, index, 0)
                grid.addWidget(expansion, index, 1)
                grid.addWidget(value, index, 2)
            grid.setColumnStretch(2, 1)
            return box
