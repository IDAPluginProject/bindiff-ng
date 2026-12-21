"""Paired BinExport CFGs. Keep the model usable without importing IDA or Qt."""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from threading import Lock

from bindiff.binexport import _load_pb2, read_binexport_bytes


@dataclass(frozen=True)
class Line:
    address: int
    mnemonic: str
    operands: tuple | None
    display: str = ""
    expression_keys: tuple = ()
    raw_bytes: bytes = b""

    @property
    def text(self):
        return self.mnemonic + " " + (self.display or ", ".join(self.operands or ()))


def changed_addresses(left, right, matches):
    def index(blocks):
        return {line.address: line for lines in blocks.values() for line in lines}

    a, b = index(left), index(right)
    changed_a, changed_b = set(), set()
    for i, j in matches:
        x, y = a.get(i), b.get(j)
        if (x and y and x.mnemonic == y.mnemonic and x.operands and y.operands
                and (x.expression_keys or x.operands) != (y.expression_keys or y.operands)):
            changed_a.add(i)
            changed_b.add(j)
    return changed_a, changed_b


def _indices(block):
    for span in block.instruction_index:
        end = span.end_index if span.HasField("end_index") else span.begin_index + 1
        yield from range(span.begin_index, end)


def _address(instructions, index, known):
    """Resolve an implicit address from the nearest explicit or computed one."""
    start = index
    while start > 0 and start not in known and not instructions[start].HasField("address"):
        start -= 1
    if start not in known:
        known[start] = instructions[start].address
    for i in range(start, index):
        known[i + 1] = known[i] + len(instructions[i].raw_bytes)
    return known[index]


_index_lock = Lock()


@lru_cache(maxsize=2)
def _index(path, identity):
    """Keep the current pair warm, invalidate when an export is rewritten."""
    proto = _load_pb2().BinExport2()
    proto.ParseFromString(read_binexport_bytes(path))
    # Most entry instructions have an explicit address. Avoid expanding every
    # instruction in unrelated functions just to index graph entries.
    addresses = {}
    instructions = proto.instruction
    graphs = {}
    for graph in proto.flow_graph:
        entry = proto.basic_block[graph.entry_basic_block_index]
        first = next(_indices(entry), None)
        if first is not None:
            graphs[_address(instructions, first, addresses)] = graph
    return proto, graphs


def _render_operand(proto, ids):
    """Render the parent-linked prefix tree without treating IDs as offsets."""
    expr = proto.Expression
    children = {}
    roots = []
    for eid in reversed(ids):
        node = proto.expression[eid]
        parts = list(reversed(children.pop(eid, [])))
        if node.type == expr.SIZE_PREFIX:
            width = {"b1": "byte", "b2": "word", "b4": "dword",
                     "b8": "qword", "b16": "xmmword"}.get(node.symbol, node.symbol)
            value = " ".join(parts)
            if "[" in value:
                value = width + " " + value
        elif node.type == expr.DEREFERENCE:
            value = "[" + " ".join(parts) + "]"
        elif node.type == expr.OPERATOR and len(parts) > 1:
            value = (" " + node.symbol + " ").join(parts)
            if node.symbol in ("+", "-") and node.HasField("parent_index"):
                if proto.expression[node.parent_index].type == expr.OPERATOR:
                    value = "(" + value + ")"
        elif node.type == expr.IMMEDIATE_INT:
            value = node.symbol or hex(node.immediate)
        else:
            value = " ".join([node.symbol] + parts)
        if node.HasField("parent_index"):
            children.setdefault(node.parent_index, []).append(value)
        else:
            roots.append(value)
    return " ".join(reversed(roots))


def _line(proto, instruction, address):
    expr = proto.Expression
    operands = []
    keys = []
    comparable = not instruction.call_target
    for index in instruction.operand_index:
        if not 0 <= index < len(proto.operand):
            raise ValueError("Missing exported operand")
        ids = proto.operand[index].expression_index
        memory = register = False
        ancestors = []
        key = []
        if not ids:
            comparable = False
        for pos, eid in enumerate(ids):
            if not 0 <= eid < len(proto.expression):
                raise ValueError("Missing exported operand expression")
            node = proto.expression[eid]
            if node.HasField("parent_index") != bool(pos):
                raise ValueError("Malformed operand root")
            if pos:
                while ancestors and ids[ancestors[-1]] != node.parent_index:
                    ancestors.pop()
                if not ancestors:
                    raise ValueError("Malformed operand parent")
            key.append((ancestors[-1] if pos else None, node.type,
                        node.immediate if node.type == expr.IMMEDIATE_INT else node.symbol))
            ancestors.append(pos)
            if node.is_relocation:
                comparable = False
            if node.type == expr.DEREFERENCE:
                memory = True
            elif node.type == expr.IMMEDIATE_INT:
                if node.symbol:
                    comparable = False
            elif node.type == expr.REGISTER:
                register = True
                if node.symbol.lower() in ("rip", "eip", "pc"):
                    comparable = False
        if not register and (memory or len(instruction.operand_index) == 1):
            comparable = False
        keys.append(tuple(key))
        operands.append(_render_operand(proto, ids))
    return Line(address, proto.mnemonic[instruction.mnemonic_index].name,
                tuple(operands) if comparable else None, ", ".join(operands), tuple(keys), instruction.raw_bytes)


def load_graph(path, entry, expected_hash=None):
    path = Path(path)
    stat = path.stat()
    identity = (stat.st_dev, stat.st_ino, stat.st_ctime_ns, stat.st_mtime_ns, stat.st_size)
    # Concurrent browser requests can otherwise parse the same large export twice.
    with _index_lock:
        proto, graphs = _index(path, identity)
    if expected_hash is not None:
        actual = proto.meta_information.executable_id.strip().lower()
        if not actual or actual != expected_hash.strip().lower():
            raise ValueError(f"{path.name} does not verify against the saved input")
    if entry not in graphs:
        raise ValueError(f"No exported flow graph for 0x{entry:X}")
    graph = graphs[entry]
    blocks, starts, addresses = {}, {}, {}
    instructions = proto.instruction
    for index in graph.basic_block_index:
        lines = [_line(proto, instructions[i], _address(instructions, i, addresses))
                 for i in _indices(proto.basic_block[index])]
        if lines:
            starts[index] = lines[0].address
            blocks[lines[0].address] = lines
    edges = [(starts[e.source_basic_block_index], starts[e.target_basic_block_index])
             for e in graph.edge if e.source_basic_block_index in starts
             and e.target_basic_block_index in starts]
    return blocks, edges


def show_pair(row, database, paths, qt, jump):
    """Two columns in one scene, keeping paired nodes horizontally aligned."""
    C, G, W = qt.QtCore, qt.QtGui, qt.QtWidgets
    primary, secondary = database.files()
    left, left_edges = load_graph(paths[0], row.address_primary, primary.hash or "")
    right, right_edges = load_graph(paths[1], row.address_secondary, secondary.hash or "")
    pairs = dict(database.basic_block_matches(row.match_id))
    matches = database.instruction_matches(row.match_id)
    changed = changed_addresses(left, right, matches)
    aligned = ({a for a, _ in matches}, {b for _, b in matches})
    if any(a not in left or b not in right for a, b in pairs.items()):
        raise ValueError("Block matches do not agree with the exports")
    for side, blocks in enumerate((left, right)):
        if not aligned[side].issubset({i.address for lines in blocks.values() for i in lines}):
            raise ValueError("Instruction matches do not agree with the exports")
    rows = [(a, pairs.get(a)) for a in left]
    paired = {b for _, b in rows}
    rows.extend((None, b) for b in right if b not in paired)

    dialog = W.QDialog()
    dialog.setWindowTitle(f"BinDiff — {row.name_primary} ↔ {row.name_secondary}")
    dialog.resize(1160, 780)
    layout = W.QVBoxLayout(dialog)
    tools = W.QHBoxLayout()
    layout.addLayout(tools)
    tools.addWidget(W.QLabel("Primary  /  Secondary     •  Amber: changed operand or unpaired instruction"
                             "     •  Red: unpaired block"), 1)
    font_button = W.QPushButton("Font…")
    tools.addWidget(font_button)
    scene = W.QGraphicsScene(dialog)
    view = W.QGraphicsView(scene)
    layout.addWidget(view)
    view.setDragMode(getattr(W.QGraphicsView, "DragMode", W.QGraphicsView).ScrollHandDrag)
    settings = C.QSettings("BinDiff-NG", "Graphs")
    font = G.QFontDatabase.systemFont(
        getattr(G.QFontDatabase, "SystemFont", G.QFontDatabase).FixedFont)
    font.setStyleHint(getattr(G.QFont, "StyleHint", G.QFont).Monospace)
    font.setFixedPitch(True)
    saved = settings.value("font")
    if saved:
        font.fromString(saved)

    class Node(W.QGraphicsRectItem):
        def mouseDoubleClickEvent(self, event):
            if self.data(0) is not None:
                jump(self.data(0))
            event.accept()

    def draw():
        scene.clear()
        metrics = G.QFontMetricsF(font)
        height = metrics.height() + 4
        width = max(400, max(metrics.horizontalAdvance(line.text)
                             for blocks in (left, right)
                             for lines in blocks.values() for line in lines) + 30)
        coords = [{}, {}]
        y = 0
        for a, b in rows:
            row_height = 0
            for side, (key, blocks) in enumerate(((a, left), (b, right))):
                if key not in blocks:
                    continue
                lines = blocks[key]
                marked = changed[side]
                if a not in left or b not in right:
                    color = "#ff9389"
                elif any(i.address in marked or i.address not in aligned[side]
                         for i in lines):
                    color = "#ffcd68"
                else:
                    color = "#80d5b2"
                h = (len(lines) + 1) * height + 16
                row_height = max(row_height, h)
                node = Node(0, 0, width, h)
                node.setPos(side * (width + 22), y)
                node.setBrush(G.QBrush(G.QColor("#18222f")))
                node.setPen(G.QPen(G.QColor(color), 2))
                if side == 0:
                    node.setData(0, key)
                scene.addItem(node)
                coords[side][key] = y + h / 2
                title = ("Primary" if side == 0 else "Secondary") + f"  0x{key:X}"
                for n, line in enumerate([None] + lines):
                    text = W.QGraphicsSimpleTextItem(title if not line else line.text, node)
                    text.setFont(font)
                    text.setPos(12, 8 + n * height)
                    ink = (color if not line or line.address in marked
                           or line.address not in aligned[side] else "#f3f5fa")
                    text.setBrush(G.QBrush(G.QColor(ink)))
                    text.setAcceptedMouseButtons(getattr(C.Qt, "MouseButton", C.Qt).NoButton)
            y += row_height + 26

        for side, edges in enumerate((left_edges, right_edges)):
            x = 0 if side == 0 else width * 2 + 22
            direction = -1 if side == 0 else 1
            pen = G.QPen(dialog.palette().text().color(), 1.5)
            for i, (source, target) in enumerate(edges):
                start, finish = coords[side][source] - 6, coords[side][target] + 6
                lane = x + direction * (20 + 8 * (i % 8))
                path = G.QPainterPath(C.QPointF(x, start))
                path.lineTo(lane, start)
                path.lineTo(lane, finish)
                path.lineTo(x, finish)
                for offset in (-4, 4):
                    path.moveTo(x, finish)
                    path.lineTo(x + direction * 7, finish + offset)
                scene.addPath(path, pen)
        scene.setSceneRect(scene.itemsBoundingRect().adjusted(-10, -10, 10, 10))
        view.centerOn(width, 0)

    def choose_font():
        selected, ok = W.QFontDialog.getFont(font, dialog)
        if ok:
            font.fromString(selected.toString())
            settings.setValue("font", font.toString())
            draw()

    font_button.clicked.connect(choose_font)
    draw()
    dialog.show()
    return dialog
