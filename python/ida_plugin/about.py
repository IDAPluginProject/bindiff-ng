"""Version information and project credits for the IDA workbench."""

import platform
from pathlib import Path

REPO = "https://github.com/mahmoudimus/bindiff-ng"


def version_text(plugin, package, ida, qt):
    """Keep copied diagnostics limited to versions and platform details."""
    return "\n".join((
        f"BinDiff-NG {plugin}",
        f"Python package {package}",
        f"IDA {ida}",
        f"Python {platform.python_version()}",
        f"Qt {qt}",
        f"{platform.system()} {platform.machine()}",
    ))


def build_dialog(qt, parent, plugin, package, ida):
    w, g, c = qt.QtWidgets, qt.QtGui, qt.QtCore
    dialog = w.QDialog(parent)
    dialog.setWindowTitle("About BinDiff-NG")
    dialog.setMinimumWidth(480)
    layout = w.QVBoxLayout(dialog)
    layout.setContentsMargins(22, 18, 22, 14)
    layout.setSpacing(14)

    def link(text, url):
        label = w.QLabel(f'<a href="{url}">{text}</a>')
        label.setOpenExternalLinks(True)
        label.setToolTip(url)
        return label

    header = w.QHBoxLayout()
    header.setSpacing(20)
    # The project's existing icon from packaging/dmg/bindiff-appicon-macos.icns.
    logo = w.QLabel()
    logo.setObjectName("logo")
    icon = g.QPixmap(str(Path(__file__).with_name("bindiff.png")))
    if not icon.isNull():
        scale = dialog.devicePixelRatioF()
        mode = getattr(c.Qt, "TransformationMode", c.Qt)
        icon = icon.scaledToWidth(round(96 * scale), mode.SmoothTransformation)
        icon.setDevicePixelRatio(scale)
        logo.setPixmap(icon)
        header.addWidget(logo)
    details = w.QGridLayout()
    details.setHorizontalSpacing(16)
    details.setVerticalSpacing(6)
    title = w.QLabel(f"<big><b>BinDiff-NG</b></big> &nbsp; v{plugin}")
    title.setTextInteractionFlags(
        getattr(c.Qt, "TextInteractionFlag", c.Qt).TextSelectableByMouse)
    details.addWidget(title, 0, 0, 1, 2)
    for row, (label, text, url) in enumerate((
        ("Maintainer", "Mahmoud Abdelkader", "https://github.com/mahmoudimus"),
        ("Website", "mahmoudimus.com", "https://mahmoudimus.com"),
        ("Source", "mahmoudimus/bindiff-ng", REPO),
    ), 1):
        details.addWidget(w.QLabel(label), row, 0)
        details.addWidget(link(text, url), row, 1)
    details.setColumnStretch(1, 1)
    header.addLayout(details, 1)
    layout.addLayout(header)
    links = w.QHBoxLayout()
    for label, path in (("Documentation", "#readme"), ("Releases", "/releases"),
                        ("Report an issue", "/issues"), ("Apache 2.0", "/blob/HEAD/LICENSE")):
        links.addWidget(link(label, REPO + path))
    layout.addLayout(links)

    versions = version_text(plugin, package, ida, c.qVersion())
    summary = w.QLabel(f"IDA {ida}    ·    Python {platform.python_version()}    ·    Qt {c.qVersion()}")
    summary.setToolTip(versions)
    layout.addWidget(summary)
    if package != plugin:
        layout.addWidget(w.QLabel(f"Installed Python package {package} differs from plugin {plugin}."))

    panel = w.QWidget()
    credits = w.QGridLayout(panel)
    credits.setContentsMargins(0, 0, 0, 0)
    credits.setHorizontalSpacing(16)
    credits.setVerticalSpacing(6)
    for row, (name, project, contribution) in enumerate((
        ("Google / zynamics", "google/bindiff", "Original BinDiff engine and interface"),
        ("BinExport", "google/binexport", "Disassembly export and file format"),
        ("oriori1703", "oriori1703/bindiff", "Callee matching and AArch64 normalization"),
        ("Vector 35", "Vector35/google_bindiff", "Graph matching optimizations"),
        ("Contributors", "mahmoudimus/bindiff-ng/graphs/contributors",
         "Development, testing and fixes"),
    )):
        credits.addWidget(link(name, "https://github.com/" + project), row, 0)
        credits.addWidget(w.QLabel(contribution), row, 1)
    layout.addWidget(panel)
    panel.hide()

    buttons = w.QHBoxLayout()
    toggle = w.QPushButton("Credits")
    toggle.setObjectName("credits")
    toggle.setCheckable(True)

    def expand(checked):
        panel.setVisible(checked)
        dialog.adjustSize()

    toggle.toggled.connect(expand)
    buttons.addWidget(toggle)
    copy = w.QPushButton("Copy versions")
    copy.setToolTip(versions)

    def copy_versions():
        w.QApplication.clipboard().setText(versions)
        copy.setText("Copied")

    copy.clicked.connect(copy_versions)
    buttons.addWidget(copy)
    buttons.addStretch(1)
    close = w.QPushButton("OK")
    close.setDefault(True)
    close.clicked.connect(dialog.accept)
    buttons.addWidget(close)
    layout.addLayout(buttons)
    return dialog


def show_about(parent, plugin_version):
    import bindiff
    import ida_kernwin
    from bindiff import qt_shim

    dialog = build_dialog(qt_shim, parent, plugin_version,
                          getattr(bindiff, "__version__", "unknown"),
                          ida_kernwin.get_kernel_version())
    qt_shim.exec_widget(dialog)
