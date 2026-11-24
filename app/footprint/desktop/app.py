"""Aplicação de janela (Qt). Usa o motor diretamente, sem servidor web nem browser."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
from dataclasses import asdict
from datetime import date
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QEvent, QLockFile, QObject, QSize, Qt, QTime, QTimer, QUrl, Signal
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtGui import QAction, QColor, QDesktopServices, QFont, QFontMetrics, QIcon, QPainter, QPalette, QPixmap
from PySide6.QtWidgets import (QAbstractItemView, QAbstractSpinBox, QApplication, QCheckBox, QComboBox, QDateEdit, QDialog,
                               QDialogButtonBox, QFileDialog, QFormLayout, QFrame, QGridLayout, QGroupBox, QHBoxLayout,
                               QHeaderView, QInputDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow,
                               QMenu, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea, QSizePolicy, QSpinBox, QStackedWidget,
                               QStyle, QSystemTrayIcon, QTableWidget, QTableWidgetItem, QTabWidget, QTextBrowser,
                               QTimeEdit, QVBoxLayout, QWidget)

from .. import __version__, storage
from ..config import DATA_DIR, MODULES, PortScanOptions, REPORT_SECTIONS
from .. import cmdlog
from ..engine import vuln_intel
from ..engine.email_analysis import analyze_email
from ..engine.port_scan import PORT_PRESETS, RAJADA_WARNING, RISKY_PORTS, TIMING_LABELS, capabilities as port_scan_capabilities, preview_command
from ..engine.scan import _collect_target_ips
from ..pipeline import all_flows, config_for, jobs
from ..reports import builder
from ..reports.mailer import MailError, send_report
from ..scheduler.scheduler import describe, run_schedule, scheduler, validate

SEV = {"alta": "Alta", "media": "Média", "baixa": "Baixa"}
SEV_COLORS = {"alta": "#d92d20", "media": "#dc6803", "baixa": "#2e9148"}
DAYS = ["Seg", "Ter", "Qua", "Qui", "Sex", "Sáb", "Dom"]
KINDS = [("weekly", "Todas as semanas"), ("daily", "Todos os dias"), ("monthly", "Todos os meses"), ("once", "Só uma vez")]
FORMATS = [("pdf", "PDF"), ("html", "HTML"), ("md", "Markdown"), ("json", "JSON")]
AUTH_TEXT = "Confirmo que estes sistemas são da minha organização ou que tenho autorização escrita para os analisar."


ASSETS = Path(__file__).resolve().parent.parent / "assets"


def logo_pixmap(size: int) -> QPixmap:
    """O logótipo (assets/logo-*.png, gerado por tools/make_icons.py a partir de footprinting.png)."""
    for candidate in (512, 300, 200, 128, 64):
        path = ASSETS / f"logo-{candidate}.png"
        if candidate >= size and path.exists():
            pm = QPixmap(str(path))
            if not pm.isNull():
                return pm.scaled(size, size, Qt.KeepAspectRatio, Qt.SmoothTransformation)
    return QPixmap()


def app_icon() -> QIcon:
    icon = QIcon()
    for size in (16, 24, 32, 48, 64, 128, 256):
        pm = logo_pixmap(size)
        if not pm.isNull():
            icon.addPixmap(pm)
    if not icon.isNull():
        return icon
    pm = QPixmap(64, 64)             # sem imagem: um "F" simples
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    p.setBrush(QColor("#4f46e5"))
    p.setPen(Qt.NoPen)
    p.drawRoundedRect(2, 2, 60, 60, 14, 14)
    p.setPen(QColor("white"))
    f = QFont()
    f.setPixelSize(40)
    f.setBold(True)
    p.setFont(f)
    p.drawText(pm.rect(), Qt.AlignCenter, "F")
    p.end()
    return QIcon(pm)


THEMES = {
    False: {"bg": "#f4f5f9", "card": "#ffffff", "line": "#e4e7ee", "ink": "#111827", "muted": "#6b7280",
            "accent": "#4f46e5", "hover": "#4338ca", "soft": "#eef0ff", "input": "#ffffff", "row": "#f7f8fc",
            "side": "#111827", "side_ink": "#aab2c0", "side_sel": "#1f2a3d", "side_hover": "#18212f"},
    True: {"bg": "#0d1117", "card": "#161b22", "line": "#2a313c", "ink": "#e6edf3", "muted": "#8b949e",
           "accent": "#7c83ff", "hover": "#969cff", "soft": "#1d2242", "input": "#0d1117", "row": "#1b212b",
           "side": "#010409", "side_ink": "#8b949e", "side_sel": "#161b22", "side_hover": "#0d1117"},
}
BADGE_COLORS = {"alta": ("#fee4e2", "#b42318", "#55160c", "#fda29b"), "media": ("#fef0c7", "#b54708", "#4e1d09", "#fec84b"),
                "baixa": ("#d1fadf", "#027a48", "#053321", "#6ce9a6"), "info": ("#e0e7ff", "#3538cd", "#1d2242", "#a4bcfd"),
                "off": ("#eaecf0", "#475467", "#2a313c", "#98a2b3")}
BADGES = {"Alta": "alta", "Média": "media", "Baixa": "baixa", "Concluída": "baixa", "Ativa": "baixa", "Falhou": "alta",
          "A correr…": "info", "Em pausa": "off"}


def _ui_icons(dark: bool) -> tuple[str, str]:
    """Desenha o visto das caixas e a seta das listas; o QSS só aceita imagens em ficheiro."""
    from PySide6.QtCore import QPointF
    from PySide6.QtGui import QPen
    folder = DATA_DIR / "ui"
    folder.mkdir(parents=True, exist_ok=True)
    out = []
    for name, color, points in (("check", "#ffffff", [(7, 16), (13, 22), (25, 9)]),
                                ("chevron", THEMES[dark]["muted"], [(8, 12), (16, 21), (24, 12)])):
        path = folder / f"{name}-{'dark' if dark else 'light'}.png"
        pm = QPixmap(32, 32)
        pm.fill(Qt.transparent)
        painter = QPainter(pm)
        painter.setRenderHint(QPainter.Antialiasing)
        pen = QPen(QColor(color))
        pen.setWidthF(4)
        pen.setCapStyle(Qt.RoundCap)
        pen.setJoinStyle(Qt.RoundJoin)
        painter.setPen(pen)
        painter.drawPolyline([QPointF(x, y) for x, y in points])
        painter.end()
        pm.save(str(path))
        out.append(path.as_posix())
    return out[0], out[1]


def apply_theme(app: QApplication, dark: bool) -> None:
    c = dict(THEMES[dark])
    c["check"], c["chevron"] = _ui_icons(dark)
    app.setStyle("Fusion")
    font = QFont()
    font.setFamilies(["Segoe UI Variable", "Segoe UI", "SF Pro Text", "Inter", "Noto Sans", "Helvetica Neue", "Arial"])
    font.setPointSizeF(10)
    app.setFont(font)
    pal = QPalette()
    for role, key in ((QPalette.Window, "bg"), (QPalette.Base, "input"), (QPalette.AlternateBase, "row"),
                      (QPalette.WindowText, "ink"), (QPalette.Text, "ink"), (QPalette.Button, "card"),
                      (QPalette.ButtonText, "ink"), (QPalette.Highlight, "accent"), (QPalette.ToolTipBase, "card"),
                      (QPalette.ToolTipText, "ink"), (QPalette.PlaceholderText, "muted"), (QPalette.Mid, "line"),
                      (QPalette.Light, "card"), (QPalette.Dark, "line")):
        pal.setColor(role, QColor(c[key]))
    pal.setColor(QPalette.HighlightedText, QColor("#ffffff"))
    for role in (QPalette.WindowText, QPalette.Text, QPalette.ButtonText):
        pal.setColor(QPalette.Disabled, role, QColor(c["muted"]))
    app.setPalette(pal)
    badges = "".join(f"QLabel#badge_{k}{{background:{v[2] if dark else v[0]};color:{v[3] if dark else v[1]};"
                     "border-radius:11px;font-size:12px;font-weight:600}" for k, v in BADGE_COLORS.items())
    app.setStyleSheet(badges + """
QMainWindow, QWidget#content, QScrollArea, QScrollArea > QWidget > QWidget {{ background:{bg}; }}
QLabel {{ background:transparent; color:{ink}; }}
QFrame#sidebar {{ background:{side}; border:0; }}
QLabel#brand {{ color:#ffffff; font-size:16px; font-weight:700; }}
QLabel#brandSub {{ color:{side_ink}; font-size:11px; }}
QPushButton#nav {{ text-align:left; padding:10px 14px; border:0; border-radius:8px; color:{side_ink}; background:transparent; font-size:14px; }}
QPushButton#nav:hover {{ background:{side_hover}; color:#ffffff; }}
QPushButton#nav:checked {{ background:{side_sel}; color:#ffffff; font-weight:600; border-left:3px solid {accent}; }}
QPushButton#navSmall {{ text-align:left; padding:7px 14px; border:0; border-radius:8px; color:{side_ink}; background:transparent; font-size:12.5px; }}
QPushButton#navSmall:hover {{ color:#ffffff; background:{side_hover}; }}
QLabel#pageTitle {{ font-size:24px; font-weight:700; }}
QLabel#pageSub, QLabel#hint {{ color:{muted}; }}
QFrame#card {{ background:{card}; border:1px solid {line}; border-radius:14px; }}
QLabel#cardTitle {{ font-size:15px; font-weight:600; }}
QLabel#statValue {{ font-size:30px; font-weight:700; }}
QLabel#statLabel {{ color:{muted}; font-size:12px; font-weight:600; }}
QPushButton {{ background:{card}; color:{ink}; border:1px solid {line}; border-radius:8px; padding:7px 14px; }}
QPushButton:hover {{ border-color:{accent}; color:{accent}; }}
QPushButton:pressed {{ background:{soft}; }}
QPushButton:disabled {{ color:{muted}; border-color:{line}; }}
QPushButton#primary {{ background:{accent}; color:#ffffff; border:0; font-weight:600; padding:9px 20px; }}
QPushButton#primary:hover {{ background:{hover}; color:#ffffff; }}
QPushButton#danger:hover {{ border-color:#d92d20; color:#d92d20; }}
QPushButton#pill {{ border-radius:14px; min-height:18px; padding:5px 14px; background:{input}; }}
QPushButton#pill:checked {{ background:{accent}; border-color:{accent}; color:#ffffff; font-weight:600; }}
QLineEdit, QPlainTextEdit, QComboBox, QSpinBox, QTimeEdit, QDateEdit {{ background:{input}; color:{ink}; border:1px solid {line};
    border-radius:8px; padding:7px 9px; selection-background-color:{accent}; selection-color:#ffffff; }}
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus, QTimeEdit:focus, QDateEdit:focus {{ border:1px solid {accent}; }}
QComboBox::drop-down, QDateEdit::drop-down {{ border:0; width:30px; }}
QComboBox::down-arrow, QDateEdit::down-arrow {{ image:url({chevron}); width:14px; height:14px; }}
QAbstractSpinBox > QLineEdit {{ border:0; background:transparent; padding:0 4px; }}
QSpinBox::up-button, QSpinBox::down-button, QTimeEdit::up-button, QTimeEdit::down-button {{ width:0; border:0; }}
QComboBox QAbstractItemView {{ background:{card}; color:{ink}; border:1px solid {line}; selection-background-color:{soft}; selection-color:{ink}; outline:0; }}
QCheckBox {{ spacing:9px; color:{ink}; background:transparent; padding:3px 0; }}
QCheckBox::indicator {{ width:16px; height:16px; border:1px solid {muted}; border-radius:5px; background:{input}; }}
QCheckBox::indicator:hover {{ border-color:{accent}; }}
QCheckBox::indicator:checked {{ background:{accent}; border-color:{accent}; image:url({check}); }}
QPushButton::menu-indicator {{ image:none; width:0; }}
QTableWidget {{ background:transparent; border:0; gridline-color:transparent; outline:0; }}
QTableWidget::item {{ padding:6px 8px; border-bottom:1px solid {line}; color:{ink}; }}
QTableWidget::item:selected {{ background:{soft}; color:{ink}; }}
QHeaderView {{ background:transparent; }}
QHeaderView::section {{ background:transparent; color:{muted}; border:0; border-bottom:1px solid {line}; padding:8px; font-size:11.5px; font-weight:600; }}
QTableCornerButton::section {{ background:transparent; border:0; }}
QListWidget {{ background:transparent; border:0; outline:0; }}
QListWidget::item {{ padding:10px 10px; border-radius:8px; color:{ink}; }}
QListWidget::item:hover {{ background:{row}; }}
QListWidget::item:selected {{ background:{soft}; color:{ink}; }}
QTabWidget::pane {{ border:0; border-top:1px solid {line}; }}
QTabBar::tab {{ background:transparent; color:{muted}; padding:9px 4px; margin-right:22px; border:0; border-bottom:2px solid transparent; }}
QTabBar::tab:selected {{ color:{accent}; border-bottom:2px solid {accent}; font-weight:600; }}
QTextBrowser {{ background:transparent; border:0; }}
QScrollBar:vertical {{ background:transparent; width:10px; margin:2px; }}
QScrollBar::handle:vertical {{ background:{line}; border-radius:4px; min-height:30px; }}
QScrollBar::handle:vertical:hover {{ background:{muted}; }}
QScrollBar:horizontal {{ background:transparent; height:10px; margin:2px; }}
QScrollBar::handle:horizontal {{ background:{line}; border-radius:4px; min-width:30px; }}
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {{ background:transparent; border:0; width:0; height:0; }}
QStatusBar {{ background:{bg}; color:{muted}; border-top:1px solid {line}; }}
QStatusBar QLabel {{ color:{muted}; }}
QToolTip {{ background:{card}; color:{ink}; border:1px solid {line}; padding:4px; }}
QMessageBox, QInputDialog, QDialog {{ background:{card}; }}
QMenu {{ background:{card}; color:{ink}; border:1px solid {line}; padding:4px; }}
QMenu::item {{ padding:6px 18px; border-radius:6px; }}
QMenu::item:selected {{ background:{soft}; }}
""".format(**c))


def report_css(dark: bool) -> str:
    c = THEMES[dark]
    return (f"body{{color:{c['ink']};font-size:13px}}h1{{font-size:19px;color:{c['accent']}}}h2{{font-size:15px}}"
            f".muted{{color:{c['muted']}}}table{{border-collapse:collapse;margin:6px 0}}th,td{{border:1px solid {c['line']};padding:5px 8px}}"
            f"th{{background:{c['row']}}}.sev{{color:white}}")


def card(title: str = "") -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setObjectName("card")
    lay = QVBoxLayout(frame)
    lay.setContentsMargins(20, 18, 20, 18)
    lay.setSpacing(10)
    if title:
        lab = QLabel(title)
        lab.setObjectName("cardTitle")
        lay.addWidget(lab)
    return frame, lay


def pill(text: str) -> QPushButton:
    b = QPushButton(text)
    b.setObjectName("pill")
    b.setCheckable(True)
    b.setCursor(Qt.PointingHandCursor)
    return b


def danger(text: str) -> QPushButton:
    b = QPushButton(text)
    b.setObjectName("danger")
    return b


def flatten(widget: QWidget) -> None:
    """Tira as margens ao layout de topo de uma página; quem dá as margens é o contentor."""
    targets = [widget]
    if isinstance(widget, QScrollArea):
        targets = [widget.widget()]
    elif isinstance(widget, QStackedWidget):
        targets = [widget.widget(i) for i in range(widget.count())]
    for t in targets:
        if t is not None and t.layout() is not None:
            t.layout().setContentsMargins(0, 0, 0, 0)
            t.layout().setSpacing(16)


class Pages(QObject):
    """Barra lateral + páginas, com a mesma interface mínima de um QTabWidget."""
    currentChanged = Signal(int)

    def __init__(self, sidebar_layout: QVBoxLayout, stack: QStackedWidget) -> None:
        super().__init__()
        self.sidebar_layout, self.stack = sidebar_layout, stack
        self.buttons: list[QPushButton] = []
        self.titles: list[str] = []

    def addTab(self, widget: QWidget, title: str, subtitle: str = "") -> None:  # noqa: N802
        flatten(widget)
        page = QWidget()
        page.setObjectName("content")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(30, 24, 30, 18)
        lay.setSpacing(4)
        head = QLabel(title)
        head.setObjectName("pageTitle")
        lay.addWidget(head)
        sub = QLabel(subtitle)
        sub.setObjectName("pageSub")
        sub.setWordWrap(True)
        lay.addWidget(sub)
        lay.addSpacing(12)
        lay.addWidget(widget, 1)
        index = self.stack.addWidget(page)
        btn = QPushButton(title)
        btn.setObjectName("nav")
        btn.setCheckable(True)
        btn.setAutoExclusive(True)
        btn.setCursor(Qt.PointingHandCursor)
        btn.clicked.connect(lambda _=False, i=index: self.setCurrentIndex(i))
        self.sidebar_layout.addWidget(btn)
        self.buttons.append(btn)
        self.titles.append(title)

    def setCurrentIndex(self, index: int) -> None:  # noqa: N802
        self.buttons[index].setChecked(True)
        self.stack.setCurrentIndex(index)
        self.currentChanged.emit(index)

    def currentIndex(self) -> int:  # noqa: N802
        return self.stack.currentIndex()

    def tabText(self, index: int) -> str:  # noqa: N802
        return self.titles[index]

    def count(self) -> int:
        return len(self.titles)


class WheelGuard(QObject):
    """A roda do rato nunca altera listas (QComboBox) nem campos numéricos/data/hora (QAbstractSpinBox):
    passa o movimento para a página, que continua a deslizar. Para mudar o valor abre-se a lista ou
    escreve-se/usa-se as setas. Evita alterar opções sem querer ao descer a página."""

    def eventFilter(self, obj: QObject, event: QEvent) -> bool:  # noqa: N802
        if event.type() == QEvent.Wheel and isinstance(obj, (QComboBox, QAbstractSpinBox)):
            if isinstance(obj, QComboBox) and obj.view().isVisible():
                return False                      # lista aberta: a roda percorre as opções, como é normal
            parent = obj.parentWidget()
            while parent is not None and not isinstance(parent, (QScrollArea, QAbstractItemView)):
                parent = parent.parentWidget()
            if parent is not None:
                bar = parent.verticalScrollBar()
                QApplication.sendEvent(bar, event)
            return True                           # o campo não recebe a roda
        return False


class Bridge(QObject):
    """Leva resultados de threads de trabalho de volta à thread da interface."""
    done = Signal(object, object, object)

    def __init__(self) -> None:
        super().__init__()
        self.done.connect(lambda cb, result, error: cb(result, error))

    def run(self, fn: Callable[[], Any], callback: Callable[[Any, Exception | None], None]) -> None:
        def work() -> None:
            try:
                self.done.emit(callback, fn(), None)
            except Exception as exc:
                self.done.emit(callback, None, exc)
        threading.Thread(target=work, daemon=True).start()


def hint(text: str) -> QLabel:
    lab = QLabel(text)
    lab.setObjectName("hint")
    lab.setWordWrap(True)
    return lab


def primary(text: str) -> QPushButton:
    b = QPushButton(text)
    b.setObjectName("primary")
    b.setCursor(Qt.PointingHandCursor)
    return b


def make_table(headers: list[str], stretch: int | list[int] = -1) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels([h.upper() for h in headers])
    t.verticalHeader().setVisible(False)
    t.verticalHeader().setMinimumSectionSize(40)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setSelectionMode(QAbstractItemView.SingleSelection)
    t.setShowGrid(False)
    t.setFocusPolicy(Qt.NoFocus)
    t.setFrameShape(QFrame.NoFrame)
    t.setWordWrap(True)
    t.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
    h = t.horizontalHeader()
    h.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
    h.setHighlightSections(False)
    h.setSectionResizeMode(QHeaderView.ResizeToContents)
    for column in (stretch if isinstance(stretch, list) else [stretch if stretch >= 0 else len(headers) - 1]):
        h.setSectionResizeMode(column, QHeaderView.Stretch)
    return t


def badge(text: str, kind: str) -> tuple[QWidget, int]:
    holder = QWidget()
    lay = QHBoxLayout(holder)
    lay.setContentsMargins(8, 0, 8, 0)
    lab = QLabel(text)
    lab.setObjectName(f"badge_{kind}")
    lab.setAlignment(Qt.AlignCenter)
    f = lab.font()
    f.setPixelSize(12)
    f.setBold(True)
    width = QFontMetrics(f).horizontalAdvance(text) + 24
    lab.setFixedSize(width, 22)
    lay.addWidget(lab, 0, Qt.AlignLeft | Qt.AlignVCenter)
    return holder, width + 22


def fill(table: QTableWidget, rows: list[list[Any]], keys: list[Any] | None = None) -> None:
    table.clearContents()   # remove também as etiquetas antigas
    table.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            text = "" if value is None else str(value)
            kind = BADGES.get(text) if c > 0 or text in ("Alta", "Média", "Baixa") else None
            item = QTableWidgetItem("" if kind else text)
            item.setData(Qt.UserRole + 1, text)
            if keys is not None and c == 0:
                item.setData(Qt.UserRole, keys[r])
            item.setToolTip(text if len(text) > 60 else "")
            table.setItem(r, c, item)
            if kind:
                widget, width = badge(text, kind)
                item.setSizeHint(QSize(width, 40))
                table.setCellWidget(r, c, widget)
    table.resizeRowsToContents()


def vulns_rows(vulns: list[dict[str, Any]]) -> list[list[Any]]:
    """Linhas da tabela de vulnerabilidades (a 1.ª coluna usa as etiquetas de gravidade Alta/Média/Baixa)."""
    label = {"alta": "Alta", "media": "Média", "baixa": "Baixa"}
    return [[label[v["severity"]], f"{v['priority_label'].split(' ')[0]} {v['cve']}", "; ".join(v.get("affected", [])),
             "-" if v.get("cvss") is None else f"{v['cvss']:g}",
             f"{v['epss']['epss']:.1%}" if v.get("epss") else "-", v.get("ease", "?"),
             "Sim" if v.get("kev") else "", "Sim" if v.get("exploit_public") else "", f"{v.get('risk_score', 0):g}", v.get("mitigation", "")]
            for v in vulns]


def cell_text(table: QTableWidget, row: int, column: int) -> str:
    item = table.item(row, column)
    return item.data(Qt.UserRole + 1) if item else ""


def selected_key(table: QTableWidget) -> Any:
    row = table.currentRow()
    return table.item(row, 0).data(Qt.UserRole) if row >= 0 and table.item(row, 0) else None


def scrollable(widget: QWidget) -> QScrollArea:
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QFrame.NoFrame)
    area.setWidget(widget)
    return area


def parse_targets(text: str) -> list[str]:
    return [t for t in text.replace(",", "\n").replace(";", "\n").split() if t.strip()]


def lines_of(widget: QPlainTextEdit) -> list[str]:
    return [l.strip() for l in widget.toPlainText().splitlines() if l.strip()]


class PortScanFieldSet(QWidget):
    """Todas as opções do varrimento de portas (módulo "ports"): usado no editor de fluxos e no diálogo "Analisar IPs".

    As opções de simulação de rede (MAC/IP falsificados, decoys, fragmentação) só têm efeito com o nmap instalado
    e privilégios de administrador/root; sem isso o motor ignora-as e avisa — ver engine/port_scan.py.
    """

    def __init__(self) -> None:
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)

        form = QFormLayout()
        self.mode = QComboBox()
        self.mode.addItem("Conservador — espaçado (recomendado)", "furtivo")
        self.mode.addItem("Rajada — rápido, mais alarmes", "rajada")
        self.mode.setItemData(0, "Sondas espaçadas, uma de cada vez, para não disparar alarmes do IDS/IPS.", Qt.ToolTipRole)
        self.mode.setItemData(1, RAJADA_WARNING, Qt.ToolTipRole)
        form.addRow("Modo:", self.mode)
        self.rajada_warning = QLabel("⚠ " + RAJADA_WARNING)
        self.rajada_warning.setWordWrap(True)
        self.rajada_warning.setStyleSheet(f"color:{SEV_COLORS['alta']}")
        form.addRow(self.rajada_warning)
        self.mode.currentIndexChanged.connect(self._update_visibility)
        self.preset = QComboBox()
        for key, info in PORT_PRESETS.items():
            self.preset.addItem(info["label"], key)
        self.preset.currentIndexChanged.connect(self._update_visibility)
        form.addRow("Portas:", self.preset)
        self.custom_ports = QLineEdit()
        self.custom_ports.setPlaceholderText("22,80,8000-8100")
        self.custom_ports_label = QLabel("Lista personalizada:")
        form.addRow(self.custom_ports_label, self.custom_ports)
        self.protocol = QComboBox()
        self.protocol.addItem("TCP", "tcp")
        self.protocol.addItem("UDP", "udp")
        self.protocol.addItem("Ambos", "ambos")
        form.addRow("Protocolo:", self.protocol)
        self.scan_type = QComboBox()
        for label, key in (("Automático (o nmap escolhe)", "auto"), ("Connect (sem privilégios)", "connect"),
                          ("SYN (precisa de administrador/root)", "syn"), ("UDP", "udp"),
                          ("Só descobrir se responde (ping)", "ping")):
            self.scan_type.addItem(label, key)
        form.addRow("Tipo de varrimento:", self.scan_type)
        self.scripts = QComboBox()
        for label, key in (("Nenhum", "none"), ("Básico", "basico"), ("Seguro ('safe' do nmap)", "seguro"),
                           ("Vulnerabilidades (vulners: CVE e exploits)", "vulners"),
                           ("Vulnerabilidades + básico", "vulners-basico")):
            self.scripts.addItem(label, key)
        form.addRow("Scripts (NSE):", self.scripts)
        lay.addLayout(form)

        self.service_version = QCheckBox("Identificar versão dos serviços")
        self.os_detection = QCheckBox("Identificar o sistema operativo")
        self.os_detection.setToolTip("Tentar identificar o sistema operativo (precisa de administrador/root).")
        lay.addWidget(self.service_version)
        lay.addWidget(self.os_detection)

        adv = QGroupBox("Opções avançadas de tempo e alvos")
        adv.setCheckable(True)
        adv.setChecked(False)
        af = QFormLayout(adv)
        self.timing_override = QComboBox()
        self.timing_override.addItem("Automático pelo modo", "")
        for key, label in TIMING_LABELS.items():
            self.timing_override.addItem(f"{key} — {label}", key)
        af.addRow("Perfil de tempo:", self.timing_override)
        self.scan_delay_ms = QSpinBox(maximum=600000, suffix=" ms")
        af.addRow("Intervalo entre sondas:", self.scan_delay_ms)
        self.max_rate = QSpinBox(maximum=1000000, suffix=" pacotes/s")
        af.addRow("Taxa máxima:", self.max_rate)
        self.host_timeout = QSpinBox(maximum=86400, suffix=" s")
        af.addRow("Desistir de um alvo após:", self.host_timeout)
        self.randomize_hosts = QCheckBox("Misturar a ordem dos alvos")
        self.randomize_ports = QCheckBox("Misturar a ordem das portas")
        af.addRow(self.randomize_hosts)
        af.addRow(self.randomize_ports)
        self.source_port = QSpinBox(maximum=65535)
        af.addRow("Porta de origem:", self.source_port)
        self.max_targets = QSpinBox(minimum=1, maximum=64, value=5)
        af.addRow("Máx. de alvos:", self.max_targets)
        self.exclude_ips = QLineEdit()
        self.exclude_ips.setPlaceholderText("IPs a nunca analisar, separados por vírgula")
        af.addRow("Excluir:", self.exclude_ips)
        lay.addWidget(adv)

        red = QGroupBox("Simulação de rede para red/blue team")
        red.setCheckable(True)
        red.setChecked(False)
        rf = QFormLayout(red)
        rf.addRow(hint("Só funcionam com o nmap e privilégios de administrador/root. O IP de origem falsificado não "
                      "traz resultados reais: serve para gerar tráfego que o vosso IDS/IPS deve detetar."))
        self.spoof_mac_mode = QComboBox()
        self.spoof_mac_mode.addItem("Original", "none")
        self.spoof_mac_mode.addItem("Aleatório", "random")
        self.spoof_mac_mode.addItem("Personalizado…", "custom")
        self.spoof_mac_mode.currentIndexChanged.connect(self._update_visibility)
        rf.addRow("MAC de origem:", self.spoof_mac_mode)
        self.spoof_mac_custom = QLineEdit()
        self.spoof_mac_custom.setPlaceholderText("AA:BB:CC:DD:EE:FF ou nome do fabricante")
        self.spoof_mac_label = QLabel("MAC/fabricante:")
        rf.addRow(self.spoof_mac_label, self.spoof_mac_custom)
        self.decoys = QLineEdit()
        self.decoys.setPlaceholderText("RND:5, 198.51.100.7, ME")
        rf.addRow("Decoys:", self.decoys)
        self.fragment_packets = QCheckBox("Fragmentar pacotes")
        rf.addRow(self.fragment_packets)
        self.mtu = QSpinBox(maximum=9000)
        rf.addRow("MTU personalizado:", self.mtu)
        self.spoof_ip = QLineEdit()
        self.spoof_ip.setPlaceholderText("198.51.100.9")
        rf.addRow("IP de origem falsificado:", self.spoof_ip)
        self.interface = QLineEdit()
        self.interface.setPlaceholderText("eth0")
        rf.addRow("Interface de rede:", self.interface)
        lay.addWidget(red)
        self._fit_to_width()
        self.set_values({})

    def _fit_to_width(self) -> None:
        """As listas (QComboBox) não impõem a largura do texto mais comprido: encolhem com a janela e a lista
        aberta mostra o texto todo; os formulários passam a etiqueta para cima quando falta espaço."""
        for combo in self.findChildren(QComboBox):
            combo.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
            combo.setMinimumContentsLength(14)
            combo.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
            view = combo.view()
            view.setMinimumWidth(max(view.sizeHintForColumn(0) + 40, 200))
            view.setTextElideMode(Qt.ElideNone)
            for i in range(combo.count()):
                if not combo.itemData(i, Qt.ToolTipRole):
                    combo.setItemData(i, combo.itemText(i), Qt.ToolTipRole)
        for form in self.findChildren(QFormLayout):
            form.setRowWrapPolicy(QFormLayout.WrapLongRows)
            form.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)
        for box in self.findChildren(QCheckBox):
            box.setMinimumHeight(box.sizeHint().height())

    def _update_visibility(self) -> None:
        self.rajada_warning.setVisible(self.mode.currentData() == "rajada")
        custom = self.preset.currentData() == "personalizado"
        self.custom_ports.setVisible(custom)
        self.custom_ports_label.setVisible(custom)
        custom_mac = self.spoof_mac_mode.currentData() == "custom"
        self.spoof_mac_custom.setVisible(custom_mac)
        self.spoof_mac_label.setVisible(custom_mac)

    def values(self) -> PortScanOptions:
        mac_mode = self.spoof_mac_mode.currentData()
        spoof_mac = self.spoof_mac_custom.text().strip() or "none" if mac_mode == "custom" else mac_mode
        decoys = [d.strip() for d in self.decoys.text().split(",") if d.strip()]
        exclude = [d.strip() for d in self.exclude_ips.text().split(",") if d.strip()]
        return PortScanOptions(
            mode=self.mode.currentData(), preset=self.preset.currentData(), custom_ports=self.custom_ports.text().strip(),
            protocol=self.protocol.currentData(), scan_type=self.scan_type.currentData(),
            timing_override=self.timing_override.currentData(), scan_delay_ms=self.scan_delay_ms.value(),
            max_rate=self.max_rate.value(), host_timeout=self.host_timeout.value(),
            randomize_hosts=self.randomize_hosts.isChecked(), randomize_ports=self.randomize_ports.isChecked(),
            service_version=self.service_version.isChecked(), os_detection=self.os_detection.isChecked(),
            scripts=self.scripts.currentData(), source_port=self.source_port.value(), spoof_mac=spoof_mac,
            decoys=decoys, fragment_packets=self.fragment_packets.isChecked(), mtu=self.mtu.value(),
            spoof_ip=self.spoof_ip.text().strip(), interface=self.interface.text().strip(), exclude_ips=exclude,
            max_targets=self.max_targets.value())

    def set_values(self, data: dict[str, Any]) -> None:
        o = PortScanOptions.from_dict(data)

        def pick(combo: QComboBox, value: Any) -> None:
            i = combo.findData(value)
            combo.setCurrentIndex(i if i >= 0 else 0)

        pick(self.mode, o.mode)
        pick(self.preset, o.preset)
        self.custom_ports.setText(o.custom_ports)
        pick(self.protocol, o.protocol)
        pick(self.scan_type, o.scan_type)
        pick(self.scripts, o.scripts)
        self.service_version.setChecked(o.service_version)
        self.os_detection.setChecked(o.os_detection)
        pick(self.timing_override, o.timing_override)
        self.scan_delay_ms.setValue(o.scan_delay_ms)
        self.max_rate.setValue(o.max_rate)
        self.host_timeout.setValue(o.host_timeout)
        self.randomize_hosts.setChecked(o.randomize_hosts)
        self.randomize_ports.setChecked(o.randomize_ports)
        self.source_port.setValue(o.source_port)
        self.max_targets.setValue(o.max_targets)
        self.exclude_ips.setText(", ".join(o.exclude_ips))
        pick(self.spoof_mac_mode, o.spoof_mac if o.spoof_mac in ("none", "random") else "custom")
        self.spoof_mac_custom.setText(o.spoof_mac if o.spoof_mac not in ("none", "random") else "")
        self.decoys.setText(", ".join(o.decoys))
        self.fragment_packets.setChecked(o.fragment_packets)
        self.mtu.setValue(o.mtu)
        self.spoof_ip.setText(o.spoof_ip)
        self.interface.setText(o.interface)
        self._update_visibility()


class PortScanDialog(QDialog):
    """Análise de IP isolada: escolhe os IPs, configura o varrimento, corre e mostra o resultado."""

    def __init__(self, parent: QWidget, candidate_ips: list[str], notes: list[str], source_scan_id: str | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Analisar IPs")
        self.resize(640, 720)
        self.source_scan_id = source_scan_id
        self.job_id: str | None = None
        lay = QVBoxLayout(self)
        caps = port_scan_capabilities()
        notice = ("O varrimento de portas manda pacotes diretamente aos IPs indicados: é mais intrusivo do que o "
                 "resto desta ferramenta. Use só em sistemas da sua organização ou com autorização escrita.")
        if not caps["nmap_installed"]:
            notice += "\nO nmap não está instalado nesta máquina; vai ser usado um scanner interno, mais limitado."
        lay.addWidget(hint(notice))
        for n in notes:
            lay.addWidget(hint(n))
        lay.addWidget(QLabel("IPs ou nomes (um por linha):"))
        self.ips = QPlainTextEdit("\n".join(candidate_ips))
        self.ips.setMaximumHeight(90)
        lay.addWidget(self.ips)
        self.fields = PortScanFieldSet()
        lay.addWidget(scrollable(self.fields))
        self.authorized = QCheckBox(AUTH_TEXT)
        lay.addWidget(self.authorized)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setMaximumHeight(140)
        lay.addWidget(self.output)
        self.table = make_table(["IP", "Estado", "Porta", "Serviço", "Produto/versão"])
        lay.addWidget(self.table, 1)
        row = QHBoxLayout()
        preview = QPushButton("Pré-visualizar comando")
        preview.clicked.connect(self.preview)
        self.go = primary("Iniciar varrimento")
        self.go.clicked.connect(self.start)
        close = QPushButton("Fechar")
        close.clicked.connect(self.accept)
        row.addWidget(preview)
        row.addWidget(self.go)
        row.addStretch(1)
        row.addWidget(close)
        lay.addLayout(row)
        self.timer = QTimer(self)
        self.timer.setInterval(600)
        self.timer.timeout.connect(self._poll)

    def _ips(self) -> list[str]:
        return lines_of(self.ips)

    def preview(self) -> None:
        ips = self._ips()
        if not ips:
            self.output.setPlainText("Indique pelo menos um IP.")
            return
        caps = port_scan_capabilities()
        result = preview_command(self.fields.values(), ips, caps["elevated"])
        text = result["command_text"]
        if result["warnings"]:
            text += "\n\nAvisos:\n" + "\n".join("- " + w for w in result["warnings"])
        self.output.setPlainText(text)

    def start(self) -> None:
        ips = self._ips()
        if not ips:
            return self.output.setPlainText("Indique pelo menos um IP.")
        if not self.authorized.isChecked():
            return self.output.setPlainText("Confirme a autorização antes de iniciar.")
        self.go.setEnabled(False)
        self.output.setPlainText("A analisar…")
        self.job_id = jobs.start_port_scan(ips, self.fields.values(), self.source_scan_id)
        self.timer.start()

    def _poll(self) -> None:
        job = next((j for j in jobs.list() if j["id"] == self.job_id), None)
        if not job or job["status"] == "a correr":
            if job:
                self.output.setPlainText("A analisar…\n" + job.get("progress", {}).get("portas", ""))
            return
        self.timer.stop()
        self.go.setEnabled(True)
        if job["status"] != "concluida":
            self.output.setPlainText(f"Falhou: {job.get('error', '?')}")
            return
        record = storage.load_portscan(job["portscan_id"])
        result = (record or {}).get("result") or {}
        rows = []
        for h in result.get("hosts", []):
            open_ports = [p for p in h.get("ports", []) if p.get("state") == "open"]
            if not open_ports:
                rows.append([h["ip"], h.get("status", "-"), "-", "-", "Nenhuma porta aberta nas testadas."])
            for p in sorted(open_ports, key=lambda x: x["port"]):
                rows.append([h["ip"], h.get("status", "-"), f"{p['port']}/{p['protocol']}", p.get("service") or "-",
                           " ".join(x for x in (p.get("product"), p.get("version")) if x) or "-"])
        fill(self.table, rows)
        out = f"Motor: {result.get('engine', '-')}  ·  guardado como {job['portscan_id']}"
        if result.get("output_files"):
            out += "\n\nOutputs dos comandos:\n" + "\n".join("- " + f for f in result["output_files"])
        if result.get("diff"):
            out += "\n\nMudou desde o último varrimento:\n" + "\n".join("- " + n for n in result["diff"])
        vr = result.get("vulns") or {}
        if vr.get("vulns"):
            out += f"\n\nVulnerabilidades (CVE) por prioridade — {len(vr['vulns'])} candidatas:\n" + "\n".join(
                f"- {v['priority_label'].split(' ')[0]} {v['cve']} ({', '.join(v['affected'][:2])}): "
                f"{'; '.join(v['reasons'])}. {v['links']['nvd']}" for v in vr["vulns"][:20])
            out += "\n" + vr.get("note", "")
        for svc in vr.get("exploit_services", []):
            out += (f"\n- {svc['ip']}:{svc['port']} {svc['product']}: {svc['exploits_total']} exploits públicos "
                    f"({svc['exploits'][0]['url']})")
        if result.get("warnings"):
            out += "\n\nAvisos:\n" + "\n".join("- " + w for w in result["warnings"])
        self.output.setPlainText(out)


class MainWindow(QMainWindow):
    def __init__(self, app: QApplication) -> None:
        super().__init__()
        self.app = app
        self.bridge = Bridge()
        self.settings = storage.load_settings()
        self.dark = self.settings.get("theme", "dark") == "dark"
        self.finished_jobs: set[str] = set()
        self.current_result: dict[str, Any] | None = None
        self.quitting = False
        self.tray_notified = False

        self.setWindowTitle("Footprinting Helper")
        self.setWindowIcon(app_icon())
        self.resize(1240, 820)
        self.setMinimumSize(980, 640)
        root = QWidget()
        root_lay = QHBoxLayout(root)
        root_lay.setContentsMargins(0, 0, 0, 0)
        root_lay.setSpacing(0)
        side = QFrame()
        side.setObjectName("sidebar")
        side.setFixedWidth(252)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(14, 22, 14, 14)
        sl.setSpacing(4)
        brand_row = QHBoxLayout()
        logo = QLabel()
        logo.setPixmap(logo_pixmap(46) if not logo_pixmap(46).isNull() else app_icon().pixmap(34, 34))
        brand_box = QVBoxLayout()
        brand_box.setSpacing(0)
        brand = QLabel("Footprinting Helper")
        brand.setObjectName("brand")
        brand_sub = QLabel("footprinting defensivo")
        brand_sub.setObjectName("brandSub")
        brand_box.addWidget(brand)
        brand_box.addWidget(brand_sub)
        brand_row.addWidget(logo)
        brand_row.addSpacing(6)
        brand_row.addLayout(brand_box, 1)
        sl.addLayout(brand_row)
        sl.addSpacing(22)
        stack = QStackedWidget()
        self.tabs = Pages(sl, stack)
        root_lay.addWidget(side)
        root_lay.addWidget(stack, 1)
        self.setCentralWidget(root)
        subtitles = {"Analisar": "Descubra o que a sua organização expõe a quem a observa de fora.",
                     "Fluxo de procura": "Defina os passos que cada análise executa.",
                     "Agendamento": "Marque análises para uma hora certa ou crie rotinas.",
                     "Relatório": "Escolha o que entra no relatório e se é enviado por e-mail no fim.",
                     "Resultados": "Histórico das análises, achados e relatórios.",
                     "Analisar e-mail": "Veja de onde veio uma mensagem e se é de confiança.",
                     "Definições": "Organização, bandeja do sistema, servidor de e-mail e token do cvedetails.com."}
        for title, build in (("Analisar", self.tab_scan), ("Fluxo de procura", self.tab_flows),
                             ("Agendamento", self.tab_schedule), ("Relatório", self.tab_report),
                             ("Resultados", self.tab_results), ("Analisar e-mail", self.tab_email),
                             ("Definições", self.tab_settings)):
            self.tabs.addTab(build(), title, subtitles[title])
        self.tabs.currentChanged.connect(self.on_tab)
        sl.addStretch(1)
        self.theme_btn = QPushButton()
        self.theme_btn.setObjectName("navSmall")
        self.theme_btn.clicked.connect(self.toggle_theme)
        quit_btn = QPushButton("Sair")
        quit_btn.setObjectName("navSmall")
        quit_btn.clicked.connect(self.quit)
        version = QLabel(f"  v{__version__}")
        version.setObjectName("brandSub")
        for x in (self.theme_btn, quit_btn, version):
            x.setCursor(Qt.PointingHandCursor) if isinstance(x, QPushButton) else None
            sl.addWidget(x)
        self.update_theme_button()
        self.tabs.setCurrentIndex(0)
        for spin in self.findChildren(QAbstractSpinBox):
            edit = spin.findChild(QLineEdit)
            if edit is not None:
                edit.setTextMargins(6, 0, 0, 0)
        self.statusBar().setSizeGripEnabled(False)
        self.statusBar().showMessage(f"Os dados ficam só neste computador, em {DATA_DIR}")

        self.tray: QSystemTrayIcon | None = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(app_icon(), self)
            self.tray.setToolTip("Footprinting Helper")
            tmenu = QMenu()
            tmenu.addAction("Abrir o Footprinting Helper", self.show_window)
            tmenu.addAction("Sair", self.quit)
            self.tray.setContextMenu(tmenu)
            self.tray.activated.connect(lambda reason: self.show_window() if reason == QSystemTrayIcon.Trigger else None)
            self.tray.show()

        self.refresh_flows()
        self.load_report_options()
        self.load_settings_form()
        self.refresh_schedules()
        self.refresh_results()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll_jobs)
        self.timer.start(1000)

    # ------------------------------------------------------------------ geral
    def info(self, text: str) -> None:
        self.statusBar().showMessage(text, 6000)

    def error(self, text: str) -> None:
        QMessageBox.warning(self, "Footprinting Helper", text)

    def notify(self, title: str, text: str) -> None:
        if self.tray:
            self.tray.showMessage(title, text, app_icon(), 6000)

    def show_window(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def quit(self) -> None:
        if any(j["status"] == "a correr" for j in jobs.list()):
            if QMessageBox.question(self, "Footprinting Helper", "Há análises a correr. Sair mesmo assim?") != QMessageBox.Yes:
                return
        self.quitting = True
        self.app.quit()

    def ask_close_choice(self) -> str:
        """Pergunta o que fazer ao fechar a janela: 'hide', 'quit' ou 'cancel'."""
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Question)
        box.setWindowTitle("Footprinting Helper")
        box.setText("O que quer fazer ao fechar o Footprinting Helper?")
        box.setInformativeText("Se o deixar em segundo plano, as rotinas agendadas continuam a correr "
                               "e pode reabri-lo pelo ícone da bandeja ou pelo atalho.")
        hide_btn = box.addButton("Deixar em segundo plano", QMessageBox.AcceptRole)
        quit_btn = box.addButton("Fechar mesmo", QMessageBox.DestructiveRole)
        box.addButton("Cancelar", QMessageBox.RejectRole)
        box.setDefaultButton(hide_btn)
        remember = QCheckBox("Lembrar a minha escolha")
        box.setCheckBox(remember)
        box.exec()
        clicked = box.clickedButton()
        choice = "hide" if clicked is hide_btn else "quit" if clicked is quit_btn else "cancel"
        if remember.isChecked() and choice != "cancel":
            s = storage.load_settings()
            s["ask_on_close"], s["keep_in_tray"] = False, choice == "hide"
            storage.save_settings(s)
            self.settings = s
            self.set_ask.setChecked(False)
            self.set_tray.setChecked(choice == "hide")
        return choice

    def closeEvent(self, event) -> None:  # noqa: N802
        if self.quitting:
            event.accept()
            return
        if not self.tray:               # sem bandeja não há onde deixar a app escondida
            self.quitting = True
            event.accept()
            self.app.quit()
            return
        if self.settings.get("ask_on_close", True):
            choice = self.ask_close_choice()
        else:
            choice = "hide" if self.settings.get("keep_in_tray", True) else "quit"
        if choice == "quit":
            event.ignore()
            self.quit()                 # avisa se houver análises a correr
            return
        event.ignore()
        if choice == "hide":
            self.hide()

    def update_theme_button(self) -> None:
        self.theme_btn.setText("Tema claro" if self.dark else "Tema escuro")

    def toggle_theme(self) -> None:
        self.dark = not self.dark
        apply_theme(self.app, self.dark)
        self.update_theme_button()
        s = storage.load_settings()
        s["theme"] = "dark" if self.dark else "light"
        storage.save_settings(s)
        if self.current_result:
            self.show_result(self.current_result)

    def on_tab(self, index: int) -> None:
        name = self.tabs.tabText(index)
        if name == "Resultados":
            self.refresh_results()
        elif name == "Agendamento":
            self.refresh_schedules()

    # --------------------------------------------------------------- analisar
    def tab_scan(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        box, b = card("Nova análise")
        b.addWidget(hint("Indique os sites ou domínios da sua organização, um por linha. A análise corre em segundo plano; pode continuar a usar a aplicação."))
        self.scan_targets = QPlainTextEdit()
        self.scan_targets.setPlaceholderText("exemplo.pt\nloja.exemplo.pt")
        self.scan_targets.setMaximumHeight(110)
        b.addWidget(self.scan_targets)
        row = QHBoxLayout()
        row.addWidget(QLabel("Fluxo de procura:"))
        self.scan_flow = QComboBox()
        self.scan_flow.currentIndexChanged.connect(self.update_flow_hint)
        row.addWidget(self.scan_flow, 1)
        b.addLayout(row)
        self.scan_flow_hint = hint("")
        b.addWidget(self.scan_flow_hint)
        self.scan_auth = QCheckBox(AUTH_TEXT)
        b.addWidget(self.scan_auth)
        go = primary("Iniciar análise")
        go.clicked.connect(self.start_scan)
        r2 = QHBoxLayout()
        r2.addWidget(go)
        r2.addStretch(1)
        b.addLayout(r2)
        lay.addWidget(box)

        jbox, j = card("Em segundo plano")
        self.jobs_table = make_table(["Início", "Alvos", "Estado", "Progresso"])
        self.jobs_table.doubleClicked.connect(self.open_job_result)
        j.addWidget(self.jobs_table)
        open_btn = QPushButton("Ver resultado")
        open_btn.clicked.connect(self.open_job_result)
        r3 = QHBoxLayout()
        r3.addWidget(open_btn)
        r3.addStretch(1)
        j.addLayout(r3)
        lay.addWidget(jbox, 1)
        return w

    def update_flow_hint(self) -> None:
        f = all_flows().get(self.scan_flow.currentData() or "", {})
        self.scan_flow_hint.setText((f.get("description") or "") + "  Passos: " + ", ".join(f.get("modules", [])))

    def start_scan(self) -> None:
        targets = parse_targets(self.scan_targets.toPlainText())
        if not targets:
            return self.error("Indique pelo menos um alvo.")
        if not self.scan_auth.isChecked():
            return self.error("Confirme que tem autorização para analisar estes alvos.")
        jobs.start(config_for(targets, self.scan_flow.currentData()))
        self.info("Análise iniciada em segundo plano.")
        self.poll_jobs()

    def poll_jobs(self) -> None:
        listing = jobs.list()
        rows, keys = [], []
        for j in listing:
            running = j["status"] == "a correr"
            state = {"a correr": "A correr…", "concluida": "Concluída", "falhou": "Falhou"}.get(j["status"], j["status"])
            if j.get("error"):
                state += f": {j['error']}"
            mail = j.get("email")
            detail = "; ".join(f"{t}: {m}" for t, m in j["progress"].items()) if running else (
                ("Relatório enviado por e-mail." if mail["sent"] else f"E-mail falhou: {mail['error']}") if mail else "")
            if j.get("schedule"):
                detail = f"[rotina: {j['schedule']}] " + detail
            rows.append([j["started_at"].replace("T", " "), ", ".join(j["targets"]), state, detail])
            keys.append(j.get("scan_id"))
            if not running and j["id"] not in self.finished_jobs:
                self.finished_jobs.add(j["id"])
                self.notify("Análise terminada" if j["status"] == "concluida" else "Análise falhou", ", ".join(j["targets"]))
                self.refresh_results()
                self.refresh_schedules()
        if rows != getattr(self, "_jobs_rows", None):
            self._jobs_rows = rows
            current = self.jobs_table.currentRow()
            fill(self.jobs_table, rows, keys)
            if current >= 0:
                self.jobs_table.selectRow(current)

    def open_job_result(self) -> None:
        scan_id = selected_key(self.jobs_table)
        if scan_id:
            self.open_result(scan_id)

    # ------------------------------------------------------------------ fluxos
    def tab_flows(self) -> QWidget:
        w = QWidget()
        lay = QHBoxLayout(w)
        left, l = card("Fluxos de procura")
        l.addWidget(hint("Um fluxo define os passos de cada análise. O predefinido é usado quando não escolhe outro."))
        self.flow_list = QListWidget()
        self.flow_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.flow_list.setWordWrap(True)
        self.flow_list.currentItemChanged.connect(self.load_flow_form)
        l.addWidget(self.flow_list, 1)
        row = QHBoxLayout()
        for text, slot in (("Tornar predefinido", self.set_default_flow), ("Novo", self.new_flow), ("Apagar", self.delete_flow)):
            btn = danger(text) if text == "Apagar" else QPushButton(text)
            btn.clicked.connect(slot)
            row.addWidget(btn)
        l.addLayout(row)
        left.setMaximumWidth(460)          # a lista não precisa de mais; o espaço vai para o editor
        lay.addWidget(left, 2)

        right, r = card("Editar fluxo")
        form = QFormLayout()
        self.flow_key = QLineEdit()
        self.flow_key.setPlaceholderText("o-meu-fluxo (minúsculas, números e hífenes)")
        self.flow_label = QLineEdit()
        form.addRow("Identificador:", self.flow_key)
        form.addRow("Nome:", self.flow_label)
        r.addLayout(form)
        r.addWidget(QLabel("Passos:"))
        self.flow_mods: dict[str, QCheckBox] = {}
        steps = QGridLayout()
        steps.setColumnStretch(1, 1)
        steps.setVerticalSpacing(8)
        steps.setHorizontalSpacing(14)
        for row_i, (key, desc) in enumerate(MODULES.items()):
            cb = QCheckBox(key)
            cb.setChecked(True)
            cb.setMinimumHeight(cb.sizeHint().height() + 4)
            cb.setMinimumWidth(cb.sizeHint().width() + 6)
            self.flow_mods[key] = cb
            steps.addWidget(cb, row_i, 0, Qt.AlignTop)
            label = hint(desc)
            label.setMinimumWidth(120)
            label.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Minimum)
            steps.addWidget(label, row_i, 1, Qt.AlignVCenter)
        r.addLayout(steps)
        form2 = QFormLayout()
        self.flow_depth = QSpinBox()
        self.flow_depth.setMaximumWidth(140)
        self.flow_depth.setRange(0, 5)
        self.flow_pages = QSpinBox()
        self.flow_pages.setMaximumWidth(140)
        self.flow_pages.setRange(1, 500)
        self.flow_js = QCheckBox("Renderizar JavaScript no crawler")
        self.flow_js.setToolTip("Mais lento; requer o Playwright instalado.")
        form2.addRow("Profundidade do crawler:", self.flow_depth)
        form2.addRow("Máximo de páginas:", self.flow_pages)
        r.addLayout(form2)
        r.addWidget(self.flow_js)
        self.flow_ports_box = QGroupBox("Análise de IP (varrimento de portas)")
        self.flow_ports_box.setEnabled(False)
        pb = QVBoxLayout(self.flow_ports_box)
        pb.addWidget(hint("Corre depois do resto, sobre os IPs encontrados por http/DNS. É mais intrusivo: manda pacotes ao alvo."))
        self.flow_ports = PortScanFieldSet()
        pb.addWidget(self.flow_ports)
        r.addWidget(self.flow_ports_box)
        self.flow_mods["ports"].toggled.connect(self.flow_ports_box.setEnabled)
        self.flow_note = hint("")
        r.addWidget(self.flow_note)
        save = primary("Guardar fluxo")
        save.clicked.connect(self.save_flow)
        rr = QHBoxLayout()
        rr.addWidget(save)
        rr.addStretch(1)
        r.addLayout(rr)
        r.addStretch(1)
        # O editor é comprido (opções da análise de IP): desliza na vertical, nunca na horizontal.
        right_scroll = scrollable(right)
        right_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        lay.addWidget(right_scroll, 3)
        return w

    def refresh_flows(self, select: str | None = None) -> None:
        flows = all_flows()
        default = storage.load_settings().get("default_flow", "completo")
        select = select or default
        for combo in (self.scan_flow, self.sched_flow):
            combo.blockSignals(True)
            combo.clear()
            for key, f in flows.items():
                combo.addItem(f.get("label", key) + (" (predefinido)" if key == default else ""), key)
            combo.setCurrentIndex(max(0, combo.findData(default)))
            combo.blockSignals(False)
        self.update_flow_hint()
        self.flow_list.blockSignals(True)
        self.flow_list.clear()
        for key, f in flows.items():
            tags = [t for t, on in (("predefinido", key == default), ("de origem", f.get("builtin"))) if on]
            item = QListWidgetItem(f.get("label", key) + ("\n" + " · ".join(tags) if tags else "\ncriado por si"))
            item.setData(Qt.UserRole, key)
            self.flow_list.addItem(item)
            if key == select:
                self.flow_list.setCurrentItem(item)
        self.flow_list.blockSignals(False)
        self.load_flow_form()

    def load_flow_form(self, *_args) -> None:
        item = self.flow_list.currentItem()
        if not item:
            return
        key = item.data(Qt.UserRole)
        f = all_flows()[key]
        builtin = bool(f.get("builtin"))
        self.flow_key.setText(key + "-2" if builtin else key)
        self.flow_label.setText(f.get("label", key) + (" (cópia)" if builtin else ""))
        for m, cb in self.flow_mods.items():
            cb.setChecked(m in f["modules"])
        self.flow_depth.setValue(int(f.get("crawl_depth", 2)))
        self.flow_pages.setValue(int(f.get("crawl_max_pages", 40)))
        self.flow_js.setChecked(bool(f.get("render_js")))
        self.flow_ports.set_values(f.get("port_scan") or {})
        self.flow_ports_box.setEnabled("ports" in f["modules"])
        self.flow_note.setText("Os fluxos de origem não podem ser alterados; ao guardar cria uma cópia com o identificador acima."
                               if builtin else "")

    def new_flow(self) -> None:
        self.flow_list.setCurrentItem(None)
        self.flow_key.setText("")
        self.flow_label.setText("")
        self.flow_note.setText("")
        self.flow_key.setFocus()

    def save_flow(self) -> None:
        import re
        key = self.flow_key.text().strip()
        if not re.fullmatch(r"[a-z0-9-]{1,30}", key):
            return self.error("O identificador só pode ter letras minúsculas, números e hífenes.")
        if all_flows().get(key, {}).get("builtin"):
            return self.error("Esse identificador pertence a um fluxo de origem; escolha outro.")
        modules = [m for m, cb in self.flow_mods.items() if cb.isChecked()]
        if not modules:
            return self.error("Escolha pelo menos um passo.")
        s = storage.load_settings()
        port_scan = self.flow_ports.values()
        port_scan.enabled = "ports" in modules
        s["flows"][key] = {"label": self.flow_label.text().strip() or key, "description": "", "modules": modules,
                           "crawl_depth": self.flow_depth.value(), "crawl_max_pages": self.flow_pages.value(),
                           "render_js": self.flow_js.isChecked(), "port_scan": asdict(port_scan)}
        storage.save_settings(s)
        self.refresh_flows(key)
        self.info("Fluxo guardado.")

    def set_default_flow(self) -> None:
        item = self.flow_list.currentItem()
        if item:
            s = storage.load_settings()
            s["default_flow"] = item.data(Qt.UserRole)
            storage.save_settings(s)
            self.refresh_flows(item.data(Qt.UserRole))

    def delete_flow(self) -> None:
        item = self.flow_list.currentItem()
        if not item:
            return
        key = item.data(Qt.UserRole)
        if all_flows()[key].get("builtin"):
            return self.error("Os fluxos de origem não podem ser apagados.")
        if QMessageBox.question(self, "Footprinting Helper", f"Apagar o fluxo '{key}'?") == QMessageBox.Yes:
            s = storage.load_settings()
            s["flows"].pop(key, None)
            if s.get("default_flow") == key:
                s["default_flow"] = "completo"
            storage.save_settings(s)
            self.refresh_flows()

    # ------------------------------------------------------------- agendamento
    def tab_schedule(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        box, b = card("Agendar uma análise")
        b.addWidget(hint("As rotinas correm enquanto a aplicação estiver aberta, mesmo com a janela fechada (fica na bandeja do sistema). "
                         "No fim é gerado o relatório, e enviado por e-mail se o tiver ativado no separador Relatório."))
        form = QFormLayout()
        self.sched_name = QLineEdit()
        self.sched_name.setPlaceholderText("Análise semanal")
        self.sched_flow = QComboBox()
        self.sched_targets = QPlainTextEdit()
        self.sched_targets.setPlaceholderText("exemplo.pt")
        self.sched_targets.setMaximumHeight(70)
        self.sched_kind = QComboBox()
        for key, label in KINDS:
            self.sched_kind.addItem(label, key)
        self.sched_kind.currentIndexChanged.connect(self.update_sched_form)
        self.sched_time = QTimeEdit(QTime(20, 0))
        self.sched_time.setDisplayFormat("HH:mm")
        self.sched_time.setMaximumWidth(140)
        self.sched_date = QDateEdit(date.today())
        self.sched_date.setCalendarPopup(True)
        self.sched_date.setDisplayFormat("yyyy-MM-dd")
        self.sched_date.setMaximumWidth(180)
        self.sched_day = QSpinBox()
        self.sched_day.setMaximumWidth(140)
        self.sched_day.setRange(1, 28)
        days = QWidget()
        dl = QHBoxLayout(days)
        dl.setContentsMargins(0, 0, 0, 0)
        self.sched_days: list[QCheckBox] = []
        for i, d in enumerate(DAYS):
            cb = pill(d)
            cb.setChecked(i == 0)
            self.sched_days.append(cb)
            dl.addWidget(cb)
        dl.addStretch(1)
        self.sched_days_w = days
        form.addRow("Nome:", self.sched_name)
        form.addRow("Alvos (um por linha):", self.sched_targets)
        form.addRow("Fluxo:", self.sched_flow)
        form.addRow("Repetição:", self.sched_kind)
        form.addRow("Dias da semana:", days)
        form.addRow("Data:", self.sched_date)
        form.addRow("Dia do mês:", self.sched_day)
        form.addRow("Hora:", self.sched_time)
        self.sched_form = form
        b.addLayout(form)
        self.sched_auth = QCheckBox("Confirmo que tenho autorização para analisar estes sistemas de forma recorrente.")
        b.addWidget(self.sched_auth)
        save = primary("Guardar rotina")
        save.clicked.connect(self.save_schedule)
        r = QHBoxLayout()
        r.addWidget(save)
        r.addStretch(1)
        b.addLayout(r)
        lay.addWidget(box)

        lbox, l = card("Rotinas")
        self.sched_table = make_table(["Rotina", "Alvos", "Quando", "Próxima", "Última", "Estado"], stretch=1)
        l.addWidget(self.sched_table)
        row = QHBoxLayout()
        for text, slot in (("Correr agora", self.run_schedule_now), ("Pausar / retomar", self.toggle_schedule), ("Apagar", self.delete_schedule)):
            btn = danger(text) if text == "Apagar" else QPushButton(text)
            btn.clicked.connect(slot)
            row.addWidget(btn)
        row.addStretch(1)
        l.addLayout(row)
        lay.addWidget(lbox, 1)
        self.update_sched_form()
        return w

    def update_sched_form(self) -> None:
        kind = self.sched_kind.currentData()
        for widget, visible in ((self.sched_days_w, kind == "weekly"), (self.sched_date, kind == "once"), (self.sched_day, kind == "monthly")):
            self.sched_form.setRowVisible(widget, visible)

    def save_schedule(self) -> None:
        if not self.sched_auth.isChecked():
            return self.error("Confirme que tem autorização para analisar estes alvos.")
        item = {"name": self.sched_name.text().strip(), "targets": parse_targets(self.sched_targets.toPlainText()),
                "flow": self.sched_flow.currentData(), "kind": self.sched_kind.currentData(),
                "time": self.sched_time.time().toString("HH:mm"), "date": self.sched_date.date().toString("yyyy-MM-dd"),
                "day": self.sched_day.value(), "weekdays": [i for i, cb in enumerate(self.sched_days) if cb.isChecked()]}
        try:
            saved = storage.upsert_schedule(validate(item))
        except ValueError as exc:
            return self.error(str(exc))
        scheduler.reload()
        self.refresh_schedules()
        self.info(f"Rotina guardada: {describe(saved)}.")

    def refresh_schedules(self) -> None:
        nxt = scheduler.next_runs()
        items = storage.load_schedules()
        fill(self.sched_table, [[i["name"], ", ".join(i["targets"]) + f"  (fluxo {i.get('flow')})", describe(i),
                                 nxt.get(i["id"]) or "-", (i.get("last_run") or "-").replace("T", " "),
                                 "Ativa" if i.get("enabled", True) else "Em pausa"] for i in items], [i["id"] for i in items])

    def _schedule(self) -> dict[str, Any] | None:
        sid = selected_key(self.sched_table)
        item = next((i for i in storage.load_schedules() if i["id"] == sid), None)
        if not item:
            self.error("Selecione uma rotina na lista.")
        return item

    def run_schedule_now(self) -> None:
        item = self._schedule()
        if item:
            run_schedule(item["id"])
            self.tabs.setCurrentIndex(0)
            self.poll_jobs()

    def toggle_schedule(self) -> None:
        item = self._schedule()
        if item:
            item["enabled"] = not item.get("enabled", True)
            storage.upsert_schedule(item)
            scheduler.reload()
            self.refresh_schedules()

    def delete_schedule(self) -> None:
        item = self._schedule()
        if item and QMessageBox.question(self, "Footprinting Helper", f"Apagar a rotina '{item['name']}'?") == QMessageBox.Yes:
            storage.delete_schedule(item["id"])
            scheduler.reload()
            self.refresh_schedules()

    # --------------------------------------------------------------- relatório
    def tab_report(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        box, b = card("O que entra no relatório")
        b.addWidget(hint("Estas escolhas aplicam-se a todos os relatórios: os das análises manuais, os das rotinas e os que guarda a partir dos Resultados."))
        self.rep_sections: dict[str, QCheckBox] = {}
        for key, desc in REPORT_SECTIONS.items():
            cb = QCheckBox(desc)
            self.rep_sections[key] = cb
            b.addWidget(cb)
        form = QFormLayout()
        self.rep_sev = QComboBox()
        for key, label in (("baixa", "Todos (alta, média e baixa)"), ("media", "Média e alta"), ("alta", "Só alta")):
            self.rep_sev.addItem(label, key)
        form.addRow("Gravidade mínima dos achados:", self.rep_sev)
        fw = QWidget()
        fl = QHBoxLayout(fw)
        fl.setContentsMargins(0, 0, 0, 0)
        self.rep_formats: dict[str, QCheckBox] = {}
        for key, label in FORMATS:
            cb = pill(label)
            self.rep_formats[key] = cb
            fl.addWidget(cb)
        fl.addStretch(1)
        form.addRow("Formatos gerados no fim de cada análise:", fw)
        b.addLayout(form)
        lay.addWidget(box)

        mbox, m = card("Envio por e-mail")
        self.rep_mail = QCheckBox("Enviar o relatório por e-mail quando o footprinting acabar")
        m.addWidget(self.rep_mail)
        mform = QFormLayout()
        self.rep_to = QLineEdit()
        self.rep_to.setPlaceholderText("seguranca@exemplo.pt, outro@exemplo.pt")
        mform.addRow("Destinatários:", self.rep_to)
        m.addLayout(mform)
        self.rep_smtp_hint = hint("")
        m.addWidget(self.rep_smtp_hint)
        lay.addWidget(mbox)
        save = primary("Guardar")
        save.clicked.connect(self.save_report_options)
        r = QHBoxLayout()
        r.addWidget(save)
        r.addStretch(1)
        lay.addLayout(r)
        lay.addStretch(1)
        return scrollable(w)

    def load_report_options(self) -> None:
        s = storage.load_settings()
        rep = s["report"]
        for key, cb in self.rep_sections.items():
            cb.setChecked(key in rep["sections"])
        for key, cb in self.rep_formats.items():
            cb.setChecked(key in rep["formats"])
        self.rep_sev.setCurrentIndex(max(0, self.rep_sev.findData(rep.get("min_severity", "baixa"))))
        self.rep_mail.setChecked(bool(rep.get("email_enabled")))
        self.rep_to.setText(rep.get("email_to", ""))
        self.rep_smtp_hint.setText(f"A enviar através de {s['smtp']['host']}." if s["smtp"].get("host")
                                   else "Ainda falta configurar o servidor de e-mail no separador Definições.")

    def save_report_options(self) -> None:
        if self.rep_mail.isChecked() and not self.rep_to.text().strip():
            return self.error("Indique o endereço para onde enviar o relatório.")
        s = storage.load_settings()
        s["report"] = {"sections": [k for k, cb in self.rep_sections.items() if cb.isChecked()],
                       "formats": [k for k, cb in self.rep_formats.items() if cb.isChecked()] or ["pdf"],
                       "min_severity": self.rep_sev.currentData(), "email_enabled": self.rep_mail.isChecked(),
                       "email_to": self.rep_to.text().strip()}
        storage.save_settings(s)
        self.load_report_options()
        if self.current_result:
            self.show_result(self.current_result)
        self.info("Opções do relatório guardadas.")

    # -------------------------------------------------------------- resultados
    def tab_results(self) -> QWidget:
        self.res_stack = QStackedWidget()
        page = QWidget()
        lay = QVBoxLayout(page)
        box, b = card("Análises guardadas")
        self.res_table = make_table(["Data", "Alvos", "Exposição", "Achados", "Rotina"], stretch=1)
        self.res_table.doubleClicked.connect(lambda: self.open_result(selected_key(self.res_table)))
        b.addWidget(self.res_table)
        row = QHBoxLayout()
        for text, slot in (("Abrir", lambda: self.open_result(selected_key(self.res_table))), ("Apagar", self.delete_result),
                           ("Exportar tudo…", self.export_all), ("Importar…", self.import_all)):
            btn = danger(text) if text == "Apagar" else QPushButton(text)
            btn.clicked.connect(slot)
            row.addWidget(btn)
        row.addStretch(1)
        b.addLayout(row)
        lay.addWidget(box)
        self.res_stack.addWidget(page)

        detail = QWidget()
        d = QVBoxLayout(detail)
        top = QHBoxLayout()
        back = QPushButton("← Voltar à lista")
        back.clicked.connect(lambda: self.res_stack.setCurrentIndex(0))
        top.addWidget(back)
        top.addStretch(1)
        mail = QPushButton("Enviar por e-mail…")
        mail.clicked.connect(self.email_result)
        ips_btn = QPushButton("Analisar IPs…")
        ips_btn.clicked.connect(self.analyze_ips)
        view_pdf = QPushButton("Abrir PDF")
        view_pdf.clicked.connect(self.open_pdf)
        save_btn = primary("Guardar relatório  ▾")
        save_menu = QMenu(save_btn)
        for key, label in FORMATS:
            save_menu.addAction(f"Guardar como {label}…", lambda k=key: self.save_report(k))
        save_btn.setMenu(save_menu)
        for x in (mail, ips_btn, view_pdf, save_btn):
            top.addWidget(x)
        d.addLayout(top)
        self.res_title = QLabel()
        self.res_title.setWordWrap(True)
        self.res_title.setTextFormat(Qt.RichText)
        d.addWidget(self.res_title)
        kp = QHBoxLayout()
        kp.setSpacing(12)
        self.res_stats: dict[str, QLabel] = {}
        for key, label in (("score", "EXPOSIÇÃO"), ("alta", "GRAVIDADE ALTA"), ("media", "GRAVIDADE MÉDIA"), ("baixa", "GRAVIDADE BAIXA")):
            frame, fl = card()
            fl.setContentsMargins(18, 12, 18, 12)
            fl.setSpacing(0)
            cap = QLabel(label)
            cap.setObjectName("statLabel")
            value = QLabel("0")
            value.setObjectName("statValue")
            fl.addWidget(cap)
            fl.addWidget(value)
            self.res_stats[key] = value
            kp.addWidget(frame, 1)
        self.res_score = self.res_stats["score"]
        d.addLayout(kp)
        meta = QHBoxLayout()
        self.res_counts = QLabel()
        self.res_counts.setObjectName("hint")
        self.res_counts.setTextFormat(Qt.RichText)
        self.res_counts.setWordWrap(True)
        self.res_target = QComboBox()
        self.res_target.setMinimumWidth(260)
        self.res_target.currentIndexChanged.connect(self.show_target)
        meta.addWidget(self.res_counts, 1)
        meta.addWidget(QLabel("Alvo:"))
        meta.addWidget(self.res_target)
        d.addLayout(meta)
        self.res_tabs = QTabWidget()
        self.res_findings = make_table(["Gravidade", "Área", "O que foi encontrado", "Como corrigir"], stretch=[2, 3])
        self.res_tech = make_table(["Categoria", "Tecnologia", "Versão", "Confiança", "Evidência"])
        self.res_ports = make_table(["IP", "Estado", "Porta", "Serviço", "Produto/versão"])
        self.res_vulns = make_table(["Prioridade", "CVE", "Onde", "CVSS", "EPSS", "Facilidade", "KEV", "Exploit",
                                     "Risco (0-10)", "Como corrigir"], stretch=[2, 9])
        self.res_vulns.setToolTip("Duplo clique abre a página do CVE na NVD (com ligações para correções e exploits).")
        self.res_vulns.cellDoubleClicked.connect(self._open_vuln)
        self.res_report = QTextBrowser()
        self.res_report.setOpenExternalLinks(True)
        self.res_tabs.addTab(self.res_findings, "Achados")
        self.res_tabs.addTab(self.res_tech, "Tecnologias")
        self.res_tabs.addTab(self.res_ports, "Portas")
        self.res_tabs.addTab(self.res_vulns, "Vulnerabilidades")
        self.res_tabs.addTab(self.res_report, "Relatório completo")
        tabs_card, tl = card()
        tl.setContentsMargins(16, 8, 16, 12)
        tl.addWidget(self.res_tabs)
        d.addWidget(tabs_card, 1)
        self.res_stack.addWidget(detail)
        return self.res_stack

    def refresh_results(self) -> None:
        rows = storage.list_results()
        fill(self.res_table, [[(r.get("started_at") or r["scan_id"]).replace("T", " ")[:16], ", ".join(r["targets"]),
                               f"{r['score']}/100", r["findings"], r.get("schedule") or ""] for r in rows],
             [r["scan_id"] for r in rows])
        for i, r in enumerate(rows):
            sev = "alta" if r["score"] >= 60 else "media" if r["score"] >= 25 else "baixa"
            widget, width = badge(f"{r['score']}/100", sev)
            self.res_table.item(i, 2).setText("")
            self.res_table.item(i, 2).setSizeHint(QSize(width, 40))
            self.res_table.setCellWidget(i, 2, widget)

    def open_result(self, scan_id: str | None) -> None:
        result = storage.load_result(scan_id) if scan_id else None
        if not result:
            return self.error("Selecione uma análise na lista.")
        self.tabs.setCurrentIndex(4)
        self.show_result(result)
        self.res_stack.setCurrentIndex(1)

    def show_result(self, result: dict[str, Any]) -> None:
        self.current_result = result
        mail = result.get("email")
        extra = "" if not mail else (" · relatório enviado para " + ", ".join(mail["to"]) if mail.get("sent") else f" · envio falhou: {mail.get('error')}")
        self.res_title.setText(f"<b>Análise {result['scan_id']}</b> · {str(result.get('started_at', '')).replace('T', ' ')} · "
                               f"fluxo {result.get('config', {}).get('preset')}{extra}")
        self.res_target.blockSignals(True)
        self.res_target.clear()
        for t in result.get("targets", []):
            self.res_target.addItem(t.get("target", "?"))
        self.res_target.blockSignals(False)
        s = storage.load_settings()
        self.res_report.setHtml(builder.render_html(result, s["report"], s.get("organization", ""), css=report_css(self.dark)))
        self.show_target()

    def show_target(self) -> None:
        if not self.current_result or self.res_target.currentIndex() < 0:
            return
        t = self.current_result["targets"][self.res_target.currentIndex()]
        s = t.get("summary", {})
        counts = s.get("counts", {})
        self.res_score.setText(f"{s.get('exposure_score', 0)}<span style='font-size:15px;font-weight:400'> /100</span>")
        self.res_score.setStyleSheet(f"color:{SEV_COLORS[s.get('exposure_level', 'baixa')]}")
        for key in SEV:
            self.res_stats[key].setText(str(counts.get(key, 0)))
            self.res_stats[key].setStyleSheet(f"color:{SEV_COLORS[key]}" if counts.get(key, 0) else "")
        errors = "".join(f"<br><span style='color:{SEV_COLORS['alta']}'>Erro em {k}: {v}</span>" for k, v in t.get("errors", {}).items())
        self.res_counts.setText(f"Passos executados: {', '.join(t.get('modules_run', []))} · {t.get('duration_seconds', '?')} s{errors}")
        fill(self.res_findings, [[SEV[f["severity"]], f["area"], f["text"], f.get("fix", "")] for f in s.get("findings", [])])
        fill(self.res_tech, [[x["category"], x["name"], x["version"] or "-", f"{x['confidence']}%", "; ".join(x["evidence"])]
                             for x in (t.get("tech") or {}).get("technologies", [])])
        ports_rows = []
        for h in (t.get("ports") or {}).get("hosts", []):
            open_ports = [p for p in h.get("ports", []) if p.get("state") == "open"]
            if not open_ports:
                ports_rows.append([h["ip"], h.get("status", "-"), "-", "-", "Nenhuma porta aberta nas testadas."])
            for p in sorted(open_ports, key=lambda x: x["port"]):
                mark = "⚠ " if p["port"] in RISKY_PORTS else ""
                ports_rows.append([h["ip"], h.get("status", "-"), f"{mark}{p['port']}/{p['protocol']}", p.get("service") or "-",
                                  " ".join(x for x in (p.get("product"), p.get("version")) if x) or "-"])
        fill(self.res_ports, ports_rows)
        vulns = ((t.get("ports") or {}).get("vulns") or {}).get("vulns", [])
        fill(self.res_vulns, vulns_rows(vulns), [v["links"]["nvd"] for v in vulns])

    def _open_vuln(self, row: int, _column: int) -> None:
        item = self.res_vulns.item(row, 0)
        url = item.data(Qt.UserRole) if item else None
        if url and str(url).startswith("https://"):
            QDesktopServices.openUrl(QUrl(url))

    def analyze_ips(self) -> None:
        if not self.current_result:
            return
        ips: list[str] = []
        notes: list[str] = []
        for t in self.current_result.get("targets", []):
            found, found_notes = _collect_target_ips(t.get("http"), t.get("dns"), t.get("tech"), PortScanOptions())
            ips += [ip for ip in found if ip not in ips]
            notes += [n for n in found_notes if n not in notes]
        dlg = PortScanDialog(self, ips, notes, self.current_result.get("scan_id"))
        dlg.exec()
        self.show_result(storage.load_result(self.current_result["scan_id"]) or self.current_result)

    def _render(self, fmt: str, path: Path) -> None:
        s = storage.load_settings()
        org = s.get("organization", "")
        if fmt == "pdf":
            builder.render_pdf(self.current_result, s["report"], path, org)
        elif fmt == "html":
            path.write_text(builder.render_html(self.current_result, s["report"], org), encoding="utf-8")
        elif fmt == "md":
            path.write_text(builder.render_markdown(self.current_result, s["report"], org), encoding="utf-8")
        else:
            path.write_text(builder.render_json(self.current_result, s["report"]), encoding="utf-8")

    def save_report(self, fmt: str) -> None:
        if not self.current_result or not self.confirm_report_download():
            return
        name, _ = QFileDialog.getSaveFileName(self, "Guardar relatório", f"footprint-{self.current_result['scan_id']}.{fmt}",
                                              f"{fmt.upper()} (*.{fmt})")
        if name:
            try:
                self._render(fmt, Path(name))
                self.info(f"Relatório guardado em {name}")
            except OSError as exc:
                self.error(f"Não foi possível guardar: {exc}")

    def open_pdf(self) -> None:
        if self.current_result and self.confirm_report_download():
            path = storage.REPORTS_DIR / f"{self.current_result['scan_id']}.pdf"
            self._render("pdf", path)
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))

    def email_result(self) -> None:
        if not self.current_result:
            return
        s = storage.load_settings()
        to, ok = QInputDialog.getText(self, "Enviar por e-mail", "Enviar o relatório para:", text=s["report"].get("email_to", ""))
        if not ok or not to.strip():
            return
        result = self.current_result

        def work() -> list[str]:
            paths = builder.generate_reports(result, s["report"], s.get("organization", ""))
            return send_report(s["smtp"], to, result, list(paths.values()))

        self.info("A enviar…")
        self.bridge.run(work, lambda sent, err: self.error(str(err)) if err else self.info("Relatório enviado para " + ", ".join(sent)))

    def delete_result(self) -> None:
        scan_id = selected_key(self.res_table)
        if scan_id and QMessageBox.question(self, "Footprinting Helper", "Apagar esta análise e os seus relatórios?") == QMessageBox.Yes:
            storage.delete_result(scan_id)
            self.refresh_results()

    def export_all(self) -> None:
        name, _ = QFileDialog.getSaveFileName(self, "Exportar tudo", "footprint-export.json", "JSON (*.json)")
        if name:
            data = {"results": [storage.load_result(r["scan_id"]) for r in storage.list_results()],
                    "schedules": storage.load_schedules()}
            Path(name).write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            self.info(f"Exportado para {name}")

    def import_all(self) -> None:
        import re
        name, _ = QFileDialog.getOpenFileName(self, "Importar", "", "JSON (*.json)")
        if not name:
            return
        try:
            data = json.loads(Path(name).read_text(encoding="utf-8"))
            n = 0
            for r in data.get("results", []):
                if isinstance(r, dict) and re.fullmatch(r"[\w-]{1,40}", str(r.get("scan_id", ""))) and isinstance(r.get("targets"), list):
                    storage.update_result(r)
                    n += 1
        except (OSError, ValueError, AttributeError) as exc:
            return self.error(f"Ficheiro inválido: {exc}")
        self.refresh_results()
        self.info(f"{n} análises importadas.")

    # ------------------------------------------------------------------ e-mail
    def tab_email(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        box, b = card("Analisar um e-mail")
        b.addWidget(hint("Cole o cabeçalho completo da mensagem ou abra um ficheiro .eml. A mensagem não é guardada."))
        self.em_text = QPlainTextEdit()
        self.em_text.setPlaceholderText("Received: from …")
        self.em_text.setFixedHeight(120)
        b.addWidget(self.em_text)
        self.em_geo = QCheckBox("Geolocalizar o IP de origem (envia só o IP ao serviço externo ipwho.is)")
        self.em_geo.setChecked(True)
        b.addWidget(self.em_geo)
        row = QHBoxLayout()
        go = primary("Analisar")
        go.clicked.connect(self.analyze_mail)
        open_btn = QPushButton("Abrir ficheiro .eml…")
        open_btn.clicked.connect(self.open_eml)
        self.em_export = QPushButton("Exportar JSON…")
        self.em_export.setEnabled(False)
        self.em_export.clicked.connect(self.export_mail)
        for x in (go, open_btn, self.em_export):
            row.addWidget(x)
        row.addStretch(1)
        b.addLayout(row)
        lay.addWidget(box)
        self.em_card, ec = card("Resultado")
        self.em_alerts = QLabel()
        self.em_alerts.setWordWrap(True)
        self.em_alerts.setTextFormat(Qt.RichText)
        ec.addWidget(self.em_alerts)
        self.em_fields = make_table(["Campo", "Valor"])
        self.em_fields.setMinimumHeight(430)
        ec.addWidget(self.em_fields)
        self.em_hops_card, hc = card("Percurso da mensagem")
        self.em_hops = make_table(["#", "De", "Para", "IP", "Hora", "Atraso"], stretch=2)
        self.em_hops.setMinimumHeight(190)
        hc.addWidget(self.em_hops)
        lay.addWidget(self.em_card)
        lay.addWidget(self.em_hops_card)
        self.em_card.hide()
        self.em_hops_card.hide()
        lay.addStretch(1)
        self.em_result: dict[str, Any] | None = None
        return scrollable(w)

    def open_eml(self) -> None:
        name, _ = QFileDialog.getOpenFileName(self, "Abrir e-mail", "", "E-mail (*.eml *.txt);;Todos (*)")
        if name:
            self.em_text.setPlainText(Path(name).read_bytes().decode("utf-8", errors="replace"))
            self.analyze_mail()

    def analyze_mail(self) -> None:
        raw = self.em_text.toPlainText()
        if not raw.strip():
            return self.error("Cole o cabeçalho ou abra um ficheiro.")
        geo = self.em_geo.isChecked()
        self.info("A analisar…")
        self.bridge.run(lambda: asyncio.run(analyze_email(raw, geo=geo)), self.show_mail)

    def show_mail(self, r: dict[str, Any] | None, err: Exception | None) -> None:
        if err or r is None:
            return self.error(f"Não foi possível analisar: {err}")
        self.em_result = r
        self.em_export.setEnabled(True)
        self.em_card.show()
        self.em_hops_card.show()
        self.em_alerts.setText("<br>".join(f"<b style='color:{SEV_COLORS[a['severity']]}'>{SEV[a['severity']]}</b> {a['text']}"
                                           for a in r["alerts"]) or f"<span style='color:{SEV_COLORS['baixa']}'>Sem alertas.</span>")
        g = r.get("geolocation")
        where = "-" if not g else (g["error"] if g.get("error") else
                                   f"{', '.join(x for x in (g.get('city'), g.get('country')) if x)} ({g.get('latitude')}, {g.get('longitude')}) · {g.get('organization') or ''} · AS{g.get('asn') or '?'}")
        tr = r["tracking"]
        fill(self.em_fields, [["Remetente", f"{r['from']['name']} <{r['from']['address']}>"], ["Assunto", r["subject"]], ["Data", r["date"]],
                              ["Return-Path", r["return_path"] or "-"], ["Reply-To", r["reply_to"] or "-"],
                              ["IP de origem", r["origin_ip"] or "-"], ["Localização", where],
                              ["SPF / DKIM / DMARC", f"{r['spf'] or '-'} / {r['dkim'] or '-'} / {r['dmarc'] or '-'}"],
                              ["Software de envio", r["sending_software"] or "-"],
                              ["Tracking", f"{len(tr['pixels'])} pixels de abertura, {len(tr['redirect_links'])} links de redirecionamento"
                               + (", serviços: " + ", ".join(tr["services"]) if tr["services"] else "")]])
        fill(self.em_hops, [[i + 1, h["from"] or "?", h["by"] or "?", h["ip"] or "", (h["time"] or "").replace("T", " "),
                             "" if h["delay_seconds"] is None else f"{h['delay_seconds']} s"] for i, h in enumerate(r["hops"])])
        self.info("Análise do e-mail concluída.")

    def export_mail(self) -> None:
        name, _ = QFileDialog.getSaveFileName(self, "Exportar análise", "analise-email.json", "JSON (*.json)")
        if name and self.em_result:
            Path(name).write_text(json.dumps(self.em_result, ensure_ascii=False, indent=2), encoding="utf-8")

    # --------------------------------------------------------------- definições
    def tab_settings(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        box, bl = card("Geral")
        f = QFormLayout()
        bl.addLayout(f)
        self.set_org = QLineEdit()
        f.addRow("Organização (capa dos relatórios):", self.set_org)
        self.set_ask = QCheckBox("Perguntar sempre o que fazer ao fechar a janela")
        f.addRow(self.set_ask)
        self.set_tray = QCheckBox("Ao fechar a janela (sem perguntar), manter a aplicação na bandeja para as rotinas continuarem a correr")
        f.addRow(self.set_tray)
        lay.addWidget(box)
        sbox, sv = card("Servidor de e-mail (SMTP)")
        sv.addWidget(hint("Necessário para enviar relatórios. No Gmail e no Outlook use uma palavra-passe de aplicação, não a da conta. "
                          f"A palavra-passe fica guardada só neste computador, em {storage.SETTINGS_FILE}."))
        sf = QFormLayout()
        self.set_host = QLineEdit()
        self.set_host.setPlaceholderText("smtp.gmail.com")
        self.set_port = QSpinBox()
        self.set_port.setMaximumWidth(140)
        self.set_port.setRange(1, 65535)
        self.set_sec = QComboBox()
        for key, label in (("starttls", "STARTTLS"), ("ssl", "SSL/TLS"), ("none", "Nenhuma")):
            self.set_sec.addItem(label, key)
        self.set_user = QLineEdit()
        self.set_pass = QLineEdit()
        self.set_pass.setEchoMode(QLineEdit.Password)
        self.set_from = QLineEdit()
        self.set_from.setPlaceholderText("footprint@exemplo.pt")
        for label, widget in (("Servidor:", self.set_host), ("Porta:", self.set_port), ("Segurança:", self.set_sec),
                              ("Utilizador:", self.set_user), ("Palavra-passe:", self.set_pass), ("Remetente:", self.set_from)):
            sf.addRow(label, widget)
        sv.addLayout(sf)
        lay.addWidget(sbox)
        obox, ol = card("Outputs dos comandos")
        ol.addWidget(hint("O output de cada comando/ferramenta (nmap, DNS, vulners…) fica guardado em texto, um ficheiro "
                          "por comando, numa pasta por fase (ip-discovery, dns, port-scan, vuln-lookup), dentro de "
                          "'command-output' na pasta escolhida. Vazio = pasta de dados da aplicação."))
        orow = QHBoxLayout()
        self.set_outdir = QLineEdit()
        self.set_outdir.setPlaceholderText(str(DATA_DIR))
        browse = QPushButton("Escolher…")
        browse.clicked.connect(self.choose_output_dir)
        open_out = QPushButton("Abrir pasta")
        open_out.clicked.connect(self.open_output_dir)
        orow.addWidget(self.set_outdir, 1)
        orow.addWidget(browse)
        orow.addWidget(open_out)
        ol.addLayout(orow)
        lay.addWidget(obox)
        vbox, vl = card("Vulnerabilidades: token do cvedetails.com")
        vl.addWidget(hint("Com o token, a análise de IP junta aos CVE os indicadores de exploração do cvedetails.com. Sem ele "
                          "continua a usar EPSS, CISA KEV e NVD, e o relatório leva só a ligação para cada CVE."))
        links = QLabel(f"<a href='{vuln_intel.CVEDETAILS_SITE_URL}'>Abrir cvedetails.com (criar conta / iniciar sessão)</a>"
                       f" · <a href='{vuln_intel.CVEDETAILS_DOCS_URL}'>documentação da API</a>")
        links.setOpenExternalLinks(True)
        links.setTextFormat(Qt.RichText)
        vl.addWidget(links)
        steps = QLabel("<ol style='margin:0'>" + "".join(f"<li>{x}</li>" for x in vuln_intel.CVEDETAILS_INSTRUCTIONS) + "</ol>")
        steps.setTextFormat(Qt.RichText)
        steps.setWordWrap(True)
        vl.addWidget(steps)
        vf = QFormLayout()
        self.set_cvd = QLineEdit()
        self.set_cvd.setEchoMode(QLineEdit.Password)
        self.set_cvd.setPlaceholderText("cole aqui o token")
        self.set_nvd = QLineEdit()
        self.set_nvd.setEchoMode(QLineEdit.Password)
        self.set_nvd.setPlaceholderText("opcional: nvd.nist.gov/developers/request-an-api-key")
        vf.addRow("Token do cvedetails.com:", self.set_cvd)
        vf.addRow("Chave da API da NVD:", self.set_nvd)
        vl.addLayout(vf)
        self.set_cvd_env = hint("")
        vl.addWidget(self.set_cvd_env)
        lay.addWidget(vbox)
        row = QHBoxLayout()
        save = primary("Guardar")
        save.clicked.connect(self.save_settings_form)
        test = QPushButton("Enviar e-mail de teste…")
        test.clicked.connect(self.test_email)
        row.addWidget(save)
        row.addWidget(test)
        row.addStretch(1)
        lay.addLayout(row)
        lay.addStretch(1)
        return scrollable(w)

    def load_settings_form(self) -> None:
        s = storage.load_settings()
        self.settings = s
        self.set_org.setText(s.get("organization", ""))
        self.set_tray.setChecked(bool(s.get("keep_in_tray", True)))
        self.set_ask.setChecked(bool(s.get("ask_on_close", True)))
        self.set_tray.setEnabled(self.tray is not None)
        self.set_ask.setEnabled(self.tray is not None)
        smtp = s["smtp"]
        self.set_host.setText(smtp.get("host", ""))
        self.set_port.setValue(int(smtp.get("port") or 587))
        self.set_sec.setCurrentIndex(max(0, self.set_sec.findData(smtp.get("security", "starttls"))))
        self.set_user.setText(smtp.get("username", ""))
        self.set_pass.setText(smtp.get("password", ""))
        self.set_from.setText(smtp.get("sender", ""))
        self.set_outdir.setText(s.get("output_dir", ""))
        vi = s.get("vuln_intel", {})
        self.set_cvd.setText(vi.get("cvedetails_token", ""))
        self.set_nvd.setText(vi.get("nvd_api_key", ""))
        self.set_cvd_env.setText("Nota: a variável de ambiente FOOTPRINT_CVEDETAILS_TOKEN está definida e tem prioridade "
                                 "sobre este campo." if os.environ.get("FOOTPRINT_CVEDETAILS_TOKEN") else "")

    def save_settings_form(self) -> bool:
        s = storage.load_settings()
        s["organization"] = self.set_org.text().strip()
        s["keep_in_tray"] = self.set_tray.isChecked()
        s["ask_on_close"] = self.set_ask.isChecked()
        s["smtp"] = {"host": self.set_host.text().strip(), "port": self.set_port.value(), "security": self.set_sec.currentData(),
                     "username": self.set_user.text().strip(), "password": self.set_pass.text(), "sender": self.set_from.text().strip()}
        s["output_dir"] = self.set_outdir.text().strip()
        s["vuln_intel"] = {**s.get("vuln_intel", {}), "cvedetails_token": self.set_cvd.text().strip(),
                           "nvd_api_key": self.set_nvd.text().strip()}
        storage.save_settings(s)
        self.settings = s
        self.load_report_options()
        self.info("Definições guardadas.")
        return True

    def choose_output_dir(self) -> None:
        name = QFileDialog.getExistingDirectory(self, "Pasta dos outputs dos comandos", self.set_outdir.text() or str(DATA_DIR))
        if name:
            self.set_outdir.setText(name)
            self.save_settings_form()

    def open_output_dir(self) -> None:
        self.save_settings_form()
        folder = cmdlog.base_dir()
        folder.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    # ------------------------------------------------------------------ avisos
    def notice(self, key: str, title: str, text: str, buttons: list[tuple[str, Any, Any]], icon=None) -> Any:
        """Caixa de aviso com 'Não mostrar novamente'. buttons: [(texto, valor, papel)]. Devolve o valor escolhido."""
        box = QMessageBox(self)
        box.setIcon(icon if icon is not None else QMessageBox.Information)
        box.setWindowTitle("Footprinting Helper")
        box.setTextFormat(Qt.RichText)
        box.setText(f"<b>{title}</b>")
        box.setInformativeText(text)
        dont = QCheckBox("Não mostrar novamente")
        box.setCheckBox(dont)
        mapping = {box.addButton(label, role): value for label, value, role in buttons}
        box.exec()
        if dont.isChecked():
            s = storage.load_settings()
            s["dismissed_notices"] = sorted(set(s.get("dismissed_notices", [])) | {key})
            storage.save_settings(s)
        return mapping.get(box.clickedButton())

    def maybe_ask_cvedetails_token(self) -> None:
        s = storage.load_settings()
        if (os.environ.get("FOOTPRINT_CVEDETAILS_TOKEN") or (s.get("vuln_intel") or {}).get("cvedetails_token")
                or vuln_intel.NOTICE_CVEDETAILS in s.get("dismissed_notices", [])):
            return
        steps = "".join(f"<li>{x}</li>" for x in vuln_intel.CVEDETAILS_INSTRUCTIONS)
        choice = self.notice(
            vuln_intel.NOTICE_CVEDETAILS, "Falta o token do cvedetails.com",
            "Sem token, a priorização das vulnerabilidades usa só EPSS, CISA KEV e NVD. Para juntar os dados do "
            f"cvedetails.com:<ol>{steps}</ol>",
            [("Ir para Definições", "go", QMessageBox.AcceptRole), ("Abrir cvedetails.com", "site", QMessageBox.ActionRole),
             ("Agora não", None, QMessageBox.RejectRole)])
        if choice == "site":
            QDesktopServices.openUrl(QUrl(vuln_intel.CVEDETAILS_SITE_URL))
        if choice in ("go", "site"):
            self.tabs.setCurrentIndex(self.tabs.titles.index("Definições"))

    def confirm_report_download(self) -> bool:
        """Aviso de falsos positivos antes de guardar/abrir um relatório com CVE (pode ser desligado)."""
        if not self.current_result or not vuln_intel.has_vulns(self.current_result):
            return True
        if vuln_intel.NOTICE_FALSE_POSITIVES in storage.load_settings().get("dismissed_notices", []):
            return True
        return self.notice(vuln_intel.NOTICE_FALSE_POSITIVES, "Antes de descarregar: possíveis falsos positivos",
                           vuln_intel.FALSE_POSITIVE_NOTICE,
                           [("Continuar", True, QMessageBox.AcceptRole), ("Cancelar", False, QMessageBox.RejectRole)],
                           QMessageBox.Warning) is True

    def test_email(self) -> None:
        self.save_settings_form()
        s = storage.load_settings()
        to, ok = QInputDialog.getText(self, "E-mail de teste", "Enviar para:", text=s["report"].get("email_to") or s["smtp"].get("sender", ""))
        if not ok or not to.strip():
            return
        fake = {"scan_id": "teste", "started_at": "-", "finished_at": "-", "targets": []}
        self.info("A enviar…")
        self.bridge.run(lambda: send_report(s["smtp"], to, fake, []),
                        lambda sent, err: self.error(str(err)) if err else self.info("E-mail de teste enviado."))


INSTANCE_NAME = "Footprint.Defensivo.instance"


def notify_running_instance() -> bool:
    """Pede à instância já aberta (talvez escondida na bandeja) que mostre a janela."""
    sock = QLocalSocket()
    sock.connectToServer(INSTANCE_NAME)
    if not sock.waitForConnected(500):
        return False
    sock.write(b"show")
    sock.waitForBytesWritten(500)
    sock.disconnectFromServer()
    return True


def listen_for_instances(on_show: Callable[[], None], parent: QObject) -> QLocalServer:
    QLocalServer.removeServer(INSTANCE_NAME)     # resto de uma sessão que terminou mal
    server = QLocalServer(parent)

    def on_connection() -> None:
        while server.hasPendingConnections():
            server.nextPendingConnection().close()
        on_show()

    server.newConnection.connect(on_connection)
    server.listen(INSTANCE_NAME)
    return server


def main() -> int:
    if sys.platform == "win32":
        try:   # para o ícone próprio aparecer na barra de tarefas, e não o do Python
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Footprint.Defensivo")
        except Exception:
            pass
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName("Footprinting Helper")
    app.setWindowIcon(app_icon())        # também nas caixas de aviso e de diálogo
    app._wheel_guard = WheelGuard(app)   # a roda do rato não muda listas nem números ao deslizar a página
    app.installEventFilter(app._wheel_guard)
    app.setQuitOnLastWindowClosed(False)
    apply_theme(app, storage.load_settings().get("theme", "dark") == "dark")
    # Duas instâncias correriam as mesmas rotinas duas vezes.
    lock = QLockFile(str(DATA_DIR / "footprint.lock"))
    lock.setStaleLockTime(0)
    if not lock.tryLock(100):
        if not notify_running_instance():        # a outra instância trouxe a janela para a frente
            QMessageBox.information(None, "Footprinting Helper", "O Footprinting Helper já está aberto. Procure o ícone na bandeja do sistema.")
        return 1
    scheduler.start()
    window = MainWindow(app)
    server = listen_for_instances(window.show_window, window)
    window.show()
    QTimer.singleShot(900, window.maybe_ask_cvedetails_token)
    code = app.exec()
    scheduler.shutdown()
    lock.unlock()
    return code


if __name__ == "__main__":
    sys.exit(main())
