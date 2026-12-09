"""Aplicação de janela (Qt). Usa o motor diretamente, sem servidor web nem browser."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
from html import escape as esc
from dataclasses import asdict
from datetime import date, datetime
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import (QEasingCurve, QEvent, QLockFile, QObject, QPoint, QPropertyAnimation, QRectF, QSize, Qt, QTime,
                            QTimer, QUrl, Signal)
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtGui import (QAction, QColor, QDesktopServices, QFont, QFontDatabase, QFontMetrics, QIcon, QKeySequence, QPainter,
                           QPalette, QPixmap, QShortcut, QTextCharFormat, QTextCursor)
from PySide6.QtWidgets import (QAbstractItemView, QAbstractSpinBox, QApplication, QCheckBox, QComboBox, QCommandLinkButton,
                               QDateEdit, QDialog,
                               QDialogButtonBox, QFileDialog, QFormLayout, QFrame, QGraphicsDropShadowEffect, QGridLayout, QGroupBox, QHBoxLayout,
                               QHeaderView, QInputDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow,
                               QMenu, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QScrollArea, QSizePolicy, QSpinBox, QStackedWidget,
                               QStyle, QSystemTrayIcon, QTableWidget, QTableWidgetItem, QTabWidget, QTextBrowser,
                               QTimeEdit, QVBoxLayout, QWidget)

from .. import __version__, storage
from ..config import DATA_DIR, MODULES, PortScanOptions, REPORT_LEVELS, REPORT_SECTIONS, report_level
from .. import cmdlog, tools_catalog
from ..engine import vuln_intel
from ..engine.email_analysis import analyze_email
from ..engine.provenance import finding_fact, finding_risk, refresh_findings
from ..engine.port_scan import PORT_PRESETS, RAJADA_WARNING, RISKY_PORTS, SCAN_TYPES, SCRIPT_LABELS, TIMING_LABELS, VULN_TODOS_WARNING, capabilities as port_scan_capabilities, preview_command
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
README = Path(__file__).resolve().parents[3] / "README.md"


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
    p.setBrush(QColor(THEMES[False]["accent"]))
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


# Identidade: a "carta de reconhecimento". Azul-petróleo para a estrutura e as ações; as gravidades (vermelho e
# âmbar) são as únicas cores quentes, para o olho ir direto ao que é preciso corrigir. "Baixa" é ardósia, não verde:
# continua a ser um achado, não um "está bem". Os mesmos valores estão na interface web e nos relatórios.
THEMES = {
    False: {"bg": "#eef2f1", "card": "#ffffff", "line": "#d8e0de", "ink": "#14211f", "muted": "#5d6e6b",
            "accent": "#0b7a75", "hover": "#086560", "soft": "#e0f0ee", "input": "#ffffff", "row": "#f5f8f7",
            "accent_ink": "#ffffff",
            "side": "#12302f", "side_ink": "#a9c2be", "side_sel": "#1c4543", "side_hover": "#173b39"},
    True: {"bg": "#0e1716", "card": "#152120", "line": "#253634", "ink": "#e3ecea", "muted": "#8fa3a0",
           "accent": "#4cc2b8", "hover": "#6fd3ca", "soft": "#173331", "input": "#0e1716", "row": "#1a2826",
           "accent_ink": "#062320",
           "side": "#0a1312", "side_ink": "#8fa3a0", "side_sel": "#173331", "side_hover": "#122220"},
}
SEV_COLORS_BY_THEME = {False: {"alta": "#c2341b", "media": "#a86200", "baixa": "#5f6f86"},
                       True: {"alta": "#ff8a70", "media": "#f2b54a", "baixa": "#9aa8bd"}}
SEV_COLORS = dict(SEV_COLORS_BY_THEME[False])   # atualizado por apply_theme()
THEME = dict(THEMES[False])                       # o tema em uso, também atualizado por apply_theme()
THEME_PREFS = [("light", "Claro"), ("dark", "Escuro"), ("system", "Sistema")]


def theme_pref(settings: dict[str, Any] | None = None) -> str:
    """A preferência gravada: 'light', 'dark' ou 'system' (seguir o sistema operativo)."""
    pref = (settings if settings is not None else storage.load_settings()).get("theme", "dark")
    return pref if pref in ("light", "dark", "system") else "dark"


def resolve_dark(pref: str, app: QApplication | None = None) -> bool:
    if pref != "system":
        return pref == "dark"
    app = app or QApplication.instance()
    try:
        return app.styleHints().colorScheme() == Qt.ColorScheme.Dark
    except Exception:                 # Qt sem a API ou plataforma que não informa o esquema
        return False


def icon_font() -> str | None:
    """A fonte de ícones do Windows, se existir; noutros sistemas os menus ficam só com texto."""
    families = set(QFontDatabase.families())
    return next((f for f in ("Segoe Fluent Icons", "Segoe MDL2 Assets") if f in families), None)
SEV_POINTS = {"alta": 15, "media": 6, "baixa": 2}   # o mesmo peso que engine/scan.py usa na pontuação
# (fundo claro, texto claro, fundo escuro, texto escuro)
BADGE_COLORS = {"alta": ("#fbe3dd", "#a82a14", "#4a1a10", "#ff9c85"), "media": ("#fbecd2", "#8a5000", "#43300d", "#f2b54a"),
                "baixa": ("#e6eaf0", "#46546a", "#262f3b", "#b3bfd1"), "ok": ("#dcefec", "#0a6762", "#14332f", "#7fd8cf"),
                "info": ("#dcefec", "#0a6762", "#14332f", "#7fd8cf"), "off": ("#e8ecec", "#56635f", "#253634", "#9aaaa6")}
BADGES = {"Alta": "alta", "Média": "media", "Baixa": "baixa", "Concluída": "ok", "Ativa": "ok", "Falhou": "alta",
          "A correr…": "info", "Em pausa": "off"}
# Nomes legíveis dos passos (o identificador técnico aparece em segundo plano).
STEP_NAMES = {"http": "Cabeçalhos HTTP", "tech": "Tecnologias", "source": "Código-fonte", "urls": "URLs e ficheiros",
              "crawler": "Crawler e documentos", "dns": "DNS", "active": "Ficheiros públicos do servidor",
              "ports": "Portas (análise de IP)", "whois": "WHOIS do domínio", "rede": "Rede (dono dos IPs e network range)",
              "motores": "Motores de pesquisa (Shodan)", "competitiva": "Informação competitiva",
              "relatorio": "Relatório", "e-mail": "Envio por e-mail", "portas": "Portas",
              "bloqueio": "Bloqueio do IP", "aviso": "Aviso", "rest": "API REST (WordPress)",
              "rest_api": "API REST (WordPress)"}
FINAL_STEPS = ("relatorio", "e-mail", "portas")    # chaves de progresso que não são alvos


def step_text(target: str, message: str) -> str:
    """ "crawler: nível 1, 28 páginas" -> "exemplo.pt · Crawler e documentos: nível 1, 28 páginas"."""
    if target in FINAL_STEPS:
        return f"{STEP_NAMES[target]}: {message}"
    name, sep, rest = message.partition(": ")
    return f"{target} · {STEP_NAMES.get(name, name)}: {rest}" if sep else f"{target}: {message}"


def job_step_counts(job: dict[str, Any]) -> tuple[int, int]:
    states = [s for steps in [*job.get("steps", {}).values(), job.get("final_steps", {})] for s in steps.values()]
    return sum(s == "concluído" for s in states), len(states)


def job_progress_widget(job: dict[str, Any], inset: bool = True) -> QWidget:
    """Barra fina com a percentagem e as etapas por baixo; sem etapas conhecidas (varrimento de IP) fica animada."""
    holder = QWidget()
    lay = QVBoxLayout(holder)
    lay.setContentsMargins(*((8, 10, 8, 4) if inset else (0, 4, 0, 2)))
    lay.setSpacing(4)
    bar = QProgressBar()
    bar.setObjectName("jobBar")
    bar.setTextVisible(False)
    meta = QLabel()
    meta.setObjectName("rowMeta")
    if "percent" in job:
        bar.setRange(0, 100)
        bar.setValue(job["percent"])
        done, total = job_step_counts(job)
        meta.setText(f"{job['percent']}%  ·  {done} de {total} etapas")
    else:
        bar.setRange(0, 0)
        meta.setText("A correr…")
    lay.addWidget(bar)
    lay.addWidget(meta)
    holder.setMinimumWidth(190)
    return holder


class JobStepsDialog(QDialog):
    """Mostra, em tempo real, as etapas de uma análise em segundo plano: feitas, a correr e por fazer, mais o registo."""

    MARKS = {"concluído": ("✓", "accent"), "a correr": ("●", "accent"), "pendente": ("○", "muted")}

    def __init__(self, parent: QWidget | None, job_id: str, open_result: Callable[[str], None]) -> None:
        super().__init__(parent)
        self.job_id = job_id
        self.open_result = open_result
        self.setWindowTitle("Etapas da análise")
        self.setObjectName("settingsDialog")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 16)
        lay.setSpacing(8)
        self.title = QLabel()
        self.title.setObjectName("cardTitle")
        self.title.setTextFormat(Qt.PlainText)
        lay.addWidget(self.title)
        self.bar = QProgressBar()
        self.bar.setObjectName("jobBar")
        self.bar.setTextVisible(False)
        lay.addWidget(self.bar)
        self.summary = QLabel()
        self.summary.setObjectName("rowMeta")
        lay.addWidget(self.summary)
        self.steps = QLabel()
        self.steps.setTextFormat(Qt.RichText)
        self.steps.setAlignment(Qt.AlignLeft | Qt.AlignTop)
        self.steps.setWordWrap(True)
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.NoFrame)
        area.setWidget(self.steps)
        lay.addWidget(area, 1)
        log_title = QLabel("Registo")
        log_title.setObjectName("rowTitle")
        lay.addWidget(log_title)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumHeight(150)
        lay.addWidget(self.log)
        row = QHBoxLayout()
        row.addStretch(1)
        self.result_btn = QPushButton("Ver resultado")
        self.result_btn.clicked.connect(self._open)
        row.addWidget(self.result_btn)
        close = QPushButton("Fechar")
        close.clicked.connect(self.close)
        row.addWidget(close)
        lay.addLayout(row)
        self._last = None
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(700)
        self.resize(560, 620)
        self.refresh()

    def job(self) -> dict[str, Any] | None:
        return jobs.jobs.get(self.job_id)

    def _open(self) -> None:
        job = self.job()
        if job and job.get("scan_id"):
            self.open_result(job["scan_id"])
            self.close()

    def _line(self, key: str, state: str, detail: str = "") -> str:
        mark, color = self.MARKS.get(state, ("○", "muted"))
        name = esc(STEP_NAMES.get(key, key))
        if state == "a correr":
            name = f"<b>{name}</b>" + (f" <span style='color:{THEME['muted']}'>· {esc(detail)}</span>" if detail else "")
        elif state == "pendente":
            name = f"<span style='color:{THEME['muted']}'>{name}</span>"
        return (f"<tr><td style='color:{THEME[color]}; padding:3px 10px 3px 0; font-weight:700'>{mark}</td>"
                f"<td style='padding:3px 0'>{name}</td></tr>")

    def refresh(self) -> None:
        job = self.job()
        if job is None:
            return
        key = (job["status"], job.get("percent"), len(job.get("log", [])), THEME["accent"])
        if key == self._last:
            return
        self._last = key
        running = job["status"] == "a correr"
        self.title.setText(", ".join(job["targets"]))
        if "percent" in job:
            self.bar.setRange(0, 100)
            self.bar.setValue(job["percent"])
            done, total = job_step_counts(job)
            summary = f"{job['percent']}%  ·  {done} de {total} etapas concluídas"
        else:
            self.bar.setRange(0, 0 if running else 100)
            self.bar.setValue(100)
            summary = ""
        state = {"a correr": "A correr", "concluida": "Concluída", "falhou": "Falhou"}.get(job["status"], job["status"])
        if job.get("error"):
            state += f": {job['error']}"
        self.summary.setText(f"{state}  ·  {summary}" if summary else state)
        html = []
        for target, steps in job.get("steps", {}).items():
            current = job["progress"].get(target, "")
            html.append(f"<p style='margin:10px 0 2px 0'><b>{esc(target)}</b></p><table>")
            for m, st in steps.items():
                name, _, rest = current.partition(": ")
                html.append(self._line(m, st, rest if name == m else ""))
            html.append("</table>")
        if job.get("final_steps"):
            html.append("<p style='margin:10px 0 2px 0'><b>No fim</b></p><table>")
            for m, st in job["final_steps"].items():
                html.append(self._line(m, st, job["progress"].get(m, "")))
            html.append("</table>")
        if not html:
            html.append(esc(job["progress"].get("portas", "") or "A começar…"))
        self.steps.setText("".join(html))
        self.log.setPlainText("\n".join(job.get("log", [])))
        self.log.verticalScrollBar().setValue(self.log.verticalScrollBar().maximum())
        self.result_btn.setEnabled(not running and bool(job.get("scan_id")))
        if not running:
            self.timer.stop()


def _ui_icons(dark: bool) -> tuple[str, str]:
    """Desenha o visto das caixas e a seta das listas; o QSS só aceita imagens em ficheiro."""
    from PySide6.QtCore import QPointF
    from PySide6.QtGui import QPen
    folder = DATA_DIR / "ui"
    folder.mkdir(parents=True, exist_ok=True)
    out = []
    for name, color, points in (("check", THEMES[dark]["accent_ink"], [(7, 16), (13, 22), (25, 9)]),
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
    SEV_COLORS.update(SEV_COLORS_BY_THEME[dark])
    THEME.update(THEMES[dark])
    c["sev_alta"], c["sev_media"], c["sev_baixa"] = SEV_COLORS["alta"], SEV_COLORS["media"], SEV_COLORS["baixa"]
    c["warn_bg"] = BADGE_COLORS["media"][2 if dark else 0]       # âmbar suave: chama a atenção sem gritar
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
    pal.setColor(QPalette.HighlightedText, QColor(c["accent_ink"]))
    pal.setColor(QPalette.Link, QColor(c["accent"]))            # ligações legíveis nos dois temas
    pal.setColor(QPalette.LinkVisited, QColor(c["accent"]))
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
QLabel#scoreValue {{ font-size:44px; font-weight:700; }}
QLabel#scoreCaption {{ color:{muted}; font-size:13px; }}
QLabel#groupTitle {{ font-size:13px; font-weight:600; color:{muted}; padding-top:8px; }}
QLabel#emptyState {{ color:{muted}; padding:18px 4px; }}
QPushButton {{ background:{card}; color:{ink}; border:1px solid {line}; border-radius:8px; padding:7px 14px; }}
QPushButton:hover {{ border-color:{accent}; color:{accent}; }}
QPushButton:pressed {{ background:{soft}; }}
QPushButton:disabled {{ color:{muted}; border-color:{line}; }}
QPushButton#primary {{ background:{accent}; color:{accent_ink}; border:0; font-weight:600; padding:9px 20px; }}
QPushButton#primary:hover {{ background:{hover}; color:{accent_ink}; }}
QPushButton#primary:disabled {{ background:{line}; color:{muted}; }}
QPushButton#danger:hover {{ border-color:{sev_alta}; color:{sev_alta}; }}
QPushButton#pill {{ border-radius:14px; min-height:18px; padding:5px 14px; background:{input}; }}
QPushButton#pill:checked {{ background:{accent}; border-color:{accent}; color:{accent_ink}; font-weight:600; }}
QLineEdit, QPlainTextEdit, QComboBox, QSpinBox, QTimeEdit, QDateEdit {{ background:{input}; color:{ink}; border:1px solid {line};
    border-radius:8px; padding:7px 9px; selection-background-color:{accent}; selection-color:{accent_ink}; }}
QLineEdit:disabled, QPlainTextEdit:disabled, QComboBox:disabled, QSpinBox:disabled {{ background:{row}; color:{muted}; }}
QCheckBox:disabled {{ color:{muted}; }}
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
QHeaderView::section {{ background:transparent; color:{muted}; border:0; border-bottom:1px solid {line}; padding:8px; font-size:12.5px; font-weight:600; }}
QTableCornerButton::section {{ background:transparent; border:0; }}
QListWidget {{ background:transparent; border:0; outline:0; }}
QListWidget::item {{ padding:10px 10px; border-radius:8px; color:{ink}; }}
QListWidget::item:hover {{ background:{row}; }}
QListWidget::item:selected {{ background:{soft}; color:{ink}; }}
QListWidget#flowList::item:disabled {{ color:{muted}; background:transparent; padding:14px 10px 4px 10px; font-weight:600; }}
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
QPushButton#accountBtn {{ text-align:left; padding:0; border:0; border-radius:10px; background:transparent; min-height:52px; }}
QPushButton#accountBtn:hover, QPushButton#accountBtn:checked {{ background:{side_hover}; border:0; }}
QPushButton#accountBtn:focus {{ background:{side_sel}; }}
QLabel#avatar {{ background:{accent}; color:{accent_ink}; border-radius:16px; font-weight:700; font-size:14px; }}
QLabel#accountName {{ color:#ffffff; font-weight:600; font-size:13px; }}
QLabel#accountSub {{ color:{side_ink}; font-size:11px; }}
QLabel#accountChevron {{ color:{side_ink}; font-size:12px; }}
QFrame#accountMenu {{ background:{card}; border:1px solid {line}; border-radius:12px; }}
QLabel#menuHeadStrong {{ color:{ink}; font-weight:600; font-size:13px; }}
QLabel#menuHead {{ color:{muted}; font-size:12px; }}
QPushButton#menuItem {{ text-align:left; padding:0; border:0; border-radius:8px; background:transparent; min-height:34px; }}
QPushButton#menuItem:hover, QPushButton#menuItem:focus {{ background:{soft}; border:0; }}
QLabel#menuIcon {{ color:{muted}; font-size:14px; }}
QLabel#menuText {{ color:{ink}; font-size:13.5px; }}
QLabel#menuKey {{ color:{muted}; font-size:12px; }}
QFrame#menuSep {{ background:{line}; border:0; }}
QFrame#segment {{ background:{row}; border:1px solid {line}; border-radius:9px; }}
QPushButton#segBtn {{ border:0; border-radius:7px; padding:4px 10px; background:transparent; color:{muted}; font-size:12.5px; }}
QPushButton#segBtn:hover {{ color:{ink}; border:0; }}
QPushButton#segBtn:checked {{ background:{card}; color:{ink}; font-weight:600; }}
QLabel#homeHello {{ color:{muted}; font-size:15px; }}
QLabel#homeAsk {{ font-size:30px; font-weight:700; }}
QLineEdit#homeTarget {{ font-size:16px; padding:10px 14px; border-radius:10px; }}
QFrame#homeRow {{ background:transparent; border:0; border-bottom:1px solid {line}; border-radius:0; }}
QFrame#homeRow:hover, QFrame#homeRow:focus {{ background:{row}; }}
QLabel#rowTitle {{ font-weight:600; font-size:14px; }}
QLabel#rowMeta {{ color:{muted}; font-size:12.5px; }}
QProgressBar#jobBar {{ background:{line}; border:0; border-radius:4px; min-height:8px; max-height:8px; }}
QProgressBar#jobBar::chunk {{ background:{accent}; border-radius:4px; }}
QLabel#score_alta {{ color:{sev_alta}; font-weight:700; font-size:15px; }}
QLabel#score_media {{ color:{sev_media}; font-weight:700; font-size:15px; }}
QLabel#score_baixa {{ color:{sev_baixa}; font-weight:700; font-size:15px; }}
QPushButton#link {{ border:0; background:transparent; color:{accent}; padding:2px 0; text-align:left; }}
QPushButton#link:hover {{ color:{hover}; text-decoration:underline; border:0; }}
QDialog#settingsDialog {{ background:{bg}; }}
QListWidget#settingsNav {{ background:{card}; border:0; border-right:1px solid {line}; padding:14px 8px; }}
QListWidget#settingsNav::item {{ padding:9px 12px; margin:1px 0; }}
QListWidget#settingsNav::item:selected {{ background:{soft}; color:{ink}; font-weight:600; }}
QLabel#dialogTitle {{ font-size:20px; font-weight:700; }}
QFrame#dialogFoot {{ background:{card}; border:0; border-top:1px solid {line}; }}
QPushButton#themeCard {{ background:{card}; border:2px solid {line}; border-radius:12px; padding:0; }}
QPushButton#themeCard:hover {{ border-color:{muted}; color:{ink}; }}
QPushButton#themeCard:checked {{ border-color:{accent}; }}
QPushButton#optionCard {{ background:{card}; border:2px solid {line}; border-radius:12px; padding:0; text-align:left; }}
QPushButton#optionCard:hover {{ border-color:{muted}; color:{ink}; }}
QPushButton#optionCard:checked {{ border-color:{accent}; background:{soft}; }}
QPushButton#optionCard:focus {{ border-color:{accent}; }}
QLabel#optTitle {{ font-size:14px; font-weight:600; color:{ink}; }}
QLabel#optDesc {{ font-size:12.5px; color:{muted}; }}
QLabel#optSteps {{ font-size:12px; color:{ink}; }}
QLabel#tagWarn {{ font-size:12px; font-weight:600; color:{sev_media}; }}
QLabel#tagCalm {{ font-size:12px; color:{muted}; }}
QPushButton#disclosure {{ border:0; background:transparent; text-align:left; font-weight:600; color:{ink}; padding:6px 0; }}
QPushButton#disclosure:hover {{ color:{accent}; border:0; }}
QLabel#inlineError {{ color:{sev_alta}; font-size:13px; }}
QLabel#inlineOk {{ color:{accent}; font-size:13px; }}
QLabel#inlineWarn {{ color:{ink}; background:{warn_bg}; border:0; border-left:3px solid {sev_media}; border-radius:6px;
                     font-size:13px; }}
QCheckBox#authFlag::indicator {{ border:2px solid {sev_media}; }}
QLabel#authText {{ color:{ink}; }}
QLabel#detailTitle {{ font-size:15px; font-weight:600; }}
QLabel#detailHead {{ font-size:12.5px; font-weight:600; color:{muted}; padding-top:6px; }}
QFrame#detailPane {{ background:{row}; border:1px solid {line}; border-radius:10px; }}
QFrame#warnbox {{ background:{soft}; border:1px solid {line}; border-radius:10px; }}
QLabel#resTitle {{ font-size:24px; font-weight:700; }}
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
    # Quando fica escolhido o texto passa a negrito (mais largo): reservar já essa largura para não cortar.
    f = QFont(b.font())
    f.setWeight(QFont.DemiBold)
    b.setMinimumWidth(QFontMetrics(f).horizontalAdvance(text) + 34)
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
        self.extra: dict[str, int] = {}   # páginas sem botão na barra lateral (abertas pelo menu de conta)

    def _page(self, widget: QWidget, title: str, subtitle: str, header: bool) -> int:
        flatten(widget)
        page = QWidget()
        page.setObjectName("content")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(30, 24, 30, 18)
        lay.setSpacing(4)
        if header:                    # a página inicial desenha o seu próprio topo
            head = QLabel(title)
            head.setObjectName("pageTitle")
            lay.addWidget(head)
            sub = QLabel(subtitle)
            sub.setObjectName("pageSub")
            sub.setWordWrap(True)
            lay.addWidget(sub)
            lay.addSpacing(12)
        lay.addWidget(widget, 1)
        return self.stack.addWidget(page)

    def addTab(self, widget: QWidget, title: str, subtitle: str = "", header: bool = True) -> None:  # noqa: N802
        index = self._page(widget, title, subtitle, header)
        btn = QPushButton(title)
        btn.setObjectName("nav")
        btn.setCheckable(True)
        btn.setAutoExclusive(True)
        btn.setCursor(Qt.PointingHandCursor)
        btn.clicked.connect(lambda _=False, i=index: self.setCurrentIndex(i))
        self.sidebar_layout.addWidget(btn)
        self.buttons.append(btn)
        self.titles.append(title)

    def addPage(self, widget: QWidget, title: str, subtitle: str = "") -> None:  # noqa: N802
        """Página fora da barra lateral (Ajuda, Ferramentas usadas): não conta como separador."""
        self.extra[title] = self._page(widget, title, subtitle, True)

    def showPage(self, title: str) -> None:  # noqa: N802
        for b in self.buttons:              # nenhum separador fica marcado enquanto se vê uma página extra
            b.setAutoExclusive(False)
            b.setChecked(False)
            b.setAutoExclusive(True)
        self.stack.setCurrentIndex(self.extra[title])

    def currentPage(self) -> str:  # noqa: N802
        index = self.stack.currentIndex()
        return next((t for t, i in self.extra.items() if i == index), None) or self.titles[index]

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


def _passive(widget: QWidget) -> QWidget:
    """Rótulos dentro de botões: os cliques passam para o botão."""
    widget.setAttribute(Qt.WA_TransparentForMouseEvents)
    return widget


def _label(text: str, name: str) -> QLabel:
    lab = QLabel(text)
    lab.setObjectName(name)
    return _passive(lab)


class ClickableRow(QFrame):
    """Linha da página inicial: abre com clique, Enter ou espaço."""
    clicked = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("homeRow")
        self.setAttribute(Qt.WA_Hover)
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802
        if event.button() == Qt.LeftButton and self.rect().contains(event.position().toPoint()):
            self.clicked.emit()

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.key() in (Qt.Key_Return, Qt.Key_Enter, Qt.Key_Space):
            self.clicked.emit()
        else:
            super().keyPressEvent(event)


class AccountButton(QPushButton):
    """Canto inferior esquerdo: organização + versão; abre o menu das definições."""

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("accountBtn")
        self.setCheckable(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip("Definições, tema e sair")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 8, 10, 8)
        lay.setSpacing(10)
        self.avatar = _label("F", "avatar")
        self.avatar.setFixedSize(32, 32)
        self.avatar.setAlignment(Qt.AlignCenter)
        col = QVBoxLayout()
        col.setSpacing(0)
        self.name = _label("", "accountName")
        self.sub = _label(f"v{__version__} · definições", "accountSub")
        col.addWidget(self.name)
        col.addWidget(self.sub)
        icons = icon_font()
        chevron = _label("" if icons else "▴", "accountChevron")
        if icons:
            chevron.setFont(QFont(icons, 9))
        lay.addWidget(self.avatar)
        lay.addLayout(col, 1)
        lay.addWidget(chevron)

    def set_identity(self, organization: str) -> None:
        org = organization.strip()
        self.avatar.setText((org or "Footprinting Helper")[0].upper())
        metrics = QFontMetrics(self.name.font())
        self.name.setText(metrics.elidedText(org or "Footprinting Helper", Qt.ElideRight, 150))
        self.setAccessibleName(f"Conta e definições: {org or 'Footprinting Helper'}")


class AccountMenu(QWidget):
    """Menu flutuante por cima do botão de conta: Definições, Tema, Ajuda, Ferramentas usadas e Sair. Fecha com Esc ou clique fora."""
    closed = Signal()

    def __init__(self, window: "MainWindow") -> None:
        super().__init__(window, Qt.Popup | Qt.FramelessWindowHint | Qt.NoDropShadowWindowHint)
        self.window_ = window
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setAttribute(Qt.WA_NoMouseReplay)       # o clique que fecha o menu não o volta a abrir
        outer = QVBoxLayout(self)
        outer.setContentsMargins(14, 14, 14, 14)     # espaço para a sombra
        self.frame = QFrame()
        self.frame.setObjectName("accountMenu")
        self.frame.setFixedWidth(304)
        self.frame.setFocusPolicy(Qt.StrongFocus)
        shadow = QGraphicsDropShadowEffect(self.frame)
        shadow.setBlurRadius(28)
        shadow.setOffset(0, 6)
        shadow.setColor(QColor(0, 0, 0, 70))
        self.frame.setGraphicsEffect(shadow)
        outer.addWidget(self.frame)
        lay = QVBoxLayout(self.frame)
        lay.setContentsMargins(6, 10, 6, 6)
        lay.setSpacing(1)
        self.icons = icon_font()

        head = QVBoxLayout()
        head.setContentsMargins(10, 0, 10, 8)
        head.setSpacing(1)
        self.head_name = QLabel()
        self.head_name.setObjectName("menuHeadStrong")
        head.addWidget(self.head_name)
        head.addWidget(_label("Os dados ficam só neste computador.", "menuHead"))
        lay.addLayout(head)
        lay.addWidget(self._sep())
        lay.addWidget(self._item("", "Definições", "Ctrl+,", lambda: self._run(window.open_settings)))

        theme_row = QWidget()
        tl = QHBoxLayout(theme_row)
        tl.setContentsMargins(10, 4, 6, 4)
        tl.setSpacing(10)
        tl.addWidget(self._icon(""))
        tl.addWidget(_label("Tema", "menuText"))
        tl.addStretch(1)
        segment = QFrame()
        segment.setObjectName("segment")
        sl = QHBoxLayout(segment)
        sl.setContentsMargins(2, 2, 2, 2)
        sl.setSpacing(2)
        self.theme_buttons: dict[str, QPushButton] = {}
        for key, label in THEME_PREFS:
            b = QPushButton(label)
            b.setObjectName("segBtn")
            b.setCheckable(True)
            b.setAutoExclusive(True)
            b.setCursor(Qt.PointingHandCursor)
            b.setToolTip("Seguir o tema do sistema operativo" if key == "system" else f"Tema {label.lower()}")
            b.clicked.connect(lambda _=False, k=key: window.set_theme(k))
            sl.addWidget(b)
            self.theme_buttons[key] = b
        tl.addWidget(segment)
        lay.addWidget(theme_row)
        lay.addWidget(self._item("", "Ajuda", "", lambda: self._run(window.open_help)))
        lay.addWidget(self._item("", "Ferramentas usadas", "", lambda: self._run(window.open_tools)))
        lay.addWidget(self._sep())
        lay.addWidget(self._item("", "Sair", "", lambda: self._run(window.quit)))
        self.anim = QPropertyAnimation(self, b"windowOpacity", self)
        self.anim.setDuration(120)
        self.anim.setEasingCurve(QEasingCurve.OutCubic)

    def _sep(self) -> QFrame:
        line = QFrame()
        line.setObjectName("menuSep")
        line.setFixedHeight(1)
        wrap = QWidget()
        wl = QVBoxLayout(wrap)
        wl.setContentsMargins(4, 5, 4, 5)
        wl.addWidget(line)
        return wrap

    def _icon(self, glyph: str) -> QLabel:
        lab = _label(glyph if self.icons else "", "menuIcon")
        if self.icons:
            lab.setFont(QFont(self.icons, 11))
        lab.setFixedWidth(18 if self.icons else 0)
        return lab

    def _item(self, glyph: str, text: str, key: str, slot: Callable[[], None]) -> QPushButton:
        b = QPushButton()
        b.setObjectName("menuItem")
        b.setCursor(Qt.PointingHandCursor)
        b.setAccessibleName(text)
        lay = QHBoxLayout(b)
        lay.setContentsMargins(10, 0, 10, 0)
        lay.setSpacing(10)
        lay.addWidget(self._icon(glyph))
        lay.addWidget(_label(text, "menuText"), 1)
        if key:
            lay.addWidget(_label(key, "menuKey"))
        b.clicked.connect(slot)
        return b

    def _run(self, fn: Callable[[], Any]) -> None:
        self.close()
        QTimer.singleShot(0, fn)

    def sync(self, organization: str, pref: str) -> None:
        self.head_name.setText(organization.strip() or "Footprinting Helper")
        if pref in self.theme_buttons:
            self.theme_buttons[pref].setChecked(True)

    def popup_above(self, anchor: QWidget) -> None:
        self.adjustSize()
        margin = self.layout().contentsMargins()
        top_left = anchor.mapToGlobal(QPoint(0, 0))
        x = top_left.x() - margin.left()
        y = top_left.y() - self.height() + margin.bottom() - 6
        screen = anchor.screen().availableGeometry() if anchor.screen() else None
        if screen is not None:
            y = max(screen.top(), y)
        self.move(x, y)
        animate = QApplication.isEffectEnabled(Qt.UI_AnimateMenu)
        self.setWindowOpacity(0.0 if animate else 1.0)
        self.show()
        self.frame.setFocus()
        if animate:
            self.anim.setStartValue(0.0)
            self.anim.setEndValue(1.0)
            self.anim.start()

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.key() == Qt.Key_Escape:
            self.close()
        elif event.key() == Qt.Key_Down:
            self.focusNextChild()
        elif event.key() == Qt.Key_Up:
            self.focusPreviousChild()
        else:
            super().keyPressEvent(event)

    def hideEvent(self, event) -> None:  # noqa: N802
        super().hideEvent(event)
        self.closed.emit()


class ThemePreview(QWidget):
    """Miniatura da janela pintada com as cores do tema (None = metade clara, metade escura)."""

    def __init__(self, dark: bool | None) -> None:
        super().__init__()
        self.dark = dark
        self.setFixedSize(156, 92)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)

    @staticmethod
    def _paint(p: QPainter, r: QRectF, c: dict[str, str]) -> None:
        p.setBrush(QColor(c["bg"]))
        p.drawRoundedRect(r, 8, 8)
        side = QRectF(r.left(), r.top(), r.width() * 0.28, r.height())
        p.setBrush(QColor(c["side"]))
        p.drawRoundedRect(side, 8, 8)
        p.drawRect(QRectF(side.right() - 8, side.top(), 8, side.height()))
        p.setBrush(QColor(c["side_sel"]))
        p.drawRoundedRect(QRectF(side.left() + 6, side.top() + 22, side.width() - 12, 8), 3, 3)
        cardr = QRectF(side.right() + 10, r.top() + 14, r.width() - side.width() - 20, r.height() - 28)
        p.setBrush(QColor(c["card"]))
        p.setPen(QColor(c["line"]))
        p.drawRoundedRect(cardr, 6, 6)
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(c["ink"]))
        p.drawRoundedRect(QRectF(cardr.left() + 8, cardr.top() + 10, cardr.width() * 0.55, 6), 3, 3)
        p.setBrush(QColor(c["muted"]))
        p.drawRoundedRect(QRectF(cardr.left() + 8, cardr.top() + 22, cardr.width() * 0.75, 4), 2, 2)
        p.setBrush(QColor(c["accent"]))
        p.drawRoundedRect(QRectF(cardr.left() + 8, cardr.bottom() - 16, 34, 9), 4, 4)

    def paintEvent(self, _event) -> None:  # noqa: N802
        from PySide6.QtGui import QPainterPath, QPolygonF
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(Qt.NoPen)
        r = QRectF(self.rect()).adjusted(1, 1, -1, -1)
        if self.dark is None:
            self._paint(p, r, THEMES[False])
            clip = QPainterPath()
            clip.addPolygon(QPolygonF([QPoint(int(r.width() * 0.62), 0), QPoint(int(r.right()) + 1, 0),
                                       QPoint(int(r.right()) + 1, int(r.bottom()) + 1), QPoint(int(r.width() * 0.38), int(r.bottom()) + 1)]))
            p.setClipPath(clip)
            self._paint(p, r, THEMES[True])
        else:
            self._paint(p, r, THEMES[self.dark])
        p.end()


class ThemeCard(QPushButton):
    def __init__(self, key: str, label: str) -> None:
        super().__init__()
        self.key = key
        self.setObjectName("themeCard")
        self.setCheckable(True)
        self.setAutoExclusive(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setAccessibleName(f"Tema {label.lower()}")
        self.setFixedSize(176, 136)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 10, 10, 8)
        lay.setSpacing(8)
        lay.addWidget(ThemePreview({"light": False, "dark": True}.get(key)), 0, Qt.AlignHCenter)
        lay.addWidget(_label(label, "menuText"), 0, Qt.AlignHCenter)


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
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.verticalHeader().setMinimumSectionSize(40)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setSelectionMode(QAbstractItemView.SingleSelection)
    t.setShowGrid(False)
    t.setFocusPolicy(Qt.NoFocus)
    t.setFrameShape(QFrame.NoFrame)
    t.setWordWrap(True)
    t.setTextElideMode(Qt.ElideNone)          # texto completo, com quebra de linha (nunca "…")
    t.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
    h = t.horizontalHeader()
    h.sectionResized.connect(lambda *_: t.resizeRowsToContents())
    h.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
    h.setHighlightSections(False)
    h.setSectionResizeMode(QHeaderView.ResizeToContents)
    for column in (stretch if isinstance(stretch, list) else [stretch if stretch >= 0 else len(headers) - 1]):
        h.setSectionResizeMode(column, QHeaderView.Stretch)
    return t


def badge(text: str, kind: str) -> tuple[QWidget, int]:
    holder = QWidget()
    lay = QHBoxLayout(holder)
    lay.setContentsMargins(8, 5, 8, 0)
    lab = QLabel(text)
    lab.setObjectName(f"badge_{kind}")
    lab.setAlignment(Qt.AlignCenter)
    f = lab.font()
    f.setPixelSize(12)
    f.setBold(True)
    width = QFontMetrics(f).horizontalAdvance(text) + 24
    lab.setFixedSize(width, 22)
    lay.addWidget(lab, 0, Qt.AlignLeft | Qt.AlignTop)
    return holder, width + 22


class ExposureBar(QWidget):
    """Barra da pontuação de exposição, dividida pelos pontos que vêm de cada gravidade.

    O comprimento preenchido é a pontuação (0 a 100). Se os achados somarem mais de 100 pontos, a barra
    enche e os segmentos ficam proporcionais à soma, para se ver de onde vem a maior parte do risco."""

    def __init__(self) -> None:
        super().__init__()
        self.counts: dict[str, int] = {}
        self.setFixedHeight(16)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def set_counts(self, counts: dict[str, int]) -> None:
        self.counts = dict(counts)
        self.update()

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(Qt.NoPen)
        r = self.rect()
        radius = r.height() / 2
        p.setBrush(QColor(THEME["line"]))
        p.drawRoundedRect(r, radius, radius)
        points = {k: self.counts.get(k, 0) * SEV_POINTS[k] for k in SEV_POINTS}
        total = sum(points.values())
        if total:
            from PySide6.QtGui import QPainterPath
            clip = QPainterPath()
            clip.addRoundedRect(r, radius, radius)
            p.setClipPath(clip)
            scale = r.width() / max(total, 100)
            x = float(r.left())
            for key in ("alta", "media", "baixa"):
                w = points[key] * scale
                if w > 0:
                    p.setBrush(QColor(SEV_COLORS[key]))
                    p.drawRect(int(round(x)), r.top(), int(round(x + w)) - int(round(x)), r.height())
                    x += w
        p.end()


FORM_LABEL_WIDTH = 170
FORM_FIELD_MAX = 560


def align_forms(root: QWidget) -> None:
    """Uma só grelha para todos os formulários: a coluna dos rótulos tem a mesma largura em todos os cartões e os
    campos de texto/listas não esticam até à largura toda (um nome de servidor não precisa de 800 px)."""
    for form in root.findChildren(QFormLayout):
        form.setLabelAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        form.setHorizontalSpacing(14)
        form.setVerticalSpacing(10)
        for row in range(form.rowCount()):
            label = form.itemAt(row, QFormLayout.LabelRole)
            field = form.itemAt(row, QFormLayout.FieldRole)
            if label is not None and label.widget() is not None:
                label.widget().setMinimumWidth(FORM_LABEL_WIDTH)
            w = field.widget() if field is not None else None
            if isinstance(w, (QLineEdit, QComboBox, QPlainTextEdit)) and w.maximumWidth() > FORM_FIELD_MAX:
                w.setMaximumWidth(FORM_FIELD_MAX)


def fill(table: QTableWidget, rows: list[list[Any]], keys: list[Any] | None = None) -> None:
    table.clearContents()   # remove também as etiquetas antigas
    table.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            text = "" if value is None else str(value)
            kind = BADGES.get(text) if c > 0 or text in ("Alta", "Média", "Baixa") else None
            item = QTableWidgetItem("" if kind else text)
            item.setTextAlignment(Qt.AlignLeft | Qt.AlignTop)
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


def restyle(widget: QWidget, name: str) -> None:
    """Muda o objectName e volta a aplicar o QSS (o Qt não o faz sozinho)."""
    widget.setObjectName(name)
    widget.style().unpolish(widget)
    widget.style().polish(widget)


class InlineMessage(QLabel):
    """Mensagem junto ao formulário: diz o que falta e como resolver, sem abrir uma janela."""

    def __init__(self) -> None:
        super().__init__()
        self.setWordWrap(True)
        self.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.hide()

    def error(self, text: str) -> None:
        self._show(text, "inlineError")

    def ok(self, text: str) -> None:
        self._show(text, "inlineOk")

    def warn(self, text: str) -> None:
        self._show(text, "inlineWarn")

    def _show(self, text: str, name: str) -> None:
        restyle(self, name)
        # O aviso é um bloco com fundo: o espaço interior vai em margens (o QSS não aplica padding a este QLabel).
        self.setContentsMargins(*((14, 9, 14, 9) if name == "inlineWarn" else (0, 0, 0, 0)))
        self.setText(text)
        self.setVisible(bool(text))

    def clear(self) -> None:
        self.setText("")
        self.hide()


def normalize_target(target: str) -> str:
    """'https://Loja.Exemplo.pt/x' -> 'loja.exemplo.pt' (a autorização é por domínio ou IP)."""
    t = target.strip().lower()
    for prefix in ("https://", "http://"):
        if t.startswith(prefix):
            t = t[len(prefix):]
    return t.split("/", 1)[0].rstrip(".")


class AuthCheck(QWidget):
    """Confirmação de autorização, lembrada por alvo: só pede para alvos que ainda não foram confirmados.
    A lista fica em settings["authorized_targets"] e revê-se nas Definições."""

    def __init__(self, text: str = AUTH_TEXT) -> None:
        super().__init__()
        self.targets: list[str] = []
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        row.setSpacing(8)
        self.box = QCheckBox()
        self.box.setAccessibleName(text)
        self.label = QLabel(text)
        self.label.setObjectName("authText")
        self.label.setWordWrap(True)
        self.label.setCursor(Qt.PointingHandCursor)
        self.label.mouseReleaseEvent = lambda _e: self.box.toggle()
        self.box.toggled.connect(lambda on: on and self.flag(False))
        row.addWidget(self.box, 0, Qt.AlignTop)
        row.addWidget(self.label, 1)
        self.ask = QWidget()
        self.ask.setLayout(row)
        self.known = hint("A autorização para estes alvos já foi confirmada. Pode rever a lista nas Definições.")
        lay.addWidget(self.ask)
        lay.addWidget(self.known)
        self.set_targets([])

    def pending(self) -> list[str]:
        known = set(storage.load_settings().get("authorized_targets", []))
        out: list[str] = []
        for t in map(normalize_target, self.targets):
            if t and t not in known and t not in out:
                out.append(t)
        return out

    def set_targets(self, targets: list[str]) -> None:
        self.targets = list(targets)
        pending = self.pending()
        all_known = bool(self.targets) and not pending
        self.ask.setVisible(not all_known)
        self.known.setVisible(all_known)

    def ok(self) -> bool:
        return not self.pending() or self.box.isChecked()

    def flag(self, on: bool = True) -> None:
        """Realça a caixa (contorno âmbar) quando falta marcá-la; sai ao marcar."""
        restyle(self.box, "authFlag" if on else "")

    def remember(self) -> None:
        pending = self.pending()
        if pending:
            s = storage.load_settings()
            s["authorized_targets"] = sorted(set(s.get("authorized_targets", [])) | set(pending))
            storage.save_settings(s)
        self.box.setChecked(False)
        self.set_targets(self.targets)


class ElidedLabel(QLabel):
    """Uma só linha: o texto que não cabe acaba em reticências (o texto completo fica na dica)."""

    def __init__(self, text: str, name: str = "") -> None:
        super().__init__()
        self.full = text
        if name:
            self.setObjectName(name)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        self.setText(self.fontMetrics().elidedText(self.full, Qt.ElideRight, self.width()))

    def sizeHint(self) -> QSize:  # noqa: N802
        return QSize(120, self.fontMetrics().height())


class OptionCard(QPushButton):
    """Cartão selecionável: título, descrição e uma linha de detalhe (fluxos de procura, intensidades)."""

    def __init__(self, key: str, title: str, desc: str = "", detail: str = "", tag: str = "", warn: bool = False,
                 tags: list[tuple[str, bool]] | None = None, compact: bool = False) -> None:
        super().__init__()
        self.key = key
        self.setObjectName("optionCard")
        self.setCheckable(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setAccessibleName(title)
        self.setAccessibleDescription(desc)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Minimum)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(*((12, 8, 12, 8) if compact else (14, 12, 14, 12)))
        lay.setSpacing(2 if compact else 4)
        self.title = _label(title, "optTitle")
        self.title.setWordWrap(True)
        lay.addWidget(self.title)
        if desc and compact:
            lay.addWidget(ElidedLabel(desc, "optDesc"))
        elif desc:
            d = _label(desc, "optDesc")
            d.setWordWrap(True)
            lay.addWidget(d)
        if detail:
            x = _label(detail, "optSteps")
            x.setWordWrap(True)
            lay.addWidget(x)
        if tag:
            lay.addWidget(_label(tag, "tagWarn" if warn else "tagCalm"))
        if tags:
            row = QHBoxLayout()
            row.setSpacing(10)
            for text, is_warn in tags:
                row.addWidget(_label(text, "tagWarn" if is_warn else "tagCalm"))
            row.addStretch(1)
            lay.addLayout(row)
        lay.addStretch(1)

    def hasHeightForWidth(self) -> bool:  # noqa: N802
        return True

    def heightForWidth(self, width: int) -> int:  # noqa: N802
        return self.layout().totalHeightForWidth(width)

    def sizeHint(self) -> QSize:  # noqa: N802
        hint_ = self.layout().totalSizeHint()
        return QSize(max(160, hint_.width()), hint_.height())

    def minimumSizeHint(self) -> QSize:  # noqa: N802
        return QSize(140, self.layout().totalMinimumSize().height())


class Collapsible(QWidget):
    """Secção com título que abre e fecha (fechada por omissão): as opções avançadas ficam fora do caminho."""
    toggled = Signal(bool)

    def __init__(self, title: str, expanded: bool = False) -> None:
        super().__init__()
        self.title = title
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(2)
        self.head = QPushButton()
        self.head.setObjectName("disclosure")
        self.head.setCheckable(True)
        self.head.setCursor(Qt.PointingHandCursor)
        self.head.toggled.connect(self.set_expanded)
        self.body = QWidget()
        self.body_lay = QVBoxLayout(self.body)
        self.body_lay.setContentsMargins(18, 2, 0, 8)
        self.body_lay.setSpacing(8)
        lay.addWidget(self.head, 0, Qt.AlignLeft)
        lay.addWidget(self.body)
        self.set_expanded(expanded)

    def set_expanded(self, on: bool) -> None:
        self.head.blockSignals(True)
        self.head.setChecked(on)
        self.head.blockSignals(False)
        self.head.setText(("▾  " if on else "▸  ") + self.title)
        self.head.setAccessibleName(self.title)
        self.body.setVisible(on)
        self.toggled.emit(on)

    def is_expanded(self) -> bool:
        return self.head.isChecked()


def confirm(parent: QWidget, title: str, text: str, action: str) -> bool:
    """Confirmação de uma ação destrutiva: diz o que vai acontecer e o botão tem o verbo (não 'Sim/Não')."""
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Warning)
    box.setWindowTitle("Footprinting Helper")
    box.setText(f"<b>{title}</b>")
    box.setInformativeText(text)
    go = box.addButton(action, QMessageBox.DestructiveRole)
    cancel = box.addButton("Cancelar", QMessageBox.RejectRole)
    box.setDefaultButton(cancel)
    box.exec()
    return box.clickedButton() is go


# Intensidades do varrimento de portas: o utilizador escolhe a intenção e não as 25 opções do nmap.
# Cada uma é PortScanOptions() (modo conservador, ordem misturada…) com estas alterações.
INTENSITIES: dict[str, dict[str, Any]] = {
    "discreto": {"label": "Discreto",
                 "desc": "Vê só que serviços conhecidos respondem. O mais rápido e o que menos se nota.",
                 "options": {"preset": "conhecidas", "service_version": False, "scripts": "none"}},
    "normal": {"label": "Normal (recomendado)",
               "desc": "Serviços conhecidos, com a versão de cada um e os CVE conhecidos para essa versão.",
               "options": {"preset": "conhecidas", "service_version": True, "scripts": "vulners"}},
    "profundo": {"label": "Profundo",
                 "desc": "As 1000 portas mais comuns, versões, CVE e verificações básicas. Mais lento; encontra mais.",
                 "options": {"preset": "top1000", "service_version": True, "scripts": "vulners-basico"}},
    "etapa3": {"label": "Etapa 3 (laboratório)",
               "desc": "Pentest à VM autorizada: SYN, TCP e UDP, versões, SO, traceroute, enumeração dos serviços "
                       "e vulnerabilidades (vulners e scripts 'vuln'). Precisa de administrador.",
               "options": {"preset": "enumeracao", "protocol": "ambos", "scan_type": "syn", "mode": "rajada",
                           "service_version": True, "os_detection": True, "traceroute": True, "scripts": "auditoria"}},
}
# Campos que dizem "onde" e não "com que intensidade": não contam para reconhecer a intensidade escolhida.
SCOPE_FIELDS = {"enabled", "extra_ips", "exclude_ips", "max_targets", "interface", "vuln_lookup"}


def intensity_of(options: PortScanOptions) -> str | None:
    current = {k: v for k, v in asdict(options).items() if k not in SCOPE_FIELDS}
    for key, info in INTENSITIES.items():
        ref = {k: v for k, v in asdict(PortScanOptions(**info["options"])).items() if k not in SCOPE_FIELDS}
        if ref == current:
            return key
    return None


class PortScanFieldSet(QWidget):
    """Opções do varrimento de portas (módulo "ports"), usado no editor de fluxos e no diálogo "Analisar IPs".

    Em cima, três intensidades (Discreto, Normal, Profundo). As opções técnicas ficam em "Personalizar opções" e a
    simulação red-team (MAC/IP falsificados, decoys, fragmentação) numa secção à parte, fechada: só tem efeito com o
    nmap e privilégios de administrador/root; sem isso o motor ignora-as e avisa (ver engine/port_scan.py).
    """

    def __init__(self) -> None:
        super().__init__()
        self._applying = False
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(10)

        cards = QHBoxLayout()
        cards.setSpacing(10)
        self.intensity_cards: dict[str, OptionCard] = {}
        for key, info in INTENSITIES.items():
            card_ = OptionCard(key, info["label"], info["desc"])
            card_.setAutoExclusive(False)
            card_.clicked.connect(lambda _=False, k=key: self.apply_intensity(k))
            cards.addWidget(card_)
            self.intensity_cards[key] = card_
        lay.addLayout(cards)
        self.intensity_note = hint("Intensidade personalizada: alterou opções em Personalizar opções.")
        lay.addWidget(self.intensity_note)

        self.custom = Collapsible("Personalizar opções")
        form = QFormLayout()
        self.preset = QComboBox()
        for key, info in PORT_PRESETS.items():
            self.preset.addItem(info["label"], key)
            if info.get("description"):
                self.preset.setItemData(self.preset.count() - 1, info["description"], Qt.ToolTipRole)
        self.preset.currentIndexChanged.connect(self._update_visibility)
        form.addRow("Portas:", self.preset)
        self.custom_ports = QLineEdit()
        self.custom_ports.setPlaceholderText("22,80,8000-8100")
        self.custom_ports_label = QLabel("Lista de portas:")
        form.addRow(self.custom_ports_label, self.custom_ports)
        self.protocol = QComboBox()
        self.protocol.addItem("TCP (quase todos os serviços)", "tcp")
        self.protocol.addItem("UDP (DNS, SNMP, VPN… mais lento)", "udp")
        self.protocol.addItem("TCP e UDP", "ambos")
        form.addRow("Protocolo:", self.protocol)
        self.mode = QComboBox()
        self.mode.addItem("Conservador: sondas espaçadas (recomendado)", "furtivo")
        self.mode.addItem("Rajada: tudo de seguida, mais alarmes", "rajada")
        self.mode.setItemData(0, "Sondas espaçadas, uma de cada vez, para não disparar alarmes do IDS/IPS. Também espaça os pedidos "
                                   "ao site (no máximo 2 de cada vez, meio segundo entre pedidos).", Qt.ToolTipRole)
        self.mode.setItemData(1, RAJADA_WARNING, Qt.ToolTipRole)
        form.addRow("Velocidade:", self.mode)
        self.rajada_warning = QLabel("⚠ " + RAJADA_WARNING)
        self.rajada_warning.setObjectName("inlineError")
        self.rajada_warning.setWordWrap(True)
        form.addRow(self.rajada_warning)
        self.mode.currentIndexChanged.connect(self._update_visibility)
        self.scan_type = QComboBox()
        for label, key in (("Automático (recomendado)", "auto"), ("Ligação completa (não precisa de administrador)", "connect"),
                           ("Meia ligação, SYN (precisa de administrador/root)", "syn"), ("UDP", "udp"),
                           ("Descoberta de hosts: quem responde (ping sweep, aceita redes)", "ping"),
                           ("NULL, sem flags (-sN)", "null"), ("FIN (-sF)", "fin"), ("Xmas: FIN, URG e PSH (-sX)", "xmas"),
                           ("ACK: mapear a firewall (-sA)", "ack"), ("IDLE com zombie (-sI)", "idle")):
            self.scan_type.addItem(label, key)
            self.scan_type.setItemData(self.scan_type.count() - 1, SCAN_TYPES[key][1], Qt.ToolTipRole)
        self.scan_type.currentIndexChanged.connect(self._update_visibility)
        form.addRow("Como verificar:", self.scan_type)
        self.idle_zombie = QLineEdit()
        self.idle_zombie.setPlaceholderText("IP de um anfitrião pouco usado")
        self.idle_zombie_label = QLabel("Zombie:")
        form.addRow(self.idle_zombie_label, self.idle_zombie)
        self.scripts = QComboBox()
        for key in ("none", "basico", "padrao", "seguro", "vulners", "vulners-basico", "enumeracao", "vuln-seguro",
                    "vuln-todos", "auditoria"):
            self.scripts.addItem(SCRIPT_LABELS[key], key)
        self.scripts.setItemData(self.scripts.findData("vuln-todos"), VULN_TODOS_WARNING, Qt.ToolTipRole)
        form.addRow("Verificações extra:", self.scripts)
        self.custom.body_lay.addLayout(form)
        self.service_version = QCheckBox("Identificar a versão de cada serviço (necessário para encontrar CVE)")
        self.os_detection = QCheckBox("Identificar o sistema operativo (precisa de administrador/root)")
        self.traceroute = QCheckBox("Traceroute: caminho de rede até ao alvo (precisa de administrador/root)")
        self.custom.body_lay.addWidget(self.service_version)
        self.custom.body_lay.addWidget(self.os_detection)
        self.custom.body_lay.addWidget(self.traceroute)

        self.advanced = Collapsible("Tempo e alvos")
        af = QFormLayout()
        self.timing_override = QComboBox()
        self.timing_override.addItem("Automático pela velocidade", "")
        for key, label in TIMING_LABELS.items():
            self.timing_override.addItem(f"{key}: {label}", key)
        af.addRow("Perfil de tempo do nmap:", self.timing_override)
        self.scan_delay_ms = QSpinBox(maximum=600000, suffix=" ms")
        self.scan_delay_ms.setSpecialValueText("automático")
        af.addRow("Intervalo entre sondas:", self.scan_delay_ms)
        self.max_rate = QSpinBox(maximum=1000000, suffix=" pacotes/s")
        self.max_rate.setSpecialValueText("sem limite")
        af.addRow("Taxa máxima:", self.max_rate)
        self.host_timeout = QSpinBox(maximum=86400, suffix=" s")
        self.host_timeout.setSpecialValueText("sem limite")
        af.addRow("Desistir de um IP após:", self.host_timeout)
        self.randomize_hosts = QCheckBox("Misturar a ordem dos IPs")
        self.randomize_ports = QCheckBox("Misturar a ordem das portas")
        af.addRow(self.randomize_hosts)
        af.addRow(self.randomize_ports)
        self.source_port = QSpinBox(maximum=65535)
        self.source_port.setSpecialValueText("qualquer")
        af.addRow("Porta de origem:", self.source_port)
        self.max_targets = QSpinBox(minimum=1, maximum=64, value=5)
        af.addRow("Máximo de IPs:", self.max_targets)
        self.exclude_ips = QLineEdit()
        self.exclude_ips.setPlaceholderText("IPs a nunca analisar, separados por vírgula")
        af.addRow("Nunca analisar:", self.exclude_ips)
        self.advanced.body_lay.addLayout(af)
        self.custom.body_lay.addWidget(self.advanced)
        lay.addWidget(self.custom)

        self.red = Collapsible("Simulação red-team (testar o vosso IDS)")
        self.red.body_lay.addWidget(hint("Só para testar se a vossa deteção funciona. Precisa do nmap e de privilégios de "
                                         "administrador/root. O IP de origem falsificado não traz resultados reais: só gera "
                                         "tráfego que o IDS/IPS deve detetar."))
        rf = QFormLayout()
        self.spoof_mac_mode = QComboBox()
        self.spoof_mac_mode.addItem("O da placa de rede", "none")
        self.spoof_mac_mode.addItem("Aleatório", "random")
        self.spoof_mac_mode.addItem("Personalizado…", "custom")
        self.spoof_mac_mode.currentIndexChanged.connect(self._update_visibility)
        rf.addRow("MAC de origem:", self.spoof_mac_mode)
        self.spoof_mac_custom = QLineEdit()
        self.spoof_mac_custom.setPlaceholderText("AA:BB:CC:DD:EE:FF ou nome do fabricante")
        self.spoof_mac_label = QLabel("MAC ou fabricante:")
        rf.addRow(self.spoof_mac_label, self.spoof_mac_custom)
        self.decoys = QLineEdit()
        self.decoys.setPlaceholderText("RND:5, 198.51.100.7, ME")
        rf.addRow("IPs-isco (decoys):", self.decoys)
        self.fragment_packets = QCheckBox("Fragmentar pacotes")
        rf.addRow(self.fragment_packets)
        self.mtu = QSpinBox(maximum=9000)
        self.mtu.setSpecialValueText("automático")
        rf.addRow("MTU:", self.mtu)
        self.spoof_ip = QLineEdit()
        self.spoof_ip.setPlaceholderText("198.51.100.9")
        rf.addRow("IP de origem falsificado:", self.spoof_ip)
        self.interface = QLineEdit()
        self.interface.setPlaceholderText("eth0")
        rf.addRow("Interface de rede:", self.interface)
        self.red.body_lay.addLayout(rf)
        lay.addWidget(self.red)

        for combo in self.findChildren(QComboBox):
            combo.currentIndexChanged.connect(self._sync_intensity)
        for box in self.findChildren(QCheckBox):
            box.toggled.connect(self._sync_intensity)
        for spin in self.findChildren(QSpinBox):
            spin.valueChanged.connect(self._sync_intensity)
        for edit in (self.custom_ports, self.decoys, self.spoof_ip, self.spoof_mac_custom, self.idle_zombie):
            edit.textChanged.connect(self._sync_intensity)
        self._fit_to_width()
        self.set_values({})

    def apply_intensity(self, key: str) -> None:
        """Aplica uma intensidade, mantendo o âmbito (IPs a excluir, máximo de IPs, interface)."""
        current = self.values()
        base = asdict(PortScanOptions(**INTENSITIES[key]["options"]))
        for field_ in ("exclude_ips", "max_targets", "interface"):
            base[field_] = getattr(current, field_)
        self.set_values(base)

    def _sync_intensity(self, *_args) -> None:
        if self._applying:
            return
        key = intensity_of(self.values())
        for k, card_ in self.intensity_cards.items():
            card_.setChecked(k == key)
        self.intensity_note.setVisible(key is None)
        if key is None and not self.custom.is_expanded():
            self.custom.set_expanded(True)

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
        idle = self.scan_type.currentData() == "idle"
        self.idle_zombie.setVisible(idle)
        self.idle_zombie_label.setVisible(idle)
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
            traceroute=self.traceroute.isChecked(), idle_zombie=self.idle_zombie.text().strip(),
            scripts=self.scripts.currentData(), source_port=self.source_port.value(), spoof_mac=spoof_mac,
            decoys=decoys, fragment_packets=self.fragment_packets.isChecked(), mtu=self.mtu.value(),
            spoof_ip=self.spoof_ip.text().strip(), interface=self.interface.text().strip(), exclude_ips=exclude,
            max_targets=self.max_targets.value())

    def set_values(self, data: dict[str, Any]) -> None:
        o = PortScanOptions.from_dict(data)
        self._applying = True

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
        self.traceroute.setChecked(o.traceroute)
        self.idle_zombie.setText(o.idle_zombie)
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
        self._applying = False
        self._sync_intensity()
        red_on = o.spoof_mac != "none" or bool(o.decoys or o.fragment_packets or o.mtu or o.spoof_ip)
        if red_on:
            self.red.set_expanded(True)


SEV_ORDER = {"alta": 0, "media": 1, "baixa": 2}


def _esc(value: Any) -> str:
    import html
    return html.escape(str(value if value is not None else ""))


def _link(text: str, url: str | None) -> str:
    return f"<a href='{_esc(url)}'>{_esc(text)}</a>" if url and str(url).startswith("https://") else ""


def cvss_words(score: float | None) -> str:
    if score is None:
        return "sem pontuação CVSS"
    level = "crítica" if score >= 9 else "alta" if score >= 7 else "média" if score >= 4 else "baixa"
    return f"CVSS {score:g} de 10: gravidade técnica {level}"


def vuln_detail_html(v: dict[str, Any]) -> str:
    """Explica uma vulnerabilidade em linguagem simples: porque está nesta posição e o que fazer."""
    muted = THEME["muted"]
    facts = [cvss_words(v.get("cvss"))]
    if v.get("epss"):
        facts.append(f"EPSS {v['epss']['epss']:.0%}: probabilidade de ser explorada nos próximos 30 dias")
    facts.append("Na lista CISA KEV: já foi explorada em ataques reais" if v.get("kev") else "Não está na lista CISA KEV de vulnerabilidades já exploradas")
    facts.append("Há exploit público" if v.get("exploit_public") else "Sem exploit público conhecido")
    if v.get("ease"):
        facts.append(f"Facilidade de exploração: {v['ease']}")
    links = [x for x in (_link("NVD", v.get("links", {}).get("nvd")), _link("cvedetails", v.get("links", {}).get("cvedetails")),
                         _link("vulners", v.get("links", {}).get("vulners"))) if x]
    links += [_link(f"exploit {i + 1}", u) for i, u in enumerate(v.get("exploit_refs", [])[:3])]
    links += [_link(f"correção {i + 1}", u) for i, u in enumerate(v.get("patch_refs", [])[:3])]
    reasons = "; ".join(v.get("reasons", []))
    return (f"<p style='margin:0'><b>{_esc(v.get('cve'))}</b> <span style='color:{muted}'>{_esc(v.get('priority_label'))}, "
            f"risco {_esc(v.get('risk_score'))} de 10</span></p>"
            f"<p style='margin:6px 0 0'>Onde: {_esc('; '.join(v.get('affected', [])) or '-')}</p>"
            + (f"<p style='margin:6px 0 0'>Porque está nesta posição: {_esc(reasons)}.</p>" if reasons else "")
            + "<ul style='margin:6px 0 0 -20px'>" + "".join(f"<li>{_esc(f)}</li>" for f in facts) + "</ul>"
            + f"<p style='margin:8px 0 0'><b>Como corrigir</b><br>{_esc(v.get('mitigation') or '-')}</p>"
            + (f"<p style='margin:8px 0 0'>{'&nbsp;&nbsp; '.join(links)}</p>" if links else ""))


def detail_pane() -> tuple[QFrame, QLabel]:
    pane = QFrame()
    pane.setObjectName("detailPane")
    pane.setMinimumWidth(300)
    pane.setMaximumWidth(400)
    pane.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Expanding)
    pl = QVBoxLayout(pane)
    pl.setContentsMargins(16, 12, 16, 12)
    text = QLabel()
    text.setWordWrap(True)
    text.setTextFormat(Qt.RichText)
    text.setOpenExternalLinks(True)
    text.setTextInteractionFlags(Qt.TextBrowserInteraction)
    text.setAlignment(Qt.AlignLeft | Qt.AlignTop)
    pl.addWidget(text)
    pl.addStretch(1)
    return pane, text


class FindingsView(QWidget):
    """Achados: filtro por gravidade, lista ordenada (alta primeiro) e, por baixo, o detalhe com "Como corrigir"."""

    def __init__(self) -> None:
        super().__init__()
        self.findings: list[dict[str, Any]] = []
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 8, 0, 0)
        lay.setSpacing(10)
        pills = QHBoxLayout()
        pills.setSpacing(6)
        self.filters: dict[str, QPushButton] = {}
        for key in ("todas", "alta", "media", "baixa"):
            b = pill("")
            b.setAutoExclusive(True)
            b.clicked.connect(lambda _=False, k=key: self.set_filter(k))
            pills.addWidget(b)
            self.filters[key] = b
        pills.addStretch(1)
        lay.addLayout(pills)
        self.empty = QLabel()
        self.empty.setObjectName("emptyState")
        self.empty.setWordWrap(True)
        lay.addWidget(self.empty)
        self.table = make_table(["Gravidade", "Área", "O que foi encontrado"], stretch=2)
        self.table.setMinimumHeight(300)
        self.table.itemSelectionChanged.connect(self._show_detail)
        self.pane, self.detail = detail_pane()
        split = QHBoxLayout()
        split.setSpacing(14)
        split.addWidget(self.table, 3)
        split.addWidget(self.pane, 2)
        lay.addLayout(split, 1)
        self.filter = "todas"

    def set_findings(self, findings: list[dict[str, Any]], empty_text: str = "Esta análise não encontrou nada a corrigir neste alvo.") -> None:
        self.findings = sorted(findings, key=lambda f: SEV_ORDER.get(f.get("severity"), 9))
        counts = {k: sum(1 for f in self.findings if f.get("severity") == k) for k in SEV_ORDER}
        labels = {"todas": f"Todas  {len(self.findings)}", "alta": f"Alta  {counts['alta']}",
                  "media": f"Média  {counts['media']}", "baixa": f"Baixa  {counts['baixa']}"}
        for k, b in self.filters.items():
            b.setText(labels[k])
            b.setEnabled(k == "todas" or counts.get(k, 0) > 0)
        fill(self.table, [[SEV[f["severity"]], f.get("area", ""), finding_fact(f)] for f in self.findings])
        self.empty.setText(empty_text)
        has = bool(self.findings)
        self.empty.setVisible(not has)
        self.table.setVisible(has)
        self.pane.setVisible(has)
        for b in self.filters.values():
            b.setVisible(has)
        self.set_filter("todas")

    def set_filter(self, key: str) -> None:
        self.filter = key
        self.filters[key].setChecked(True)
        first = -1
        for row, f in enumerate(self.findings):
            hidden = key != "todas" and f.get("severity") != key
            self.table.setRowHidden(row, hidden)
            if not hidden and first < 0:
                first = row
        if first >= 0:
            self.table.selectRow(first)
        else:
            self.detail.setText("")

    def visible_count(self) -> int:
        return sum(1 for r in range(self.table.rowCount()) if not self.table.isRowHidden(r))

    def _show_detail(self) -> None:
        row = self.table.currentRow()
        if not (0 <= row < len(self.findings)):
            return
        f = self.findings[row]
        color = SEV_COLORS.get(f.get("severity"), THEME["muted"])
        self.detail.setText(f"<p style='margin:0'><b style='color:{color}'>{SEV[f['severity']]}</b> "
                            f"<span style='color:{THEME['muted']}'>{_esc(f.get('area'))}</span></p>"
                            f"<p style='margin:6px 0 0'>{_esc(finding_fact(f))}</p>"
                            + (f"<p style='margin:10px 0 0'><b>Porque é um risco</b><br>{_esc(finding_risk(f))}</p>"
                               if finding_risk(f) else "") +
                            f"<p style='margin:10px 0 0'><b>Como corrigir</b><br>{_esc(f.get('fix') or 'Sem recomendação específica.')}</p>")


VULN_HEADER_TIPS = ["Ordem de prioridade: primeiro o que é mais provável de ser explorado (KEV, exploit público, EPSS, CVSS).",
                    "Identificador da vulnerabilidade. Duplo clique abre a página na NVD.",
                    "IP, porta e serviço onde a versão vulnerável foi vista.",
                    "Os motivos desta prioridade, em resumo.",
                    "Risco combinado de 0 a 10 (gravidade, probabilidade de exploração e facilidade)."]


class VulnView(QWidget):
    """Vulnerabilidades (CVE) por prioridade: 5 colunas e, por baixo, a explicação em linguagem simples."""

    def __init__(self) -> None:
        super().__init__()
        self.vulns: list[dict[str, Any]] = []
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 8, 0, 0)
        lay.setSpacing(10)
        self.empty = QLabel()
        self.empty.setObjectName("emptyState")
        self.empty.setWordWrap(True)
        lay.addWidget(self.empty)
        self.table = make_table(["Prioridade", "CVE", "Onde", "Porquê", "Risco"], stretch=3)
        for i, tip in enumerate(VULN_HEADER_TIPS):
            self.table.horizontalHeaderItem(i).setToolTip(tip)
        self.table.itemSelectionChanged.connect(self._show_detail)
        self.table.cellDoubleClicked.connect(self._open)
        self.table.setMinimumHeight(300)
        self.pane, self.detail = detail_pane()
        split = QHBoxLayout()
        split.setSpacing(14)
        split.addWidget(self.table, 3)
        split.addWidget(self.pane, 2)
        lay.addLayout(split, 1)
        self.note = hint("")
        lay.addWidget(self.note)

    def set_vulns(self, vulns: list[dict[str, Any]], empty_text: str, note: str = "") -> None:
        self.vulns = list(vulns)
        label = {"alta": "Alta", "media": "Média", "baixa": "Baixa"}
        fill(self.table, [[label.get(v.get("severity"), "Baixa"), v.get("cve", ""), "; ".join(v.get("affected", [])[:2]),
                           "; ".join(v.get("reasons", [])[:2]), f"{v.get('risk_score', 0):g}"] for v in self.vulns],
             [v.get("links", {}).get("nvd") for v in self.vulns])
        has = bool(self.vulns)
        self.empty.setText(empty_text)
        self.empty.setVisible(not has)
        self.table.setVisible(has)
        self.pane.setVisible(has)
        self.note.setText(note)
        self.note.setVisible(has and bool(note))
        if has:
            self.table.selectRow(0)

    def _show_detail(self) -> None:
        row = self.table.currentRow()
        if 0 <= row < len(self.vulns):
            self.detail.setText(vuln_detail_html(self.vulns[row]))

    def _open(self, row: int, _column: int) -> None:
        url = self.table.item(row, 0).data(Qt.UserRole) if self.table.item(row, 0) else None
        if url and str(url).startswith("https://"):
            QDesktopServices.openUrl(QUrl(url))


def open_ports_rows(hosts: list[dict[str, Any]], discovery: bool = False) -> list[list[Any]]:
    rows = []
    if discovery:   # descoberta de hosts: uma linha por anfitrião ativo
        return [[h["ip"], "ativo", h.get("mac") or "-", " ".join(x for x in (h.get("vendor"), ", ".join(h.get("hostnames", [])))
                                                             if x) or "-"]
                for h in hosts if h.get("status") == "up"]
    for h in hosts:
        open_ports = [p for p in h.get("ports", []) if p.get("state") == "open"]
        if not open_ports:
            rows.append([h["ip"], "-", "-", "Nenhuma porta aberta nas portas testadas."])
        for p in sorted(open_ports, key=lambda x: x["port"]):
            mark = "⚠ " if p["port"] in RISKY_PORTS else ""
            rows.append([h["ip"], f"{mark}{p['port']}/{p['protocol']}", p.get("service") or "-",
                         " ".join(x for x in (p.get("product"), p.get("version")) if x) or "-"])
    return rows


class ReportLevelDialog(QDialog):
    """Pergunta que relatório gerar: detalhado (equipa de TI) ou simplificado (direção e RH)."""

    TEXT = {"detalhado": "Gera 2 relatórios: possíveis falhas (para cada achado, o risco, a ferramenta, o comando e "
                         "de onde vieram os IPs e portas) e configurações corretas (o que está bem, com o comando e o "
                         "excerto do output que o comprovam).",
            "simplificado": "Linguagem simples, sem comandos: o nível de risco, o que foi encontrado por temas e as "
                            "ações a tomar, com um responsável para cada uma (cerca de 3 páginas)."}

    def __init__(self, parent: QWidget | None = None, default: str = "detalhado") -> None:
        super().__init__(parent)
        self.setWindowTitle("Que relatório quer gerar?")
        self.setObjectName("settingsDialog")
        self.choice: str | None = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 16)
        lay.setSpacing(8)
        title = QLabel("Que relatório quer gerar?")
        title.setObjectName("cardTitle")
        lay.addWidget(title)
        self.buttons: dict[str, QCommandLinkButton] = {}
        for key, (name, audience, _desc) in REPORT_LEVELS.items():
            b = QCommandLinkButton(f"{name}: {audience}", self.TEXT[key])
            b.setAccessibleName(f"{name}: {audience}")
            b.clicked.connect(lambda _=False, k=key: self.pick(k))
            self.buttons[key] = b
            lay.addWidget(b)
        self.buttons[report_level(default)].setDefault(True)
        self.buttons[report_level(default)].setFocus()
        row = QHBoxLayout()
        row.addStretch(1)
        self.cancel = QPushButton("Cancelar")
        self.cancel.clicked.connect(self.reject)
        row.addWidget(self.cancel)
        lay.addLayout(row)
        self.resize(520, 0)

    def pick(self, key: str) -> None:
        self.choice = key
        self.accept()

    @classmethod
    def ask(cls, parent: QWidget | None, default: str = "detalhado") -> str | None:
        dlg = cls(parent, default)
        return dlg.choice if dlg.exec() == QDialog.Accepted else None


class PortScanDialog(QDialog):
    """Análise de IP isolada: IPs, intensidade, autorização; depois o resultado em separadores."""

    def __init__(self, parent: QWidget, candidate_ips: list[str], notes: list[str], source_scan_id: str | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Analisar IPs")
        self.setObjectName("settingsDialog")      # mesmo fundo que a janela de definições
        self.resize(760, 620)
        self.source_scan_id = source_scan_id
        self.job_id: str | None = None
        self.portscan_id: str | None = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 16)
        lay.setSpacing(10)
        caps = port_scan_capabilities()
        notice = ("O varrimento de portas manda pacotes diretamente aos IPs indicados: é mais intrusivo do que o "
                  "resto desta ferramenta.")
        if not caps["nmap_installed"]:
            notice += " O nmap não está instalado; vai ser usado um scanner interno, mais limitado."
        lay.addWidget(hint(notice))

        self.form_area = QWidget()
        fl = QVBoxLayout(self.form_area)
        fl.setContentsMargins(0, 0, 0, 0)
        fl.setSpacing(10)
        fl.addWidget(QLabel("IPs, nomes, redes ou intervalos, um por linha:"))
        self.ips = QPlainTextEdit("\n".join(candidate_ips))
        self.ips.setPlaceholderText("10.1.1.15\n10.1.1.0/24 (descoberta de hosts)\n10.1.1.1-50")
        self.ips.setMaximumHeight(90)
        fl.addWidget(self.ips)
        for n in notes:
            fl.addWidget(hint(n))
        fl.addWidget(QLabel("Intensidade:"))
        self.fields = PortScanFieldSet()
        fl.addWidget(self.fields)
        self.cmd = Collapsible("Ver o comando nmap")
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setMaximumHeight(120)
        self.cmd.body_lay.addWidget(self.output)
        self.cmd.toggled.connect(lambda on: self.preview() if on else None)
        fl.addWidget(self.cmd)
        fl.addStretch(1)
        self.form_scroll = scrollable(self.form_area)
        lay.addWidget(self.form_scroll, 1)

        self.result_tabs = QTabWidget()
        self.table = make_table(["IP", "Porta", "Serviço", "Produto/versão"])
        self.vulns = VulnView()
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.enum_table = make_table(["Gravidade", "Onde", "Achado", "Como corrigir"], stretch=[2, 3])
        self.result_tabs.addTab(self.table, "Portas abertas")
        self.result_tabs.addTab(self.enum_table, "Enumeração")
        self.result_tabs.addTab(self.vulns, "Vulnerabilidades")
        self.result_tabs.addTab(self.details, "Detalhes técnicos")
        self.result_tabs.hide()
        lay.addWidget(self.result_tabs, 1)

        self.auth = AuthCheck()
        self.ips.textChanged.connect(lambda: self.auth.set_targets(self._ips()))
        self.auth.set_targets(self._ips())
        lay.addWidget(self.auth)
        self.msg = InlineMessage()
        lay.addWidget(self.msg)
        row = QHBoxLayout()
        self.go = primary("Iniciar varrimento")
        self.go.clicked.connect(self.start)
        self.again = QPushButton("Alterar opções")
        self.again.clicked.connect(self.show_form)
        self.again.hide()
        self.report_btn = QPushButton("Relatório PDF")
        self.report_btn.setToolTip("Relatório da Etapa 3: descoberta, scanning, enumeração, vulnerabilidades e mitigação.")
        self.report_btn.clicked.connect(self.make_report)
        self.report_btn.hide()
        self.import_btn = QPushButton("Importar Nessus/OpenVAS…")
        self.import_btn.setToolTip("Junta os resultados do Nessus (.nessus) ou do OpenVAS (XML) a esta análise de IP.")
        self.import_btn.clicked.connect(self.import_report)
        close = QPushButton("Fechar")
        close.clicked.connect(self.accept)
        row.addWidget(self.go)
        row.addWidget(self.again)
        row.addWidget(self.report_btn)
        row.addWidget(self.import_btn)
        row.addStretch(1)
        row.addWidget(close)
        lay.addLayout(row)
        self.timer = QTimer(self)
        self.timer.setInterval(600)
        self.timer.timeout.connect(self._poll)

    def _ips(self) -> list[str]:
        return lines_of(self.ips)

    def show_form(self) -> None:
        self.result_tabs.hide()
        self.form_scroll.show()
        self.again.hide()
        self.auth.show()
        self.msg.clear()

    def preview(self) -> None:
        ips = self._ips()
        if not ips:
            self.output.setPlainText("Indique pelo menos um IP para ver o comando.")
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
            return self.msg.error("Indique pelo menos um IP ou nome, um por linha.")
        if not self.auth.ok():
            return self.msg.error("Marque a confirmação de autorização para estes IPs.")
        self.auth.remember()
        self.go.setEnabled(False)
        self.msg.ok("A analisar…")
        self.job_id = jobs.start_port_scan(ips, self.fields.values(), self.source_scan_id)
        self.timer.start()

    def _poll(self) -> None:
        job = next((j for j in jobs.list() if j["id"] == self.job_id), None)
        if not job or job["status"] == "a correr":
            if job:
                self.msg.ok("A analisar… " + job.get("progress", {}).get("portas", ""))
            return
        self.timer.stop()
        self.go.setEnabled(True)
        if job["status"] != "concluida":
            return self.msg.error(f"O varrimento falhou: {job.get('error', 'erro desconhecido')}. Veja as opções e tente de novo.")
        self.show_record(storage.load_portscan(job["portscan_id"]) or {"id": job["portscan_id"]})

    def show_record(self, record: dict[str, Any]) -> None:
        """Mostra uma análise de IP guardada (varrimento, descoberta ou relatório importado) nos separadores."""
        self.portscan_id = record.get("id")
        result = record.get("result") or {}
        discovery = bool(result.get("discovery"))
        rows = open_ports_rows(result.get("hosts", []), discovery)
        fill(self.table, rows)
        n_open = sum(1 for r in rows if r[1] != "-")
        enum = result.get("enumeration") or {}
        sev_label = {"alta": "Alta", "media": "Média", "baixa": "Baixa"}
        enum_rows = [[sev_label.get(f["severity"], f["severity"]),
                      f"{f['ip']} (anfitrião)" if f["port"] == "anfitrião" else f"{f['ip']}:{f['port']}", f["text"], f.get("fix", "")]
                     for f in enum.get("findings", [])]
        for imp in result.get("imports", []):
            enum_rows += [[i["severity"].capitalize(), f"{i['ip']}:{i['port']}/{i['protocol']}", f"{i['name']} ({i['source']})",
                           i.get("solution", "")] for i in imp["items"]]
        fill(self.enum_table, enum_rows)
        vr = result.get("vulns") or {}
        self.vulns.set_vulns(vr.get("vulns", []), "Não foram encontradas vulnerabilidades conhecidas para as versões vistas. "
                             "Para as procurar, use a intensidade Normal ou Profunda (identifica versões).", vr.get("note", ""))
        self.result_tabs.setTabText(0, f"Hosts ativos ({len(rows)})" if discovery else f"Portas abertas ({n_open})")
        self.result_tabs.setTabText(1, f"Enumeração e achados ({len(enum_rows)})")
        self.result_tabs.setTabText(2, f"Vulnerabilidades ({len(vr.get('vulns', []))})")
        out = f"Motor: {result.get('engine', '-')}\nGuardado como {self.portscan_id}"
        for host in enum.get("hosts", []):
            if host.get("identity"):
                out += f"\n\n{host['ip']}:\n" + "\n".join(f"  {k}: {v}" for k, v in host["identity"].items())
        if result.get("commands"):
            out += "\n\nComandos:\n" + "\n".join(" ".join(c) for c in result["commands"])
        if result.get("output_files"):
            out += "\n\nOutputs dos comandos:\n" + "\n".join("- " + f for f in result["output_files"])
        if result.get("diff"):
            out += "\n\nMudou desde o último varrimento:\n" + "\n".join("- " + n for n in result["diff"])
        for svc in vr.get("exploit_services", []):
            out += (f"\n- {svc['ip']}:{svc['port']} {svc['product']}: {svc['exploits_total']} exploits públicos "
                    f"({svc['exploits'][0]['url']})")
        if result.get("warnings"):
            out += "\n\nAvisos:\n" + "\n".join("- " + w for w in result["warnings"])
        self.details.setPlainText(out)
        self.form_scroll.hide()
        self.auth.hide()
        self.result_tabs.show()
        self.again.show()
        self.report_btn.show()
        if discovery:
            self.msg.ok(f"Descoberta concluída: {len(rows)} anfitrião(ões) ativo(s), já na lista de IPs. Para o varrimento "
                        "completo clique em Alterar opções e escolha a intensidade 'Etapa 3 (laboratório)'.")
            self.ips.setPlainText("\n".join(r[0] for r in rows))
        else:
            self.msg.ok(f"Concluído: {n_open} porta(s) aberta(s), {len(enum_rows)} achado(s), "
                        f"{len(vr.get('vulns', []))} vulnerabilidade(s) candidata(s).")

    def make_report(self) -> None:
        record = storage.load_portscan(self.portscan_id) if self.portscan_id else None
        if not record:
            return self.msg.error("Faça primeiro uma análise ou importe um relatório.")
        from ..pipeline import ip_report
        try:
            paths = ip_report(record, ["pdf"])
        except Exception as exc:
            return self.msg.error(f"Não foi possível gerar o relatório: {exc}")
        self.msg.ok(f"Relatório guardado em {paths['pdf']}")
        QDesktopServices.openUrl(QUrl.fromLocalFile(paths["pdf"]))

    def import_report(self) -> None:
        name, _ = QFileDialog.getOpenFileName(self, "Importar relatório do Nessus ou do OpenVAS", "",
                                              "Nessus ou OpenVAS (*.nessus *.xml);;Todos (*)")
        if not name:
            return
        from ..pipeline import import_vuln_report
        self.msg.ok("A importar e a priorizar os CVE (EPSS, CISA KEV, NVD)… pode demorar alguns minutos.")
        self.import_btn.setEnabled(False)
        box: dict[str, Any] = {}

        def work() -> None:      # a priorização consulta a NVD com pausas: fora da thread da interface
            try:
                box["record"] = asyncio.run(import_vuln_report(name, self.portscan_id))
            except Exception as exc:
                box["error"] = exc

        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        self._import_timer = QTimer(self)
        self._import_timer.setInterval(500)

        def check() -> None:
            if thread.is_alive():
                return
            self._import_timer.stop()
            self.import_btn.setEnabled(True)
            if "error" in box:
                return self.msg.error(f"Não foi possível importar: {box['error']}")
            record = box["record"]
            self.show_record(record)
            imp = record["result"]["imports"][-1]
            self.msg.ok(f"Importados {len(imp['items'])} achado(s) do {imp['format']} para a análise {record['id']}.")

        self._import_timer.timeout.connect(check)
        self._import_timer.start()


class MainWindow(QMainWindow):
    def __init__(self, app: QApplication) -> None:
        super().__init__()
        self.app = app
        self.bridge = Bridge()
        self.settings = storage.load_settings()
        self.theme = theme_pref(self.settings)
        self.dark = resolve_dark(self.theme, app)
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
        subtitles = {"Início": "", "Analisar": "Escolha os domínios e o fluxo de procura. A análise corre em segundo plano.",
                     "Fluxos de procura": "Um fluxo é a lista de passos que uma análise executa. Os oficiais vêm com a aplicação; os personalizados são os seus.",
                     "Agendamento": "Marque análises para uma hora certa ou crie rotinas.",
                     "Resultados": "Histórico das análises, achados e relatórios.",
                     "Analisar e-mail": "Veja de onde veio uma mensagem e se é de confiança."}
        for title, build in (("Início", self.tab_home), ("Analisar", self.tab_scan), ("Resultados", self.tab_results),
                             ("Agendamento", self.tab_schedule), ("Fluxos de procura", self.tab_flows),
                             ("Analisar e-mail", self.tab_email)):
            self.tabs.addTab(build(), title, subtitles[title], header=title != "Início")
        self.tabs.addPage(self.page_help(), "Ajuda", "Como instalar, usar e o que cada módulo analisa.")
        self.tabs.addPage(self.page_tools(), "Ferramentas usadas",
                          "O que a aplicação usa por trás para identificar cada coisa, como o faz e a quem faz pedidos.")
        self.tabs.currentChanged.connect(self.on_tab)
        align_forms(stack)
        sl.addStretch(1)
        # Canto inferior esquerdo: botão de conta que abre o menu (Definições, Tema, Ajuda, Sair).
        self.account_btn = AccountButton()
        self.account_menu = AccountMenu(self)
        self.account_btn.clicked.connect(self.toggle_account_menu)
        self.account_menu.closed.connect(lambda: self.account_btn.setChecked(False))
        sl.addWidget(self.account_btn)
        self.settings_dialog = self.build_settings_dialog()
        QShortcut(QKeySequence("Ctrl+,"), self, self.open_settings)
        try:
            app.styleHints().colorSchemeChanged.connect(self.on_system_scheme)
        except AttributeError:
            pass
        self.tabs.setCurrentIndex(0)
        for spin in self.findChildren(QAbstractSpinBox):
            edit = spin.findChild(QLineEdit)
            if edit is not None:
                edit.setTextMargins(6, 0, 0, 0)
        self.statusBar().setSizeGripEnabled(False)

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
        self.sync_theme_controls()
        self.refresh_home()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll_jobs)
        self.timer.start(1000)
        self.poll_jobs()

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
            if not confirm(self, "Há análises a correr.", "Se sair agora, as análises em curso são interrompidas e não ficam guardadas.",
                           "Sair mesmo assim"):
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

    # ------------------------------------------------- tema, menu de conta e definições
    def set_theme(self, pref: str) -> None:
        """Aplica e grava o tema: 'light', 'dark' ou 'system'."""
        self.theme = pref if pref in ("light", "dark", "system") else "dark"
        s = storage.load_settings()
        s["theme"] = self.theme
        storage.save_settings(s)
        self.settings["theme"] = self.theme
        self._apply_dark(resolve_dark(self.theme, self.app))
        self.sync_theme_controls()

    def _apply_dark(self, dark: bool) -> None:
        changed = dark != self.dark
        self.dark = dark
        apply_theme(self.app, dark)
        if changed:
            if self.current_result:
                self.show_result(self.current_result)
            self.refresh_home()           # as barras de exposição usam as cores do tema
            self.load_help()              # as ligações da ajuda usam a cor de destaque do tema

    def toggle_theme(self) -> None:
        self.set_theme("light" if self.dark else "dark")

    def on_system_scheme(self, *_args) -> None:
        if self.theme == "system":
            self._apply_dark(resolve_dark("system", self.app))

    def sync_theme_controls(self) -> None:
        org = self.settings.get("organization", "")
        self.account_btn.set_identity(org)
        self.account_menu.sync(org, self.theme)
        for card_ in getattr(self, "theme_cards", []):
            card_.setChecked(card_.key == self.theme)

    def toggle_account_menu(self) -> None:
        if self.account_menu.isVisible():
            self.account_menu.close()
            return
        self.sync_theme_controls()
        self.account_btn.setChecked(True)
        self.account_menu.popup_above(self.account_btn)

    def open_settings(self, section: str | None = None, reload: bool = True) -> None:
        if reload:
            self.load_settings_form()
            self.load_report_options()
            self.settings_msg.clear()
        if section in self.settings_sections:
            self.settings_nav.setCurrentRow(self.settings_sections.index(section))
        d = self.settings_dialog
        if not d.isVisible():
            d.move(self.frameGeometry().center() - d.rect().center())
        d.show()
        d.raise_()
        d.activateWindow()

    def open_help(self) -> None:
        self.load_help()                    # relê o README, caso tenha mudado
        self.tabs.showPage("Ajuda")

    def open_tools(self) -> None:
        self.tabs.showPage("Ferramentas usadas")

    # ------------------------------------------------- páginas de ajuda e de ferramentas usadas
    def page_help(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        top = QHBoxLayout()
        top.addWidget(hint("Este texto é o README.md da aplicação."), 1)
        tools_btn = QPushButton("Ver ferramentas usadas")
        tools_btn.setCursor(Qt.PointingHandCursor)
        tools_btn.clicked.connect(self.open_tools)
        top.addWidget(tools_btn)
        lay.addLayout(top)
        frame, fl = card()
        self.help_view = QTextBrowser()
        self.help_view.setOpenExternalLinks(True)
        self.help_view.setObjectName("helpView")
        fl.addWidget(self.help_view)
        lay.addWidget(frame, 1)
        self.load_help()
        return w

    def load_help(self) -> None:
        # As ligações na cor de destaque do tema (o azul por omissão quase não se lê no tema escuro).
        if README.exists():
            self.help_view.setMarkdown(README.read_text(encoding="utf-8", errors="replace"))
        else:
            self.help_view.setMarkdown("# Ajuda\n\nNão foi encontrado o README.md da aplicação. "
                                       "Na linha de comandos, `footprint -h` mostra todas as opções.")
        # O Markdown fixa o azul por omissão nas ligações, que quase não se lê no tema escuro: usar o destaque do tema.
        doc = self.help_view.document()
        link = QTextCharFormat()
        link.setForeground(QColor(THEME["accent"]))
        block = doc.begin()
        while block.isValid():
            it = block.begin()
            while not it.atEnd():
                frag = it.fragment()
                if frag.isValid() and frag.charFormat().isAnchor():
                    cur = QTextCursor(doc)
                    cur.setPosition(frag.position())
                    cur.setPosition(frag.position() + frag.length(), QTextCursor.KeepAnchor)
                    cur.mergeCharFormat(link)
                it += 1
            block = block.next()

    def page_tools(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        filters, fl = card()
        fl.setSpacing(8)
        search_row = QHBoxLayout()
        self.tools_search = QLineEdit()
        self.tools_search.setPlaceholderText("Pesquisar (ex.: nmap, subdomínios, metadados, crt.sh)")
        self.tools_search.setClearButtonEnabled(True)
        self.tools_search.textChanged.connect(self.filter_tools)
        search_row.addWidget(self.tools_search, 1)
        self.tools_kind = QComboBox()
        self.tools_kind.addItems(["Todos os tipos", *tools_catalog.KINDS])
        self.tools_kind.currentIndexChanged.connect(self.filter_tools)
        search_row.addWidget(self.tools_kind)
        fl.addLayout(search_row)
        grid = QGridLayout()
        grid.setHorizontalSpacing(6)
        grid.setVerticalSpacing(6)
        self.tools_area_buttons: dict[str, QPushButton] = {}
        for i, area in enumerate(["Todas", *tools_catalog.AREAS]):
            n = len(tools_catalog.TOOLS) if area == "Todas" else sum(t["area"] == area for t in tools_catalog.TOOLS)
            b = pill(f"{area} ({n})")
            b.setAutoExclusive(True)
            b.clicked.connect(self.filter_tools)
            grid.addWidget(b, i // 4, i % 4)
            self.tools_area_buttons[area] = b
        self.tools_area_buttons["Todas"].setChecked(True)
        fl.addLayout(grid)
        self.tools_count = hint("")
        fl.addWidget(self.tools_count)
        lay.addWidget(filters)

        body = QWidget()
        bl = QVBoxLayout(body)
        bl.setContentsMargins(0, 0, 0, 0)
        bl.setSpacing(10)
        self.tools_cards: list[tuple[dict[str, str], QFrame]] = []
        for tool in tools_catalog.TOOLS:
            frame, cl = card(tool["name"])
            cl.setSpacing(6)
            cl.addWidget(hint(f"{tool['area']}  ·  {tool['kind']}  ·  {tool['module']}"))
            for label, key in (("O que identifica", "finds"), ("Como", "how"), ("A quem faz pedidos", "contacts"),
                               ("Equivale a", "equivalent")):
                text = QLabel(f"<b>{label}:</b> {_esc(tool[key])}")
                text.setWordWrap(True)
                text.setTextInteractionFlags(Qt.TextSelectableByMouse)
                cl.addWidget(text)
            bl.addWidget(frame)
            self.tools_cards.append((tool, frame))
        self.tools_empty = hint("Nenhuma ferramenta corresponde ao filtro.")
        bl.addWidget(self.tools_empty)
        bl.addStretch(1)
        lay.addWidget(scrollable(body), 1)
        self.filter_tools()
        return w

    def filter_tools(self, *_args) -> None:
        area = next((a for a, b in self.tools_area_buttons.items() if b.isChecked()), "Todas")
        kind = self.tools_kind.currentText()
        shown = 0
        for tool, frame in self.tools_cards:
            visible = tools_catalog.matches(tool, area, self.tools_search.text()) and (
                kind == "Todos os tipos" or tool["kind"] == kind)
            frame.setVisible(visible)
            shown += visible
        self.tools_empty.setVisible(shown == 0)
        self.tools_count.setText(f"{shown} de {len(self.tools_cards)} ferramentas")

    def go_to(self, title: str) -> None:
        self.tabs.setCurrentIndex(self.tabs.titles.index(title))

    def on_tab(self, index: int) -> None:
        name = self.tabs.tabText(index)
        if name == "Início":
            self.refresh_home()
        elif name == "Resultados":
            self.refresh_results()
        elif name == "Agendamento":
            self.refresh_schedules()

    # ------------------------------------------------------------- página inicial
    def tab_home(self) -> QWidget:
        w = QWidget()
        outer = QVBoxLayout(w)
        body = QWidget()
        body.setMaximumWidth(1040)
        lay = QVBoxLayout(body)
        lay.setContentsMargins(0, 8, 0, 0)
        lay.setSpacing(6)
        self.home_hello = QLabel()
        self.home_hello.setObjectName("homeHello")
        lay.addWidget(self.home_hello)
        ask = QLabel("Que domínio quer ver de fora?")
        ask.setObjectName("homeAsk")
        lay.addWidget(ask)
        lay.addSpacing(10)
        row = QHBoxLayout()
        row.setSpacing(10)
        self.home_target = QLineEdit()
        self.home_target.setObjectName("homeTarget")
        self.home_target.setPlaceholderText("exemplo.pt")
        self.home_target.setAccessibleName("Domínio a analisar")
        self.home_target.setMaximumWidth(560)
        self.home_target.returnPressed.connect(self.home_scan)
        self.home_target.textChanged.connect(lambda t: self.home_auth.set_targets(parse_targets(t)))
        go = primary("Analisar")
        go.setMinimumHeight(44)
        go.clicked.connect(self.home_scan)
        row.addWidget(self.home_target, 1)
        row.addWidget(go)
        row.addStretch(1)
        lay.addLayout(row)
        self.home_flow = hint("")
        self.home_flow.setWordWrap(True)
        lay.addWidget(self.home_flow)
        self.home_auth = AuthCheck()
        lay.addWidget(self.home_auth)
        self.home_msg = InlineMessage()
        self.home_auth.box.toggled.connect(lambda on: on and self.home_msg.clear())
        self.home_msg.setMaximumWidth(720)
        lay.addWidget(self.home_msg)
        lay.addSpacing(18)

        grid = QHBoxLayout()
        grid.setSpacing(16)
        rbox, rl = card("Últimas análises")
        self.home_results_box = QVBoxLayout()
        self.home_results_box.setSpacing(0)
        rl.addLayout(self.home_results_box)
        self.home_all = QPushButton("Ver todas as análises")
        self.home_all.setObjectName("link")
        self.home_all.setCursor(Qt.PointingHandCursor)
        self.home_all.clicked.connect(lambda: self.go_to("Resultados"))
        rl.addWidget(self.home_all, 0, Qt.AlignLeft)
        grid.addWidget(rbox, 3, Qt.AlignTop)
        right = QVBoxLayout()
        right.setSpacing(16)
        jbox, jl = card("A correr agora")
        self.home_jobs_box = QVBoxLayout()
        self.home_jobs_box.setSpacing(6)
        jl.addLayout(self.home_jobs_box)
        right.addWidget(jbox)
        sbox, sl = card("Próximas rotinas")
        self.home_sched_box = QVBoxLayout()
        self.home_sched_box.setSpacing(8)
        sl.addLayout(self.home_sched_box)
        to_sched = QPushButton("Abrir Agendamento")
        to_sched.setObjectName("link")
        to_sched.setCursor(Qt.PointingHandCursor)
        to_sched.clicked.connect(lambda: self.go_to("Agendamento"))
        sl.addWidget(to_sched, 0, Qt.AlignLeft)
        right.addWidget(sbox)
        right.addStretch(1)
        grid.addLayout(right, 2)
        lay.addLayout(grid)
        lay.addStretch(1)
        outer.addWidget(body, 1)
        self._home_jobs_key: Any = None
        return scrollable(w)

    @staticmethod
    def _clear(layout: QVBoxLayout) -> None:
        while layout.count():
            item = layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.hide()                 # sai já do ecrã; o deleteLater só corre no próximo ciclo
                widget.deleteLater()

    @staticmethod
    def _empty(text: str) -> QLabel:
        lab = QLabel(text)
        lab.setObjectName("emptyState")
        lab.setWordWrap(True)
        lab.setAlignment(Qt.AlignLeft | Qt.AlignTop)
        return lab

    @staticmethod
    def _when(stamp: str | None) -> str:
        try:
            moment = datetime.fromisoformat((stamp or "")[:19])
        except ValueError:
            return ""
        days = (date.today() - moment.date()).days
        if days == 0:
            return "hoje, " + moment.strftime("%H:%M")
        if days == 1:
            return "ontem, " + moment.strftime("%H:%M")
        if 1 < days < 7:
            return f"há {days} dias"
        return moment.strftime("%d/%m/%Y")

    def _result_row(self, r: dict[str, Any]) -> QWidget:
        full = storage.load_result(r["scan_id"]) or {}
        counts = {k: 0 for k in SEV_POINTS}
        for t in full.get("targets", []):
            for k, v in (t.get("summary", {}).get("counts") or {}).items():
                if k in counts:
                    counts[k] += int(v or 0)
        sev = "alta" if r["score"] >= 60 else "media" if r["score"] >= 25 else "baixa"
        row = ClickableRow()
        row.setAccessibleName(f"{', '.join(r['targets'])}: exposição {r['score']} de 100")
        g = QGridLayout(row)
        g.setContentsMargins(6, 10, 6, 10)
        g.setHorizontalSpacing(14)
        g.setVerticalSpacing(5)
        title = _label(", ".join(r["targets"]) or r["scan_id"], "rowTitle")
        title.setTextFormat(Qt.PlainText)
        score = _label(f"{r['score']}/100", f"score_{sev}")
        score.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        bar = ExposureBar()
        bar.setFixedHeight(7)
        bar.set_counts(counts)
        _passive(bar)
        meta = _label(f"{counts['alta']} alta, {counts['media']} média, {counts['baixa']} baixa", "rowMeta")
        when = _label(self._when(r.get("started_at")) + (f"  (rotina {r['schedule']})" if r.get("schedule") else ""), "rowMeta")
        when.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        g.addWidget(title, 0, 0)
        g.addWidget(score, 0, 1)
        g.addWidget(bar, 1, 0, 1, 2)
        g.addWidget(meta, 2, 0)
        g.addWidget(when, 2, 1)
        g.setColumnStretch(0, 1)
        row.clicked.connect(lambda sid=r["scan_id"]: self.open_result(sid))
        return row

    def refresh_home(self) -> None:
        if not hasattr(self, "home_results_box"):
            return
        hour = datetime.now().hour
        hello = "Bom dia" if 5 <= hour < 12 else "Boa tarde" if 12 <= hour < 20 else "Boa noite"
        s = storage.load_settings()
        org = (s.get("organization") or "").strip()
        self.home_hello.setText(f"{hello}, {org}." if org else f"{hello}.")
        default = s.get("default_flow", "completo")
        label = all_flows().get(default, {}).get("label") or default
        self.home_flow.setText(f"Usa o fluxo predefinido: {label}. Para vários domínios ou outro fluxo, use Analisar.")

        self._clear(self.home_results_box)
        rows = storage.list_results()
        for r in rows[:5]:
            self.home_results_box.addWidget(self._result_row(r))
        if not rows:
            self.home_results_box.addWidget(self._empty(
                "Ainda não há análises. Escreva um domínio acima e clique em Analisar para ver o que ele expõe."))
        self.home_all.setVisible(len(rows) > 0)

        self._clear(self.home_sched_box)
        nxt = scheduler.next_runs()
        items = [i for i in storage.load_schedules() if i.get("enabled", True)]
        items.sort(key=lambda i: nxt.get(i["id"]) or "9999")
        for i in items[:3]:
            box = QWidget()
            bl = QVBoxLayout(box)
            bl.setContentsMargins(0, 0, 0, 0)
            bl.setSpacing(1)
            name = QLabel(i["name"])
            name.setObjectName("rowTitle")
            name.setTextFormat(Qt.PlainText)
            when = QLabel(f"{nxt.get(i['id']) or 'sem data marcada'}  ({describe(i)})")
            when.setObjectName("rowMeta")
            when.setWordWrap(True)
            bl.addWidget(name)
            bl.addWidget(when)
            self.home_sched_box.addWidget(box)
        if not items:
            self.home_sched_box.addWidget(self._empty("Sem rotinas ativas. Em Agendamento pode marcar análises regulares."))
        self._home_jobs_key = None
        self.update_home_jobs(jobs.list())

    def update_home_jobs(self, listing: list[dict[str, Any]]) -> None:
        if not hasattr(self, "home_jobs_box"):
            return
        running = [j for j in listing if j["status"] == "a correr"]
        key = [(j["id"], j.get("percent"), tuple(j.get("progress", {}).items())) for j in running]
        if key == self._home_jobs_key:
            return
        self._home_jobs_key = key
        self._clear(self.home_jobs_box)
        for j in running:
            box = QWidget()
            bl = QVBoxLayout(box)
            bl.setContentsMargins(0, 0, 0, 0)
            bl.setSpacing(1)
            name = QLabel(", ".join(j["targets"]))
            name.setObjectName("rowTitle")
            name.setTextFormat(Qt.PlainText)
            progress = list(j.get("progress", {}).items())
            step = QLabel(step_text(*progress[-1]) if progress else "A começar…")
            step.setObjectName("rowMeta")
            step.setWordWrap(True)
            bl.addWidget(name)
            bl.addWidget(job_progress_widget(j, inset=False))
            bl.addWidget(step)
            self.home_jobs_box.addWidget(box)
        if not running:
            self.home_jobs_box.addWidget(self._empty("Nada a correr. As análises que iniciar aparecem aqui."))

    def home_scan(self) -> None:
        targets = parse_targets(self.home_target.text())
        if not targets:
            self.home_msg.warn("Escreva um domínio, por exemplo exemplo.pt.")
            return
        if not self.home_auth.ok():
            self.home_auth.flag()
            self.home_msg.warn("Marque primeiro a confirmação de autorização para este domínio.")
            return
        self.home_auth.remember()
        try:
            jobs.start(config_for(targets))
        except ValueError as exc:
            self.home_msg.error(str(exc))
            return
        self.home_target.clear()
        self.home_msg.ok(f"Análise de {', '.join(targets)} iniciada. O progresso aparece em A correr agora.")
        self.poll_jobs()

    # --------------------------------------------------------------- analisar
    def tab_scan(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        box, b = card("Nova análise")
        b.addWidget(QLabel("Sites ou domínios, um por linha:"))
        self.scan_targets = QPlainTextEdit()
        self.scan_targets.setPlaceholderText("exemplo.pt\nloja.exemplo.pt")
        self.scan_targets.setMaximumHeight(96)
        self.scan_targets.setMaximumWidth(FORM_FIELD_MAX)
        self.scan_targets.textChanged.connect(lambda: self.scan_auth.set_targets(parse_targets(self.scan_targets.toPlainText())))
        b.addWidget(self.scan_targets)
        b.addSpacing(6)
        b.addWidget(QLabel("Fluxo de procura:"))
        self.flow_cards_host = QWidget()
        self.flow_cards = QGridLayout(self.flow_cards_host)
        self.flow_cards.setContentsMargins(0, 0, 0, 0)
        self.flow_cards.setSpacing(10)
        self.flow_card_widgets: dict[str, OptionCard] = {}
        b.addWidget(self.flow_cards_host)
        manage = QPushButton("Gerir fluxos de procura")
        manage.setObjectName("link")
        manage.setCursor(Qt.PointingHandCursor)
        manage.clicked.connect(lambda: self.go_to("Fluxos de procura"))
        b.addWidget(manage, 0, Qt.AlignLeft)
        b.addSpacing(4)
        self.scan_auth = AuthCheck()
        b.addWidget(self.scan_auth)
        self.scan_msg = InlineMessage()
        self.scan_auth.box.toggled.connect(lambda on: on and self.scan_msg.clear())
        b.addWidget(self.scan_msg, 0, Qt.AlignLeft)
        go = primary("Iniciar análise")
        go.clicked.connect(self.start_scan)
        r2 = QHBoxLayout()
        r2.addWidget(go)
        r2.addStretch(1)
        b.addLayout(r2)
        lay.addWidget(box)

        ibox, ib = card("Análise de IP: scanning, enumeração e vulnerabilidades")
        ib.addWidget(hint("Para uma máquina ou rede sem domínio (ex.: a VM do laboratório): descoberta de hosts numa rede, "
                          "varrimento de portas com as técnicas das aulas, enumeração dos serviços, vulnerabilidades "
                          "(nmap, Nessus e OpenVAS) e o relatório da Etapa 3 com a mitigação."))
        ir = QHBoxLayout()
        ip_go = QPushButton("Analisar IPs ou rede…")
        ip_go.clicked.connect(self.new_ip_analysis)
        ir.addWidget(ip_go)
        self.ip_history = QComboBox()
        self.ip_history.setMinimumContentsLength(24)
        self.ip_history.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        ir.addWidget(self.ip_history, 1)
        ip_open = QPushButton("Abrir")
        ip_open.setToolTip("Ver uma análise de IP guardada, gerar o relatório ou importar o Nessus/OpenVAS para ela.")
        ip_open.clicked.connect(self.open_ip_analysis)
        ir.addWidget(ip_open)
        ib.addLayout(ir)
        lay.addWidget(ibox)
        self.refresh_ip_history()

        jbox, j = card("Em segundo plano")
        self.jobs_table = make_table(["Início", "Alvos", "Estado", "Progresso", "Passo atual"])
        self.jobs_table.doubleClicked.connect(self.open_job_result)
        self.jobs_table.itemSelectionChanged.connect(self.update_job_buttons)
        self.jobs_empty = QLabel("Ainda não correu nenhuma análise nesta sessão. Indique um site ou domínio acima e "
                                 "clique em Iniciar análise; o progresso aparece aqui.")
        self.jobs_empty.setObjectName("emptyState")
        self.jobs_empty.setWordWrap(True)
        self.jobs_empty.setAlignment(Qt.AlignLeft | Qt.AlignTop)
        j.addWidget(self.jobs_empty, 1)
        j.addWidget(self.jobs_table, 1)
        self.jobs_open_btn = QPushButton("Ver resultado")
        self.jobs_open_btn.clicked.connect(self.open_job_result)
        self.jobs_steps_btn = QPushButton("Ver etapas")
        self.jobs_steps_btn.setToolTip("Lista das etapas da análise (feitas, a correr e por fazer) e o registo, em tempo real.")
        self.jobs_steps_btn.clicked.connect(self.open_job_steps)
        r3 = QHBoxLayout()
        r3.addWidget(self.jobs_steps_btn)
        r3.addWidget(self.jobs_open_btn)
        r3.addStretch(1)
        j.addLayout(r3)
        lay.addWidget(jbox, 1)
        return scrollable(w)

    def selected_flow(self) -> str:
        return next((k for k, c in self.flow_card_widgets.items() if c.isChecked()),
                    storage.load_settings().get("default_flow", "completo"))

    def pick_flow(self, key: str) -> None:
        for k, c in self.flow_card_widgets.items():
            c.setChecked(k == key)

    def _rebuild_flow_cards(self, flows: dict[str, Any], default: str) -> None:
        keep = self.selected_flow() if self.flow_card_widgets else default
        while self.flow_cards.count():
            item = self.flow_cards.takeAt(0)
            if item.widget() is not None:
                item.widget().hide()
                item.widget().deleteLater()
        self.flow_card_widgets = {}
        for i, (key, f) in enumerate(flows.items()):
            steps = ", ".join(STEP_NAMES.get(m, m) for m in f.get("modules", []))
            intrusive = "ports" in f.get("modules", [])
            desc = (f.get("description") or "").strip()
            short = desc.split(". ")[0].rstrip(".")
            probes = bool(f.get("attack_probes"))
            tags = (([("Predefinido", False)] if key == default else []) + ([("Analisa portas", True)] if intrusive else [])
                    + ([("Sondas de atacante", True)] if probes else []))
            card_ = OptionCard(key, f.get("label", key), short, tags=tags, compact=True)
            card_.setToolTip((desc + "\n\n" if desc else "") + f"Passos: {steps}."
                             + ("\nManda pacotes aos IPs encontrados (análise de portas)." if intrusive else "")
                             + ("\nFaz as sondas de um ataque automático: muitos sites bloqueiam o IP." if probes else ""))
            card_.clicked.connect(lambda _=False, k=key: self.pick_flow(k))
            self.flow_cards.addWidget(card_, i // 3, i % 3)
            self.flow_card_widgets[key] = card_
        self.pick_flow(keep if keep in flows else default)

    def start_scan(self) -> None:
        targets = parse_targets(self.scan_targets.toPlainText())
        if not targets:
            return self.scan_msg.error("Escreva pelo menos um site ou domínio, por exemplo exemplo.pt.")
        if not self.scan_auth.ok():
            self.scan_auth.flag()
            return self.scan_msg.warn("Marque a confirmação de autorização para estes domínios.")
        self.scan_auth.remember()
        jobs.start(config_for(targets, self.selected_flow()))
        self.scan_msg.ok(f"Análise de {', '.join(targets)} iniciada. O progresso aparece em baixo.")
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
            detail = "\n".join(step_text(t, m) for t, m in j["progress"].items()) if running else (
                ("Relatório enviado por e-mail." if mail["sent"] else f"E-mail falhou: {mail['error']}") if mail else "")
            if j.get("schedule"):
                detail = f"[rotina: {j['schedule']}] " + detail
            pct = (str(j.get("percent", "")) if "percent" in j else "…") if running else ""
            rows.append([j["started_at"].replace("T", " "), ", ".join(j["targets"]), state, pct, detail])
            keys.append(j["id"])
            if not running and j["id"] not in self.finished_jobs:
                self.finished_jobs.add(j["id"])
                self.notify("Análise terminada" if j["status"] == "concluida" else "Análise falhou", ", ".join(j["targets"]))
                self.refresh_results()
                self.refresh_schedules()
                self.refresh_home()
        self.update_home_jobs(listing)
        if rows != getattr(self, "_jobs_rows", None):
            self._jobs_rows = rows
            current = self.jobs_table.currentRow()
            fill(self.jobs_table, rows, keys)
            for r, j in enumerate(listing):
                if j["status"] == "a correr":
                    item = self.jobs_table.item(r, 3)
                    item.setText("")
                    item.setSizeHint(QSize(210, 52))
                    self.jobs_table.setCellWidget(r, 3, job_progress_widget(j))
            self.jobs_table.resizeRowsToContents()
            if current >= 0:
                self.jobs_table.selectRow(current)
            self.jobs_empty.setVisible(not rows)
            self.jobs_table.setVisible(bool(rows))
            self.update_job_buttons()

    def selected_job(self) -> dict[str, Any] | None:
        job_id = selected_key(self.jobs_table)
        return jobs.jobs.get(job_id) if job_id else None

    def update_job_buttons(self) -> None:
        job = self.selected_job()
        self.jobs_open_btn.setEnabled(bool(job and job["status"] != "a correr" and job.get("scan_id")))
        self.jobs_steps_btn.setEnabled(job is not None)

    def open_job_result(self) -> None:
        job = self.selected_job()
        if job is None:
            return
        if job["status"] == "a correr" or not job.get("scan_id"):
            self.open_job_steps()
        else:
            self.open_result(job["scan_id"])

    def open_job_steps(self) -> None:
        job = self.selected_job()
        if job is None:
            return
        old = getattr(self, "_steps_dialog", None)
        if old is not None:
            old.close()
        self._steps_dialog = JobStepsDialog(self, job["id"], self.open_result)
        self._steps_dialog.show()

    # ------------------------------------------------------------------ fluxos
    def tab_flows(self) -> QWidget:
        w = QWidget()
        lay = QHBoxLayout(w)
        left, l = card("Fluxos")
        self.flow_list = QListWidget()
        self.flow_list.setObjectName("flowList")
        self.flow_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.flow_list.setWordWrap(True)
        self.flow_list.setTextElideMode(Qt.ElideNone)
        self.flow_list.setResizeMode(QListWidget.Adjust)        # volta a medir as linhas quando a largura muda
        self.flow_list.currentItemChanged.connect(self.load_flow_form)
        l.addWidget(self.flow_list, 1)
        grid = QGridLayout()
        grid.setSpacing(6)
        new_btn = QPushButton("Novo fluxo")
        new_btn.clicked.connect(self.new_flow)
        self.flow_dup_btn = QPushButton("Duplicar")
        self.flow_dup_btn.clicked.connect(self.duplicate_flow)
        self.flow_default_btn = QPushButton("Tornar predefinido")
        self.flow_default_btn.clicked.connect(self.set_default_flow)
        self.flow_delete_btn = danger("Apagar")
        self.flow_delete_btn.clicked.connect(self.delete_flow)
        grid.addWidget(new_btn, 0, 0)
        grid.addWidget(self.flow_dup_btn, 0, 1)
        grid.addWidget(self.flow_default_btn, 1, 0)
        grid.addWidget(self.flow_delete_btn, 1, 1)
        l.addLayout(grid)
        left.setFixedWidth(300)
        lay.addWidget(left, 1)

        right, r_outer = card()
        self.flow_title = QLabel("Editar fluxo")
        self.flow_title.setObjectName("cardTitle")
        r_outer.addWidget(self.flow_title)
        self.flow_note = hint("")
        r_outer.addWidget(self.flow_note)
        self.flow_editor = QWidget()
        r = QVBoxLayout(self.flow_editor)
        r.setContentsMargins(0, 0, 0, 0)
        r.setSpacing(8)
        r_outer.addWidget(self.flow_editor)
        form = QFormLayout()
        self.flow_label = QLineEdit()
        self.flow_label.setPlaceholderText("Por exemplo: Site da loja, semanal")
        form.addRow("Nome:", self.flow_label)
        r.addLayout(form)
        self.flow_editing_key: str | None = None
        self.flow_mods: dict[str, QCheckBox] = {}
        groups = (("Site", ("http", "tech", "source", "urls", "crawler", "active")),
                  ("Infraestrutura", ("dns", "whois", "rede", "motores")),
                  ("Organização", ("competitiva",)),
                  ("Análise de IP (intrusiva)", ("ports",)))
        grouped = [k for _, keys in groups for k in keys]
        groups += (("Outros", tuple(k for k in MODULES if k not in grouped)),)
        for title, keys in groups:
            keys = [k for k in keys if k in MODULES]
            if not keys:
                continue
            head = QLabel(title)
            head.setObjectName("groupTitle")
            r.addWidget(head)
            steps = QGridLayout()
            steps.setColumnStretch(1, 1)
            steps.setVerticalSpacing(6)
            steps.setHorizontalSpacing(14)
            for row_i, key in enumerate(keys):
                cb = QCheckBox(STEP_NAMES.get(key, key))
                cb.setToolTip(f"Identificador do passo: {key}")
                cb.setChecked(True)
                cb.setMinimumHeight(cb.sizeHint().height() + 4)
                cb.setMinimumWidth(cb.sizeHint().width() + 6)
                self.flow_mods[key] = cb
                steps.addWidget(cb, row_i, 0, Qt.AlignTop)
                label = hint("Varrimento de portas (nmap) sobre os IPs encontrados." if key == "ports" else MODULES[key])
                label.setMinimumWidth(120)
                label.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Minimum)
                steps.addWidget(label, row_i, 1, Qt.AlignVCenter)
            r.addLayout(steps)
            if "crawler" in keys:
                self.flow_crawler_box = QWidget()
                cl = QFormLayout(self.flow_crawler_box)
                cl.setContentsMargins(26, 2, 0, 4)
                self.flow_depth = QSpinBox()
                self.flow_depth.setMaximumWidth(140)
                self.flow_depth.setRange(0, 5)
                self.flow_depth.setSuffix(" níveis")
                self.flow_pages = QSpinBox()
                self.flow_pages.setMaximumWidth(140)
                self.flow_pages.setRange(1, 500)
                self.flow_pages.setSuffix(" páginas")
                self.flow_js = QCheckBox("Executar o JavaScript das páginas (mais lento; precisa do Playwright)")
                cl.addRow("Profundidade:", self.flow_depth)
                cl.addRow("Máximo:", self.flow_pages)
                cl.addRow(self.flow_js)
                r.addWidget(self.flow_crawler_box)
                self.flow_mods["crawler"].toggled.connect(self.flow_crawler_box.setVisible)
        self.flow_probes = QCheckBox("Sondas de atacante (intrusivo)")
        self.flow_probes.setToolTip("Pede páginas que não existem (.php, .aspx, .jsp) e caminhos de CMS (wp-json, readme, "
                                    "CHANGELOG), como um ataque automático faria. Mostra o que um atacante consegue saber, "
                                    "mas muitos sites com WAF/fail2ban bloqueiam o seu IP ao detetá-las.")
        r.addWidget(self.flow_probes)
        r.addWidget(hint("Fora do Completo. Se o site bloquear a análise, o relatório regista-o como proteção ativa."))
        self.flow_ports_box = QWidget()
        pb = QVBoxLayout(self.flow_ports_box)
        pb.setContentsMargins(26, 2, 0, 4)
        pb.addWidget(hint("Corre no fim, sobre os IPs encontrados pelos outros passos. Manda pacotes ao alvo."))
        self.flow_ports = PortScanFieldSet()
        pb.addWidget(self.flow_ports)
        r.addWidget(self.flow_ports_box)
        self.flow_mods["ports"].toggled.connect(self._toggle_flow_ports)
        self.flow_msg = InlineMessage()
        r.addWidget(self.flow_msg)
        save = primary("Guardar fluxo")
        save.clicked.connect(self.save_flow)
        rr = QHBoxLayout()
        rr.addWidget(save)
        rr.addStretch(1)
        r.addLayout(rr)
        r_outer.addStretch(1)
        right_scroll = scrollable(right)
        right_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        lay.addWidget(right_scroll, 3)
        return w

    def _toggle_flow_ports(self, on: bool) -> None:
        self.flow_ports_box.setVisible(on)
        self.flow_ports_box.setEnabled(on)

    def refresh_flows(self, select: str | None = None) -> None:
        flows = all_flows()
        default = storage.load_settings().get("default_flow", "completo")
        select = select or default
        self._rebuild_flow_cards(flows, default)
        for combo in (self.sched_flow,):
            combo.blockSignals(True)
            combo.clear()
            for key, f in flows.items():
                combo.addItem(f.get("label", key) + (", predefinido" if key == default else ""), key)
            combo.setCurrentIndex(max(0, combo.findData(default)))
            combo.blockSignals(False)
        self.flow_list.blockSignals(True)
        self.flow_list.clear()
        official = [k for k, f in flows.items() if f.get("builtin")]
        custom = [k for k in flows if k not in official]
        for title, keys, empty in (("Oficiais", official, ""),
                                   ("Personalizados", custom, "Ainda não tem nenhum. Use Novo fluxo ou Duplicar.")):
            head = QListWidgetItem(title)
            head.setFlags(Qt.NoItemFlags)                         # título da secção: não se seleciona
            self.flow_list.addItem(head)
            if not keys and empty:
                note = QListWidgetItem(empty)
                note.setFlags(Qt.NoItemFlags)
                self.flow_list.addItem(note)
            for key in keys:
                f = flows[key]
                item = QListWidgetItem(f.get("label", key) + ("\npredefinido" if key == default else ""))
                item.setData(Qt.UserRole, key)
                if f.get("builtin"):
                    item.setToolTip("Fluxo oficial: não se altera. Use Duplicar para criar uma cópia editável.")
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
        default = storage.load_settings().get("default_flow", "completo")
        self.flow_editing_key = None if builtin else key
        self.flow_title.setText(f.get("label", key))
        self.flow_label.setText(f.get("label", key))
        self.flow_label.setToolTip(f"Identificador interno: {key}")
        for m, cb in self.flow_mods.items():
            cb.setChecked(m in f["modules"])
        self.flow_depth.setValue(int(f.get("crawl_depth", 2)))
        self.flow_pages.setValue(int(f.get("crawl_max_pages", 40)))
        self.flow_js.setChecked(bool(f.get("render_js")))
        self.flow_probes.setChecked(bool(f.get("attack_probes")))
        self.flow_crawler_box.setVisible("crawler" in f["modules"])
        self.flow_ports.set_values(f.get("port_scan") or {})
        self._toggle_flow_ports("ports" in f["modules"])
        self.flow_editor.setEnabled(not builtin)
        self.flow_delete_btn.setEnabled(not builtin)
        self.flow_default_btn.setEnabled(key != default)
        self.flow_dup_btn.setEnabled(True)
        self.flow_msg.clear()
        self.flow_note.setText("Este é um fluxo oficial e não se altera. Para o mudar, use Duplicar: fica uma cópia "
                               "editável." if builtin else "")
        self.flow_note.setVisible(builtin)

    def new_flow(self) -> None:
        self.flow_list.blockSignals(True)
        self.flow_list.setCurrentItem(None)
        self.flow_list.blockSignals(False)
        self.flow_label.setText("")
        self.flow_title.setText("Fluxo novo")
        self._edit_unsaved_flow()

    def duplicate_flow(self) -> None:
        item = self.flow_list.currentItem()
        if not item:
            return self.flow_msg.error("Escolha na lista o fluxo a duplicar.")
        label = all_flows()[item.data(Qt.UserRole)].get("label", item.data(Qt.UserRole))
        self.flow_list.blockSignals(True)
        self.flow_list.setCurrentItem(None)
        self.flow_list.blockSignals(False)
        self.flow_label.setText(f"{label} (cópia)")
        self.flow_title.setText(f"Cópia de {label}")
        self._edit_unsaved_flow()

    def _edit_unsaved_flow(self) -> None:
        self.flow_editing_key = None
        self.flow_editor.setEnabled(True)
        self.flow_delete_btn.setEnabled(False)
        self.flow_default_btn.setEnabled(False)
        self.flow_dup_btn.setEnabled(False)
        self.flow_msg.clear()
        self.flow_note.setText("Ainda não está guardado. Dê-lhe um nome, escolha os passos e clique em Guardar fluxo.")
        self.flow_note.setVisible(True)
        self.flow_label.setFocus()
        self.flow_label.selectAll()

    @staticmethod
    def flow_key_for(name: str, taken: set[str]) -> str:
        """Identificador a partir do nome: 'Site da Loja!' -> 'site-da-loja' (único, até 30 caracteres)."""
        import re
        import unicodedata
        base = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
        base = re.sub(r"[^a-z0-9]+", "-", base).strip("-")[:30].strip("-") or "fluxo"
        key, n = base, 2
        while key in taken:
            suffix = f"-{n}"
            key, n = base[:30 - len(suffix)] + suffix, n + 1
        return key

    def save_flow(self) -> None:
        name = self.flow_label.text().strip()
        if not name:
            return self.flow_msg.error("Dê um nome ao fluxo, por exemplo: Site da loja, semanal.")
        modules = [m for m, cb in self.flow_mods.items() if cb.isChecked()]
        if not modules:
            return self.flow_msg.error("Escolha pelo menos um passo.")
        flows = all_flows()
        key = self.flow_editing_key or self.flow_key_for(name, set(flows))
        s = storage.load_settings()
        port_scan = self.flow_ports.values()
        port_scan.enabled = "ports" in modules
        s["flows"][key] = {"label": name, "description": "", "modules": modules,
                           "crawl_depth": self.flow_depth.value(), "crawl_max_pages": self.flow_pages.value(),
                           "render_js": self.flow_js.isChecked(), "attack_probes": self.flow_probes.isChecked(),
                           "port_scan": asdict(port_scan)}
        storage.save_settings(s)
        self.refresh_flows(key)
        self.flow_msg.ok(f"Fluxo “{name}” guardado. Já aparece em Analisar e no Agendamento.")

    def set_default_flow(self) -> None:
        item = self.flow_list.currentItem()
        if item:
            s = storage.load_settings()
            s["default_flow"] = item.data(Qt.UserRole)
            storage.save_settings(s)
            self.refresh_flows(item.data(Qt.UserRole))
            self.flow_msg.ok("Passa a ser o fluxo usado quando não escolhe outro.")

    def delete_flow(self) -> None:
        item = self.flow_list.currentItem()
        if not item:
            return
        key = item.data(Qt.UserRole)
        f = all_flows()[key]
        if f.get("builtin"):
            return
        if confirm(self, f"Apagar o fluxo “{f.get('label', key)}”?",
                   "As rotinas que o usam passam a usar o fluxo Completo.", "Apagar fluxo"):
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
                         "No fim é gerado o relatório, e enviado por e-mail se o tiver ativado nas Definições."))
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
        self.sched_date.setDisplayFormat("dd/MM/yyyy")
        self.sched_date.setMaximumWidth(180)
        self.sched_day = QSpinBox()
        self.sched_day.setMaximumWidth(140)
        self.sched_day.setRange(1, 28)
        self.sched_day.setToolTip("De 1 a 28, para existir em todos os meses.")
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
        self.sched_preview = QLabel()
        self.sched_preview.setObjectName("detailTitle")
        self.sched_preview.setWordWrap(True)
        b.addWidget(self.sched_preview)
        self.sched_auth = AuthCheck("Confirmo que tenho autorização para analisar estes sistemas de forma recorrente.")
        b.addWidget(self.sched_auth)
        self.sched_msg = InlineMessage()
        b.addWidget(self.sched_msg)
        for sig in (self.sched_name.textChanged, self.sched_targets.textChanged, self.sched_flow.currentIndexChanged,
                    self.sched_kind.currentIndexChanged, self.sched_time.timeChanged, self.sched_date.dateChanged,
                    self.sched_day.valueChanged):
            sig.connect(self.update_sched_preview)
        for cb in self.sched_days:
            cb.toggled.connect(self.update_sched_preview)
        save = primary("Guardar rotina")
        save.clicked.connect(self.save_schedule)
        r = QHBoxLayout()
        r.addWidget(save)
        r.addStretch(1)
        b.addLayout(r)
        lay.addWidget(box)

        lbox, l = card("Rotinas")
        self.sched_table = make_table(["Rotina", "Alvos", "Quando", "Próxima", "Última", "Estado"], stretch=1)
        self.sched_table.itemSelectionChanged.connect(self.update_sched_buttons)
        self.sched_empty = QLabel("Ainda não há rotinas. Preencha o formulário acima para analisar os seus domínios com regularidade.")
        self.sched_empty.setObjectName("emptyState")
        self.sched_empty.setWordWrap(True)
        l.addWidget(self.sched_empty)
        l.addWidget(self.sched_table)
        row = QHBoxLayout()
        self.sched_run_btn = QPushButton("Correr agora")
        self.sched_run_btn.clicked.connect(self.run_schedule_now)
        self.sched_toggle_btn = QPushButton("Pausar")
        self.sched_toggle_btn.clicked.connect(self.toggle_schedule)
        self.sched_delete_btn = danger("Apagar")
        self.sched_delete_btn.clicked.connect(self.delete_schedule)
        for btn in (self.sched_run_btn, self.sched_toggle_btn, self.sched_delete_btn):
            row.addWidget(btn)
        row.addStretch(1)
        l.addLayout(row)
        lay.addWidget(lbox, 1)
        self.update_sched_form()
        self.update_sched_buttons()
        return scrollable(w)

    def _sched_draft(self) -> dict[str, Any]:
        return {"name": self.sched_name.text().strip(), "targets": parse_targets(self.sched_targets.toPlainText()),
                "flow": self.sched_flow.currentData(), "kind": self.sched_kind.currentData(),
                "time": self.sched_time.time().toString("HH:mm"), "date": self.sched_date.date().toString("yyyy-MM-dd"),
                "day": self.sched_day.value(), "weekdays": [i for i, cb in enumerate(self.sched_days) if cb.isChecked()]}

    def update_sched_preview(self, *_args) -> None:
        draft = self._sched_draft()
        self.sched_auth.set_targets(draft["targets"])
        try:
            item = validate(draft)
        except ValueError as exc:
            self.sched_preview.setText("")
            self.sched_preview.setToolTip(str(exc))
            return
        when = describe(item)
        if item["kind"] == "once":
            when = when.replace(item["date"], self.sched_date.date().toString("dd/MM/yyyy"))
        flow = self.sched_flow.currentText().replace(", predefinido", "")
        self.sched_preview.setText(f"Corre {when}, sobre {', '.join(item['targets'])}, com o fluxo {flow}.")

    def update_sched_buttons(self) -> None:
        sid = selected_key(self.sched_table)
        item = next((i for i in storage.load_schedules() if i["id"] == sid), None) if sid else None
        for btn in (self.sched_run_btn, self.sched_toggle_btn, self.sched_delete_btn):
            btn.setEnabled(item is not None)
        self.sched_toggle_btn.setText("Retomar" if item and not item.get("enabled", True) else "Pausar")

    def update_sched_form(self) -> None:
        kind = self.sched_kind.currentData()
        for widget, visible in ((self.sched_days_w, kind == "weekly"), (self.sched_date, kind == "once"), (self.sched_day, kind == "monthly")):
            self.sched_form.setRowVisible(widget, visible)

    def save_schedule(self) -> None:
        draft = self._sched_draft()
        try:
            item = validate(draft)
        except ValueError as exc:
            return self.sched_msg.error(str(exc))
        if not self.sched_auth.ok():
            return self.sched_msg.error("Marque a confirmação de autorização para estes alvos.")
        self.sched_auth.remember()
        saved = storage.upsert_schedule(item)
        scheduler.reload()
        self.refresh_schedules()
        self.refresh_home()
        self.sched_msg.ok(f"Rotina “{saved['name']}” guardada: corre {describe(saved)}.")

    def refresh_schedules(self) -> None:
        nxt = scheduler.next_runs()
        items = storage.load_schedules()
        flows = all_flows()
        fill(self.sched_table, [[i["name"], ", ".join(i["targets"]) + f"\nfluxo {flows.get(i.get('flow'), {}).get('label', i.get('flow'))}",
                                 describe(i), nxt.get(i["id"]) or "-", (i.get("last_run") or "-").replace("T", " "),
                                 "Ativa" if i.get("enabled", True) else "Em pausa"] for i in items], [i["id"] for i in items])
        self.sched_empty.setVisible(not items)
        self.sched_table.setVisible(bool(items))
        self.update_sched_buttons()

    def _schedule(self) -> dict[str, Any] | None:
        sid = selected_key(self.sched_table)
        return next((i for i in storage.load_schedules() if i["id"] == sid), None)

    def run_schedule_now(self) -> None:
        item = self._schedule()
        if item:
            run_schedule(item["id"])
            self.go_to("Analisar")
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
        if item and confirm(self, f"Apagar a rotina “{item['name']}”?", "As análises já feitas continuam nos Resultados.",
                            "Apagar rotina"):
            storage.delete_schedule(item["id"])
            scheduler.reload()
            self.refresh_schedules()
            self.refresh_home()

    # --------------------------------------------------------------- relatório
    def report_cards(self) -> tuple[QFrame, QFrame]:
        """Opções do relatório (página Relatórios das Definições) e envio automático (página E-mail)."""
        box, b = card("O que entra no relatório")
        b.addWidget(hint("Aplica-se a todos os relatórios: análises manuais, rotinas e os que guarda a partir dos Resultados."))
        self.rep_sections: dict[str, QCheckBox] = {}
        groups = (("Enquadramento", ("resumo", "metodologia")),
                  ("Site", ("http", "seguranca", "tech", "source", "urls", "crawler", "active")),
                  ("Infraestrutura", ("dns", "ports", "vulns")))
        grouped = [k for _, keys in groups for k in keys]
        groups += (("Outras", tuple(k for k in REPORT_SECTIONS if k not in grouped)),)   # secções futuras
        for title, keys in groups:
            keys = [k for k in keys if k in REPORT_SECTIONS]
            if not keys:
                continue
            head = QLabel(title)
            head.setObjectName("groupTitle")
            b.addWidget(head)
            for key in keys:
                cb = QCheckBox(REPORT_SECTIONS[key])
                self.rep_sections[key] = cb
                b.addWidget(cb)
        b.addSpacing(6)
        form = QFormLayout()
        self.rep_sev = QComboBox()
        for key, label in (("baixa", "Todos (alta, média e baixa)"), ("media", "Média e alta"), ("alta", "Só alta")):
            self.rep_sev.addItem(label, key)
        form.addRow("Gravidade mínima:", self.rep_sev)
        fw = QWidget()
        fl = QHBoxLayout(fw)
        fl.setContentsMargins(0, 0, 0, 0)
        self.rep_formats: dict[str, QCheckBox] = {}
        for key, label in FORMATS:
            cb = pill(label)
            self.rep_formats[key] = cb
            fl.addWidget(cb)
        fl.addStretch(1)
        form.addRow("Formatos:", fw)
        fw.setToolTip("Formatos gerados no fim de cada análise.")
        self.rep_level = QComboBox()
        for key, (name, audience, desc) in REPORT_LEVELS.items():
            self.rep_level.addItem(f"{name}: {audience}", key)
            self.rep_level.setItemData(self.rep_level.count() - 1, desc, Qt.ToolTipRole)
        form.addRow("Tipo de relatório por omissão:", self.rep_level)
        b.addLayout(form)
        self.rep_ask_level = QCheckBox("Perguntar sempre ao gerar ou descarregar")
        self.rep_ask_level.setToolTip("Se estiver desligado, usa o tipo por omissão. As análises agendadas e "
                                      "automáticas usam sempre o tipo por omissão.")
        b.addWidget(self.rep_ask_level)

        mbox, m = card("Enviar o relatório no fim de cada análise")
        self.rep_mail = QCheckBox("Enviar por e-mail quando uma análise acabar (3 PDF: possíveis falhas, configurações corretas e simplificado)")
        m.addWidget(self.rep_mail)
        mform = QFormLayout()
        self.rep_to = QLineEdit()
        self.rep_to.setPlaceholderText("seguranca@exemplo.pt, outro@exemplo.pt")
        mform.addRow("Destinatários:", self.rep_to)
        m.addLayout(mform)
        self.rep_smtp_hint = hint("")
        m.addWidget(self.rep_smtp_hint)
        return box, mbox

    def load_report_options(self) -> None:
        s = storage.load_settings()
        rep = s["report"]
        for key, cb in self.rep_sections.items():
            cb.setChecked(key in rep["sections"])
        for key, cb in self.rep_formats.items():
            cb.setChecked(key in rep["formats"])
        self.rep_sev.setCurrentIndex(max(0, self.rep_sev.findData(rep.get("min_severity", "baixa"))))
        self.rep_level.setCurrentIndex(max(0, self.rep_level.findData(report_level(rep.get("level")))))
        self.rep_ask_level.setChecked(bool(rep.get("ask_level", True)))
        self.rep_mail.setChecked(bool(rep.get("email_enabled")))
        self.rep_to.setText(rep.get("email_to", ""))
        self.rep_smtp_hint.setText(f"Envia através de {s['smtp']['host']}." if s["smtp"].get("host")
                                   else "Configure primeiro o servidor de e-mail (SMTP) na página E-mail.")

    def _report_from_form(self) -> dict[str, Any]:
        return {"sections": [k for k, cb in self.rep_sections.items() if cb.isChecked()],
                "formats": [k for k, cb in self.rep_formats.items() if cb.isChecked()] or ["pdf"],
                "min_severity": self.rep_sev.currentData(), "email_enabled": self.rep_mail.isChecked(),
                "email_to": self.rep_to.text().strip(), "level": self.rep_level.currentData() or "detalhado",
                "ask_level": self.rep_ask_level.isChecked()}

    def ask_report_level(self) -> str | None:
        """O nível do relatório a gerar: pergunta (se as definições o pedirem) ou usa o por omissão. None = cancelado."""
        rep = storage.load_settings()["report"]
        default = report_level(rep.get("level"))
        if not rep.get("ask_level", True):
            return default
        return ReportLevelDialog.ask(self, default)

    # -------------------------------------------------------------- resultados
    def tab_results(self) -> QWidget:
        self.res_stack = QStackedWidget()
        page = QWidget()
        lay = QVBoxLayout(page)
        box, b = card("Análises guardadas")
        self.res_table = make_table(["Data", "Alvos", "Exposição", "Achados", "Rotina"], stretch=1)
        self.res_table.doubleClicked.connect(lambda: self.open_result(selected_key(self.res_table)))
        self.res_table.itemSelectionChanged.connect(self.update_result_buttons)
        self.res_empty = QLabel("Ainda não há análises guardadas. Comece em Analisar: o resultado aparece aqui quando acabar.")
        self.res_empty.setObjectName("emptyState")
        self.res_empty.setWordWrap(True)
        b.addWidget(self.res_empty)
        b.addWidget(self.res_table)
        row = QHBoxLayout()
        self.res_open_btn = QPushButton("Abrir")
        self.res_open_btn.clicked.connect(lambda: self.open_result(selected_key(self.res_table)))
        self.res_delete_btn = danger("Apagar")
        self.res_delete_btn.clicked.connect(self.delete_result)
        export = QPushButton("Exportar tudo…")
        export.clicked.connect(self.export_all)
        imp = QPushButton("Importar…")
        imp.clicked.connect(self.import_all)
        for btn in (self.res_open_btn, self.res_delete_btn):
            row.addWidget(btn)
        row.addStretch(1)
        row.addWidget(export)
        row.addWidget(imp)
        b.addLayout(row)
        lay.addWidget(box)
        self.res_stack.addWidget(page)

        detail = QWidget()
        d = QVBoxLayout(detail)
        d.setSpacing(10)
        top = QHBoxLayout()
        back = QPushButton("← Análises")
        back.clicked.connect(lambda: self.res_stack.setCurrentIndex(0))
        top.addWidget(back)
        top.addStretch(1)
        mail = QPushButton("Enviar por e-mail…")
        mail.clicked.connect(self.email_result)
        ips_btn = QPushButton("Analisar IPs…")
        ips_btn.setToolTip("Varrimento de portas aos IPs encontrados nesta análise.")
        ips_btn.clicked.connect(self.analyze_ips)
        report_btn = primary("Relatório  ▾")
        report_menu = QMenu(report_btn)
        report_menu.addAction("Abrir PDF", self.open_pdf)
        report_menu.addSeparator()
        for key, label in FORMATS:
            report_menu.addAction(f"Guardar como {label}…", lambda k=key: self.save_report(k))
        report_btn.setMenu(report_menu)
        for btn in (mail, ips_btn, report_btn):
            top.addWidget(btn)
        d.addLayout(top)
        self.res_title = QLabel()
        self.res_title.setObjectName("resTitle")
        self.res_title.setTextFormat(Qt.PlainText)
        d.addWidget(self.res_title)
        self.res_meta = hint("")
        d.addWidget(self.res_meta)
        self.res_target_bar = QWidget()
        self.res_target_lay = QHBoxLayout(self.res_target_bar)
        self.res_target_lay.setContentsMargins(0, 2, 0, 2)
        self.res_target_lay.setSpacing(6)
        self.res_target_buttons: list[QPushButton] = []
        self.res_target_index = 0
        d.addWidget(self.res_target_bar)
        self.res_errors = QFrame()
        self.res_errors.setObjectName("warnbox")
        el_ = QVBoxLayout(self.res_errors)
        el_.setContentsMargins(14, 10, 14, 10)
        self.res_errors_text = QLabel()
        self.res_errors_text.setWordWrap(True)
        el_.addWidget(self.res_errors_text)
        d.addWidget(self.res_errors)
        # Painel de exposição: a pontuação e, ao lado, de onde vêm os pontos (barra dividida por gravidade).
        expo, el = card()
        el.setContentsMargins(22, 16, 22, 16)
        row = QHBoxLayout()
        row.setSpacing(28)
        score_col = QVBoxLayout()
        score_col.setSpacing(0)
        self.res_score = QLabel("0")
        self.res_score.setObjectName("scoreValue")
        self.res_score.setTextFormat(Qt.RichText)
        score_cap = QLabel("pontos de exposição")
        score_cap.setObjectName("scoreCaption")
        score_col.addWidget(self.res_score)
        score_col.addWidget(score_cap)
        score_col.addStretch(1)
        row.addLayout(score_col)
        bar_col = QVBoxLayout()
        bar_col.setSpacing(10)
        bar_col.addSpacing(10)
        self.res_bar = ExposureBar()
        bar_col.addWidget(self.res_bar)
        self.res_legend = QLabel()
        self.res_legend.setTextFormat(Qt.RichText)
        bar_col.addWidget(self.res_legend)
        self.res_scale = hint("")
        bar_col.addWidget(self.res_scale)
        row.addLayout(bar_col, 1)
        el.addLayout(row)
        d.addWidget(expo)

        self.res_tabs = QTabWidget()
        self.res_findings = FindingsView()
        self.res_tech, self.res_tech_box, self.res_tech_empty = self._table_page(
            ["Categoria", "Tecnologia", "Versão", "Confiança", "Evidência"])
        self.res_ports, self.res_ports_box, self.res_ports_empty = self._table_page(
            ["IP", "Porta", "Serviço", "Produto/versão"], note="⚠ marca portas de serviços que não devem estar expostos à internet.")
        self.res_vulns = VulnView()
        self.res_report = QTextBrowser()
        self.res_report.setOpenExternalLinks(True)
        self.res_report_box = QWidget()
        rbl = QVBoxLayout(self.res_report_box)
        rbl.setContentsMargins(0, 6, 0, 0)
        lvl_row = QHBoxLayout()
        lvl_row.addWidget(QLabel("Tipo de relatório:"))
        self.res_level_buttons: dict[str, QPushButton] = {}
        # O detalhado tem dois relatórios (possíveis falhas e configurações corretas); o simplificado, um.
        views = [("detalhado", "Detalhado: possíveis falhas", REPORT_LEVELS["detalhado"][2]),
                 ("configuracoes", "Detalhado: configurações corretas e dados obtidos",
                  "Os dados obtidos (domínios, IPs, e-mails, telefones, pessoas, tecnologias) e o que foi analisado e "
                  "está bem configurado, com o comando usado, o excerto do output e a origem dos "
                  "valores usados no comando."),
                 ("simplificado", "Simplificado (direção e RH)", REPORT_LEVELS["simplificado"][2])]
        for key, label, desc in views:
            pb = pill(label)
            pb.setAutoExclusive(True)
            pb.setToolTip(desc)
            pb.clicked.connect(lambda _=False, k=key: self.set_report_level(k))
            self.res_level_buttons[key] = pb
            lvl_row.addWidget(pb)
        lvl_row.addStretch(1)
        rbl.addLayout(lvl_row)
        rbl.addWidget(self.res_report, 1)
        self.res_level = report_level(storage.load_settings()["report"].get("level"))
        self.res_part = ""
        self.res_level_buttons[self.res_level].setChecked(True)
        self.res_tabs.addTab(self.res_findings, "Achados")
        self.res_tabs.addTab(self.res_tech_box, "Tecnologias")
        self.res_tabs.addTab(self.res_ports_box, "Portas")
        self.res_tabs.addTab(self.res_vulns, "Vulnerabilidades")
        self.res_tabs.addTab(self.res_report_box, "Relatório completo")
        tabs_card, tl = card()
        tl.setContentsMargins(16, 8, 16, 12)
        tl.addWidget(self.res_tabs)
        d.addWidget(tabs_card, 1)
        detail_area = scrollable(detail)
        detail_area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.res_stack.addWidget(detail_area)
        return self.res_stack

    @staticmethod
    def _table_page(headers: list[str], note: str = "") -> tuple[QTableWidget, QWidget, QLabel]:
        box = QWidget()
        lay = QVBoxLayout(box)
        lay.setContentsMargins(0, 8, 0, 0)
        empty = QLabel()
        empty.setObjectName("emptyState")
        empty.setWordWrap(True)
        table = make_table(headers)
        table.setMinimumHeight(260)
        lay.addWidget(empty)
        lay.addWidget(table, 1)
        if note:
            lay.addWidget(hint(note))
        return table, box, empty

    def update_result_buttons(self) -> None:
        has = selected_key(self.res_table) is not None
        self.res_open_btn.setEnabled(has)
        self.res_delete_btn.setEnabled(has)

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
        self.res_empty.setVisible(not rows)
        self.res_table.setVisible(bool(rows))
        self.update_result_buttons()

    def open_result(self, scan_id: str | None) -> None:
        result = storage.load_result(scan_id) if scan_id else None
        if not result:
            return self.error("Selecione uma análise na lista.")
        self.go_to("Resultados")
        self.show_result(result)
        self.res_stack.setCurrentIndex(1)

    def show_result(self, result: dict[str, Any]) -> None:
        self.current_result = result
        targets = result.get("targets", [])
        self.res_target_index = min(self.res_target_index, max(0, len(targets) - 1)) \
            if result.get("scan_id") == getattr(self, "_res_shown_id", None) else 0
        self._res_shown_id = result.get("scan_id")
        while self.res_target_lay.count():
            item = self.res_target_lay.takeAt(0)
            if item.widget() is not None:
                item.widget().hide()
                item.widget().deleteLater()
        self.res_target_buttons = []
        for i, t in enumerate(targets):
            b = pill(t.get("target", "?"))
            b.setAutoExclusive(True)
            b.clicked.connect(lambda _=False, n=i: self.select_target(n))
            self.res_target_lay.addWidget(b)
            self.res_target_buttons.append(b)
        self.res_target_lay.addStretch(1)
        self.res_target_bar.setVisible(len(targets) > 1)
        self.render_report_tab()
        self.select_target(self.res_target_index)

    def set_report_level(self, level: str) -> None:
        """Seletor do separador "Relatório completo": mostra o detalhado ou o simplificado."""
        self.res_part = "configuracoes" if level == "configuracoes" else ""
        self.res_level = "detalhado" if self.res_part else report_level(level)
        self.res_level_buttons[self.res_part or self.res_level].setChecked(True)
        self.render_report_tab()

    def render_report_tab(self) -> None:
        if not self.current_result:
            return
        s = storage.load_settings()
        options = {**s["report"], "level": self.res_level, "part": self.res_part}
        self.res_report.setHtml(builder.render_html(self.current_result, options, s.get("organization", ""),
                                                    css=report_css(self.dark)))

    def select_target(self, index: int) -> None:
        self.res_target_index = index
        if 0 <= index < len(self.res_target_buttons):
            self.res_target_buttons[index].setChecked(True)
        self.show_target()

    def show_target(self) -> None:
        result = self.current_result
        if not result or not result.get("targets"):
            return
        t = result["targets"][min(self.res_target_index, len(result["targets"]) - 1)]
        s = t.get("summary", {})
        counts = s.get("counts", {})
        score = s.get("exposure_score", 0)
        when = str(result.get("started_at", "")).replace("T", " ")[:16]
        flow = all_flows().get(result.get("config", {}).get("preset") or "", {}).get("label") or result.get("config", {}).get("preset")
        steps = ", ".join(STEP_NAMES.get(m, m) for m in t.get("modules_run", []))
        mail = result.get("email")
        extra = "" if not mail else (" Relatório enviado para " + ", ".join(mail["to"]) + "." if mail.get("sent")
                                     else f" O envio por e-mail falhou: {mail.get('error')}.")
        self.res_title.setText(t.get("target", "?") if len(result["targets"]) == 1 else
                               ", ".join(x.get("target", "?") for x in result["targets"]))
        self.res_meta.setText(f"Análise de {when} com o fluxo {flow}, em {t.get('duration_seconds', '?')} s. "
                              f"Passos: {steps}.{extra}")
        self.res_meta.setToolTip(f"Identificador: {result.get('scan_id')}")
        errors = t.get("errors", {})
        self.res_errors_text.setText("Alguns passos não terminaram, por isso o resultado pode estar incompleto:\n"
                                     + "\n".join(f"{STEP_NAMES.get(k, k)}: {v}" for k, v in errors.items()))
        self.res_errors.setVisible(bool(errors))

        self.res_score.setText(f"{score}<span style='font-size:18px;font-weight:400;color:{THEME['muted']}'> / 100</span>")
        self.res_score.setStyleSheet(f"color:{SEV_COLORS[s.get('exposure_level', 'baixa')]}")
        self.res_bar.set_counts(counts)
        plural = {"alta": ("alta", "altas"), "media": ("média", "médias"), "baixa": ("baixa", "baixas")}
        parts = []
        for key in ("alta", "media", "baixa"):
            n = counts.get(key, 0)
            word = plural[key][0 if n == 1 else 1]
            parts.append(f"<span style='color:{SEV_COLORS[key]}'>■</span>&nbsp;<b>{n}</b> {word} "
                         f"<span style='color:{THEME['muted']}'>({n * SEV_POINTS[key]} pontos)</span>")
        self.res_legend.setText("&nbsp;&nbsp;&nbsp;&nbsp;".join(parts))
        raw = sum(counts.get(k, 0) * SEV_POINTS[k] for k in SEV_POINTS)
        self.res_scale.setText("Cada achado alto soma 15 pontos, médio 6 e baixo 2. Serve para comparar análises do mesmo alvo."
                               + (f" Estes achados somam {raw} pontos; a escala para nos 100." if raw > 100 else ""))

        findings = refresh_findings(t)                 # análises antigas: textos atuais, sem mudar o JSON
        self.res_findings.set_findings(findings)
        techs = (t.get("tech") or {}).get("technologies", [])
        fill(self.res_tech, [[x["category"], x["name"], x["version"] or "-", f"{x['confidence']}%", "; ".join(x["evidence"])]
                             for x in techs])
        no_tech = "O fluxo usado não inclui a deteção de tecnologias." if "tech" not in t.get("modules_run", []) \
            else "Não foi identificada nenhuma tecnologia neste alvo."
        self.res_tech_empty.setText(no_tech)
        self.res_tech_empty.setVisible(not techs)
        self.res_tech.setVisible(bool(techs))
        ran_ports = bool(t.get("ports"))
        rows = open_ports_rows((t.get("ports") or {}).get("hosts", []))
        n_open = sum(1 for r in rows if r[1] != "-")
        fill(self.res_ports, rows)
        no_ports = ("Esta análise não incluiu a análise de IP. Para a fazer agora, use Analisar IPs… em cima."
                    if not ran_ports else "Não foram encontrados IPs para analisar.")
        self.res_ports_empty.setText(no_ports)
        self.res_ports_empty.setVisible(not rows)
        self.res_ports.setVisible(bool(rows))
        vr = (t.get("ports") or {}).get("vulns") or {}
        vulns = vr.get("vulns", [])
        self.res_vulns.set_vulns(vulns, no_ports if not ran_ports else
                                 "Não há vulnerabilidades conhecidas para as versões dos serviços encontrados.", vr.get("note", ""))
        for i, (label, n) in enumerate((("Achados", len(findings)), ("Tecnologias", len(techs)),
                                        ("Portas", n_open), ("Vulnerabilidades", len(vulns)))):
            self.res_tabs.setTabText(i, f"{label} ({n})")

    def _open_vuln(self, row: int, _column: int) -> None:
        self.res_vulns._open(row, _column)

    def refresh_ip_history(self) -> None:
        self.ip_history.clear()
        items = storage.list_portscans()[:50]
        if not items:
            self.ip_history.addItem("Ainda não há análises de IP guardadas", None)
        for r in items:
            when = str(r.get("started_at") or "").replace("T", " ")[:16]
            n = len(r.get("targets", []))
            targets = ", ".join(r.get("targets", [])[:3]) + (f" e mais {n - 3}" if n > 3 else "")
            self.ip_history.addItem(f"{when}  {targets}  ({r.get('open_ports', 0)} portas abertas)", r.get("id"))

    def new_ip_analysis(self) -> None:
        PortScanDialog(self, [], []).exec()
        self.refresh_ip_history()

    def open_ip_analysis(self) -> None:
        pid = self.ip_history.currentData()
        record = storage.load_portscan(pid) if pid else None
        if not record:
            return
        dlg = PortScanDialog(self, record.get("targets", []), [])
        dlg.show_record(record)
        dlg.exec()
        self.refresh_ip_history()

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

    def _render(self, fmt: str, path: Path, level: str = "detalhado", part: str = "") -> None:
        s = storage.load_settings()
        org = s.get("organization", "")
        options = {**s["report"], "level": report_level(level), "part": part}
        if fmt == "pdf":
            builder.render_pdf(self.current_result, options, path, org)
        elif fmt == "html":
            path.write_text(builder.render_html(self.current_result, options, org), encoding="utf-8")
        elif fmt == "md":
            path.write_text(builder.render_markdown(self.current_result, options, org), encoding="utf-8")
        else:
            path.write_text(builder.render_json(self.current_result, options), encoding="utf-8")

    def save_report(self, fmt: str) -> None:
        if not self.current_result:
            return
        level = self.ask_report_level()
        if not level or not self.confirm_report_download():
            return
        two = level == "detalhado" and fmt != "json"
        stem = f"footprint-{self.current_result.get('scan_id', 'relatorio')}_{level}"
        title = "Guardar os 2 relatórios (nome base)" if two else "Guardar relatório"
        name, _ = QFileDialog.getSaveFileName(self, title, f"{stem}.{fmt}", f"{fmt.upper()} (*.{fmt})")
        if name:
            try:
                saved = []
                for part, path in self._report_paths(Path(name), level, fmt):
                    self._render(fmt, path, level, part)
                    saved.append(str(path))
                self.info("Relatório guardado em " + " e ".join(saved) if len(saved) == 1 else
                          "Relatórios guardados em " + " e ".join(saved))
            except OSError as exc:
                self.error(f"Não foi possível guardar: {exc}")

    @staticmethod
    def _report_paths(path: Path, level: str, fmt: str) -> list[tuple[str, Path]]:
        """O detalhado dá 2 ficheiros a partir do nome base: _falhas e _configuracoes-corretas (o JSON, um)."""
        if level != "detalhado" or fmt == "json":
            return [("", path)]
        stem = path.stem
        for suffix in ("_falhas", "_configuracoes-corretas"):
            stem = stem[:-len(suffix)] if stem.endswith(suffix) else stem
        return [("falhas", path.with_name(f"{stem}_falhas{path.suffix}")),
                ("configuracoes", path.with_name(f"{stem}_configuracoes-corretas{path.suffix}"))]

    def open_pdf(self) -> None:
        if not self.current_result:
            return
        level = self.ask_report_level()
        if level and self.confirm_report_download():
            base = storage.REPORTS_DIR / f"{self.current_result.get('scan_id', 'relatorio')}_{level}.pdf"
            for part, path in self._report_paths(base, level, "pdf"):     # o detalhado abre os 2 PDF
                self._render("pdf", path, level, part)
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))

    def email_result(self) -> None:
        if not self.current_result:
            return
        s = storage.load_settings()
        to, ok = QInputDialog.getText(self, "Enviar por e-mail", "Enviar o relatório para:", text=s["report"].get("email_to", ""))
        if not ok or not to.strip():
            return
        result = self.current_result

        def work() -> list[str]:       # vão sempre os 3 PDF: possíveis falhas, configurações corretas e simplificado
            org = s.get("organization", "")
            return send_report(s["smtp"], to, result, builder.email_pdfs(result, s["report"], org), org)

        self.info("A enviar…")
        self.bridge.run(work, lambda sent, err: self.error(str(err)) if err else self.info("Relatório enviado para " + ", ".join(sent)))

    def delete_result(self) -> None:
        scan_id = selected_key(self.res_table)
        if scan_id and confirm(self, "Apagar esta análise?", "Os relatórios gerados para ela também são apagados. "
                               "Não é possível desfazer.", "Apagar análise"):
            storage.delete_result(scan_id)
            self.refresh_results()
            self.refresh_home()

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
        self.em_msg = InlineMessage()
        b.addWidget(self.em_msg)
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
            return self.em_msg.error("Cole o cabeçalho completo da mensagem ou abra um ficheiro .eml.")
        self.em_msg.clear()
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
    def build_settings_dialog(self) -> QDialog:
        """Janela de definições (abre pelo menu do canto inferior esquerdo ou Ctrl+,). Fica aberta até a fechar."""
        dialog = QDialog(self)
        dialog.setObjectName("settingsDialog")
        dialog.setWindowTitle("Definições")
        dialog.resize(900, 640)
        dialog.setMinimumSize(760, 520)
        root = QHBoxLayout(dialog)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        self.settings_nav = QListWidget()
        self.settings_nav.setObjectName("settingsNav")
        self.settings_nav.setFixedWidth(210)
        self.settings_nav.setCursor(Qt.PointingHandCursor)
        stack = QStackedWidget()
        self.settings_sections: list[str] = []
        right = QVBoxLayout()
        right.setContentsMargins(0, 0, 0, 0)
        right.setSpacing(0)
        right.addWidget(stack, 1)
        root.addWidget(self.settings_nav)
        root.addLayout(right, 1)

        def page(title: str, subtitle: str) -> QVBoxLayout:
            w = QWidget()
            lay = QVBoxLayout(w)
            lay.setContentsMargins(28, 24, 28, 20)
            lay.setSpacing(14)
            head = QLabel(title)
            head.setObjectName("dialogTitle")
            sub = QLabel(subtitle)
            sub.setObjectName("pageSub")
            sub.setWordWrap(True)
            lay.addWidget(head)
            lay.addWidget(sub)
            area = scrollable(w)
            area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
            stack.addWidget(area)
            self.settings_sections.append(title)
            self.settings_nav.addItem(title)
            return lay

        lay = page("Geral", "Nome da organização e o que acontece ao fechar a janela.")
        box, bl = card()
        f = QFormLayout()
        bl.addLayout(f)
        self.set_org = QLineEdit()
        f.addRow("Organização (capa dos relatórios):", self.set_org)
        self.set_ask = QCheckBox("Perguntar sempre o que fazer ao fechar a janela")
        f.addRow(self.set_ask)
        self.set_tray = QCheckBox("Ao fechar a janela, manter a aplicação na bandeja (as rotinas continuam)")
        f.addRow(self.set_tray)
        lay.addWidget(box)
        abox, al = card("Alvos com autorização confirmada")
        al.addWidget(hint("Domínios e IPs para os quais já confirmou ter autorização. Para estes, a aplicação não volta a "
                          "pedir a confirmação. Esqueça os que deixaram de ser da sua organização."))
        self.set_auth_list = QListWidget()
        self.set_auth_list.setMaximumHeight(170)
        self.set_auth_list.setMaximumWidth(FORM_FIELD_MAX)
        self.set_auth_empty = QLabel("Ainda não confirmou nenhum alvo.")
        self.set_auth_empty.setObjectName("emptyState")
        al.addWidget(self.set_auth_empty)
        al.addWidget(self.set_auth_list)
        arow = QHBoxLayout()
        self.set_auth_forget = QPushButton("Esquecer selecionado")
        self.set_auth_forget.clicked.connect(lambda: self.forget_authorized(all_=False))
        self.set_auth_clear = danger("Esquecer todos")
        self.set_auth_clear.clicked.connect(lambda: self.forget_authorized(all_=True))
        self.set_auth_list.itemSelectionChanged.connect(
            lambda: self.set_auth_forget.setEnabled(bool(self.set_auth_list.selectedItems())))
        arow.addWidget(self.set_auth_forget)
        arow.addWidget(self.set_auth_clear)
        arow.addStretch(1)
        al.addLayout(arow)
        lay.addWidget(abox)
        lay.addStretch(1)

        lay = page("Aparência", "Aplica-se logo. Sistema segue o modo claro ou escuro do sistema operativo.")
        cards_row = QHBoxLayout()
        cards_row.setSpacing(14)
        self.theme_cards: list[ThemeCard] = []
        for key, label in THEME_PREFS:
            tc = ThemeCard(key, label)
            tc.clicked.connect(lambda _=False, k=key: self.set_theme(k))
            cards_row.addWidget(tc)
            self.theme_cards.append(tc)
        cards_row.addStretch(1)
        lay.addLayout(cards_row)
        lay.addStretch(1)

        report_box, mail_box = self.report_cards()
        lay = page("Relatórios", "O que entra nos relatórios e em que formatos são gerados.")
        lay.addWidget(report_box)
        lay.addStretch(1)

        lay = page("E-mail", "Servidor que envia os relatórios e envio automático no fim das análises.")
        sbox, sv = card("Servidor de e-mail (SMTP)")
        sv.addWidget(hint("Necessário para enviar relatórios. No Gmail e no Outlook use uma palavra-passe de aplicação, "
                          "não a da conta. A palavra-passe fica guardada só neste computador, em "
                          f"{storage.SETTINGS_FILE}."))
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
        lay.addWidget(mail_box)
        lay.addStretch(1)

        lay = page("Outputs dos comandos", "Onde fica o texto devolvido por cada ferramenta (nmap, DNS, vulners…).")
        obox, ol = card()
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
        lay.addStretch(1)

        lay = page("Vulnerabilidades", "Fontes extra para priorizar os CVE encontrados na análise de IP.")
        vbox, vl = card("Token do cvedetails.com")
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
        lay.addStretch(1)

        foot = QFrame()
        foot.setObjectName("dialogFoot")
        row = QHBoxLayout(foot)
        row.setContentsMargins(20, 12, 20, 12)
        self.settings_msg = InlineMessage()
        test = QPushButton("Enviar e-mail de teste…")
        test.clicked.connect(self.test_email)
        close = QPushButton("Fechar")
        close.clicked.connect(dialog.close)
        save = primary("Guardar")
        save.setDefault(True)
        save.clicked.connect(self.save_settings_form)
        row.addWidget(self.settings_msg, 1)
        row.addStretch(1)
        row.addWidget(test)
        row.addWidget(close)
        row.addWidget(save)
        right.addWidget(foot)
        self.settings_nav.currentRowChanged.connect(stack.setCurrentIndex)
        self.settings_nav.setCurrentRow(0)
        align_forms(dialog)
        return dialog

    def load_authorized(self) -> None:
        targets = storage.load_settings().get("authorized_targets", [])
        self.set_auth_list.clear()
        self.set_auth_list.addItems(targets)
        self.set_auth_list.setVisible(bool(targets))
        self.set_auth_empty.setVisible(not targets)
        self.set_auth_forget.setEnabled(False)
        self.set_auth_clear.setEnabled(bool(targets))

    def forget_authorized(self, all_: bool) -> None:
        s = storage.load_settings()
        if all_:
            if not confirm(self.settings_dialog, "Esquecer todos os alvos autorizados?",
                           "A próxima análise a cada um volta a pedir a confirmação de autorização.", "Esquecer todos"):
                return
            s["authorized_targets"] = []
        else:
            gone = {i.text() for i in self.set_auth_list.selectedItems()}
            s["authorized_targets"] = [t for t in s.get("authorized_targets", []) if t not in gone]
        storage.save_settings(s)
        self.load_authorized()
        for check in (self.home_auth, self.scan_auth, self.sched_auth):
            check.set_targets(check.targets)

    def load_settings_form(self) -> None:
        s = storage.load_settings()
        self.settings = s
        self.load_authorized()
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
        if self.rep_mail.isChecked() and not self.rep_to.text().strip():
            self.open_settings("E-mail", reload=False)
            self.settings_msg.error("Indique para que endereço enviar o relatório, ou desligue o envio automático.")
            return False
        s = storage.load_settings()
        s["report"] = self._report_from_form()
        s["organization"] = self.set_org.text().strip()
        s["keep_in_tray"] = self.set_tray.isChecked()
        s["ask_on_close"] = self.set_ask.isChecked()
        s["smtp"] = {"host": self.set_host.text().strip(), "port": self.set_port.value(), "security": self.set_sec.currentData(),
                     "username": self.set_user.text().strip(), "password": self.set_pass.text(),
                     "sender": self.set_from.text().strip()}
        s["output_dir"] = self.set_outdir.text().strip()
        s["vuln_intel"] = {**s.get("vuln_intel", {}), "cvedetails_token": self.set_cvd.text().strip(),
                           "nvd_api_key": self.set_nvd.text().strip()}
        storage.save_settings(s)
        self.settings = s
        self.load_report_options()
        self.sync_theme_controls()
        self.refresh_home()
        self.settings_msg.ok("Definições guardadas.")
        if self.current_result:
            self.show_result(self.current_result)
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
            self.open_settings("Vulnerabilidades")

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
        self.bridge.run(lambda: send_report(s["smtp"], to, fake, [], s.get("organization", "")),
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
    apply_theme(app, resolve_dark(theme_pref(), app))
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
