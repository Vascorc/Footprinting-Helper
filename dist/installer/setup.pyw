"""Instalador gráfico do Footprinting Helper.

Abre-se com dist/install.bat (Windows) ou dist/install.sh (Linux e macOS), que procuram o Python e
lançam este assistente sem janela de comandos. Opções para automação:  --cli  --auto  --js  --no-nmap  --no-tests
"""
from __future__ import annotations

import os
import queue
import sys
import threading
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core  # noqa: E402

ACCENT, ACCENT_HOVER, ACCENT_INK = "#4cc2b8", "#6fd3ca", "#062320"   # as cores da aplicação (tema escuro)
BG, INK, MUTED, LINE, SOFT = "#0e1716", "#e3ecea", "#8fa3a0", "#253634", "#152120"
OK, WARN, BAD = "#3fb950", "#d29922", "#f85149"
SIDE_TOP, SIDE_BOTTOM = "#0a1312", "#12302f"
FONT_CHOICES = ("Segoe UI Variable", "Segoe UI", "SF Pro Text", "Helvetica Neue", "Inter", "Noto Sans", "DejaVu Sans")


def lerp(c1: str, c2: str, t: float) -> str:
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x + (y - x) * t):02x}" for x, y in zip(a, b))


def main() -> int:
    args = sys.argv[1:]
    opts = core.Options(js_support="--js" in args, run_tests="--no-tests" not in args, install_nmap="--no-nmap" not in args)
    if "--cli" in args:
        return core.run_cli(opts)
    try:
        import tkinter  # noqa: F401
    except ImportError:
        print("O Tk não está instalado; a usar o modo de texto. (Debian/Ubuntu: sudo apt install python3-tk)")
        return core.run_cli(opts)
    try:
        Wizard(auto="--auto" in args, opts=opts).run()
    except Exception as exc:  # tkinter.TclError sem ecrã, por exemplo
        if exc.__class__.__name__ == "TclError":
            print(f"Não foi possível abrir a janela ({exc}); a usar o modo de texto.")
            return core.run_cli(opts)
        raise
    return 0


# O resto só é carregado se houver Tk.
try:
    import tkinter as tk
    from tkinter import font as tkfont
    from tkinter import messagebox
except ImportError:  # pragma: no cover
    tk = None  # type: ignore


def round_rect(cv, x1, y1, x2, y2, r, **kw):
    r = max(1, min(r, (x2 - x1) / 2, (y2 - y1) / 2))
    pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2, x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
    return cv.create_polygon(pts, smooth=True, **kw)


class Btn(tk.Canvas if tk else object):
    def __init__(self, parent, text, command, font, primary=False, width=130, height=40):
        super().__init__(parent, width=width, height=height, bg=BG, highlightthickness=0, cursor="hand2")
        self.text, self.command, self.font, self.primary = text, command, font, primary
        self.w, self.h, self.enabled, self.hover = width, height, True, False
        self.bind("<Enter>", lambda e: self._hover(True))
        self.bind("<Leave>", lambda e: self._hover(False))
        self.bind("<ButtonRelease-1>", self._click)
        self.draw()

    def _hover(self, on):
        self.hover = on
        self.draw()

    def _click(self, event):
        if self.enabled and 0 <= event.x <= self.w and 0 <= event.y <= self.h:
            self.command()

    def set_enabled(self, on):
        self.enabled = on
        self.configure(cursor="hand2" if on else "arrow")
        self.draw()

    def draw(self):
        self.delete("all")
        if self.primary:
            fill = ACCENT_HOVER if (self.hover and self.enabled) else ACCENT
            fg = ACCENT_INK
        else:
            fill = "#21262d" if (self.hover and self.enabled) else SOFT
            fg = INK
        if not self.enabled:
            fill, fg = "#21262d", "#6e7681"
        need = tkfont.Font(font=self.font).measure(self.text) + 2 * max(16, self.h // 2)  # o texto cabe sempre
        if need > self.w:
            self.w = need
            self.configure(width=need)
        round_rect(self, 1, 1, self.w - 1, self.h - 1, 10, fill=fill, outline="")
        self.create_text(self.w / 2, self.h / 2, text=self.text, fill=fg, font=self.font)


class Bar(tk.Canvas if tk else object):
    """Barra de progresso com cantos redondos e movimento suave."""

    def __init__(self, parent, width, height=12):
        super().__init__(parent, width=width, height=height, bg=BG, highlightthickness=0)
        self.bw, self.bh, self.target, self.shown = width, height, 0.0, 0.0
        self.bind("<Configure>", self._resize)
        self._tick()

    def _resize(self, event):
        self.bw = event.width
        self.draw()

    def set(self, value):
        self.target = max(0.0, min(1.0, value))

    def _tick(self):
        diff = self.target - self.shown
        if abs(diff) > 0.0005:
            self.shown += diff * 0.2
            self.draw()
        self.after(16, self._tick)

    def draw(self):
        self.delete("all")
        round_rect(self, 0, 0, self.bw, self.bh, self.bh / 2, fill=LINE, outline="")
        if self.shown > 0.002:
            round_rect(self, 0, 0, max(self.bh, self.bw * self.shown), self.bh, self.bh / 2, fill=ACCENT, outline="")


class Wizard:
    def __init__(self, auto: bool, opts: core.Options) -> None:
        self.auto, self.opts = auto, opts
        self.queue: queue.Queue = queue.Queue()
        self.running = False
        self.cancelled = False
        self.full_log: list[str] = []
        self.result: core.Result | None = None
        self.stage_labels: list[tk.Label] = []
        self.stages: list[core.Stage] = []

        if core.IS_WIN:
            try:
                import ctypes
                ctypes.windll.shcore.SetProcessDpiAwareness(1)
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Footprint.Installer")
            except Exception:
                pass
        self.root = tk.Tk()
        self.root.title("Instalar o Footprinting Helper")
        self.k = max(1.0, self.root.winfo_fpixels("1i") / 96.0)
        self.S = lambda n: int(round(n * self.k))
        families = set(tkfont.families())
        self.family = next((f for f in FONT_CHOICES if f in families), "TkDefaultFont")
        self.f = lambda size, bold=False: (self.family, size, "bold" if bold else "normal")
        W, H = self.S(820), self.S(540)
        x, y = (self.root.winfo_screenwidth() - W) // 2, (self.root.winfo_screenheight() - H) // 3
        self.root.geometry(f"{W}x{H}+{x}+{max(0, y)}")
        self.root.resizable(False, False)
        self.root.configure(bg=BG)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.set_icon()
        self.build_side(W, H)
        self.body = tk.Frame(self.root, bg=BG)
        self.body.place(x=self.S(300), y=0, width=W - self.S(300), height=H)
        self.pages: dict[str, tk.Frame] = {}
        self.build_welcome()
        self.build_progress()
        self.build_done()
        self.show("welcome")
        self.root.after(80, self.pump)
        if auto:
            self.root.after(600, self.start)

    # ------------------------------------------------------------------ visual
    def set_icon(self) -> None:
        try:
            # Só PNG: o iconbitmap com o .ico faz o Tk mostrar um ícone genérico na barra de título.
            self.icons = [tk.PhotoImage(file=str(core.ASSETS / n)) for n in ("logo-64.png", "logo-128.png")]
            self.root.iconphoto(True, *self.icons)
        except Exception:
            pass

    def build_side(self, W: int, H: int) -> None:
        sw = self.S(300)
        cv = tk.Canvas(self.root, width=sw, height=H, highlightthickness=0, bd=0)
        cv.place(x=0, y=0)
        for i in range(H):
            cv.create_line(0, i, sw, i, fill=lerp(SIDE_TOP, SIDE_BOTTOM, i / H))
        try:
            self.logo = tk.PhotoImage(file=str(core.ASSETS / ("logo-300.png" if self.k >= 1.4 else "logo-200.png")))
            cv.create_image(sw // 2, int(H * 0.38), image=self.logo)
        except Exception:
            pass
        cv.create_text(sw // 2, int(H * 0.38) + self.S(150), text="Footprinting Helper", fill="#ffffff", font=self.f(20, True))
        cv.create_text(sw // 2, int(H * 0.38) + self.S(182), text="footprinting defensivo", fill="#a5b4fc", font=self.f(11))
        cv.create_text(sw // 2, H - self.S(26), text="Descubra o que a sua organização expõe", fill="#7c85b3", font=self.f(9))

    def label(self, parent, text, size=11, bold=False, color=INK, **kw) -> tk.Label:
        return tk.Label(parent, text=text, bg=BG, fg=color, font=self.f(size, bold), anchor="w", justify="left", **kw)

    def page(self, name: str) -> tk.Frame:
        frame = tk.Frame(self.body, bg=BG)
        frame.place(x=0, y=0, relwidth=1, relheight=1)
        self.pages[name] = frame
        return frame

    def show(self, name: str) -> None:
        self.pages[name].lift()
        self.current = name

    @property
    def pad(self) -> int:
        return self.S(34)

    # ------------------------------------------------------------------ páginas
    def build_welcome(self) -> None:
        p = self.page("welcome")
        pad = self.pad
        self.label(p, "Instalar o Footprinting Helper", 22, True).pack(anchor="w", padx=pad, pady=(self.S(40), 4))
        self.label(p, "Vai ser criado um ambiente isolado e instaladas as bibliotecas de que a aplicação precisa. "
                      "Demora alguns minutos e precisa de Internet.", 11, color=MUTED, wraplength=self.S(440)).pack(anchor="w", padx=pad)
        box = tk.Frame(p, bg=SOFT)
        box.pack(fill="x", padx=pad, pady=(self.S(20), self.S(14)))
        tk.Label(box, text="PASTA DE INSTALAÇÃO", bg=SOFT, fg=MUTED, font=self.f(8, True), anchor="w").pack(anchor="w", padx=14, pady=(10, 0))
        tk.Label(box, text=str(core.APP), bg=SOFT, fg=INK, font=self.f(10), anchor="w", wraplength=self.S(430), justify="left").pack(anchor="w", padx=14, pady=(0, 10))
        self.var_desktop = tk.BooleanVar(value=self.opts.desktop_shortcut)
        self.var_menu = tk.BooleanVar(value=self.opts.menu_shortcut)
        self.var_js = tk.BooleanVar(value=self.opts.js_support)
        self.var_nmap = tk.BooleanVar(value=self.opts.install_nmap)
        self.var_tests = tk.BooleanVar(value=self.opts.run_tests)
        menu_text = "Adicionar ao menu Iniciar" if core.IS_WIN else "Adicionar ao menu de aplicações"
        for var, text in ((self.var_desktop, "Criar atalho no ambiente de trabalho"), (self.var_menu, menu_text),
                          (self.var_js, "Suporte para renderizar JavaScript no crawler (mais 150 MB)"),
                          (self.var_nmap, "Instalar o nmap (para a Análise de IP / varrimento de portas)"),
                          (self.var_tests, "Verificar a instalação com os testes")):
            tk.Checkbutton(p, text=text, variable=var, bg=BG, activebackground=BG, fg=INK, activeforeground=INK, selectcolor=BG,
                           font=self.f(10), anchor="w", highlightthickness=0, bd=0).pack(anchor="w", padx=pad - 4, pady=2)
        bar = tk.Frame(p, bg=BG)
        bar.pack(side="bottom", fill="x", padx=pad, pady=self.S(28))
        self.btn_install = Btn(bar, "Instalar", self.start, self.f(11, True), primary=True, width=self.S(140), height=self.S(42))
        self.btn_install.pack(side="right")
        Btn(bar, "Cancelar", self.on_close, self.f(11), width=self.S(120), height=self.S(42)).pack(side="right", padx=10)

    def build_progress(self) -> None:
        p = self.page("progress")
        pad = self.pad
        self.title_progress = self.label(p, "A instalar…", 22, True)
        self.title_progress.pack(anchor="w", padx=pad, pady=(self.S(40), 4))
        self.status = self.label(p, "A preparar…", 11, color=MUTED, wraplength=self.S(440))
        self.status.pack(anchor="w", padx=pad)
        row = tk.Frame(p, bg=BG)
        row.pack(fill="x", padx=pad, pady=(self.S(18), self.S(14)))
        self.bar = Bar(row, self.S(380), self.S(12))
        self.bar.pack(side="left", fill="x", expand=True)
        self.percent = self.label(row, "0%", 11, True)
        self.percent.configure(width=5, anchor="e")
        self.percent.pack(side="right")
        self.stage_box = tk.Frame(p, bg=BG)
        self.stage_box.pack(fill="both", expand=True, padx=pad)
        self.log_box = tk.Frame(p, bg=BG)
        self.log = tk.Text(self.log_box, bg="#0a1312", fg="#c9d6d3", font=("Consolas" if core.IS_WIN else "Monospace", 9), relief="flat",
                           wrap="none", height=12, padx=8, pady=8, state="disabled")
        self.log.pack(fill="both", expand=True)
        bottom = tk.Frame(p, bg=BG)
        bottom.pack(side="bottom", fill="x", padx=pad, pady=self.S(28))
        self.link = tk.Label(bottom, text="Mostrar detalhes", bg=BG, fg=ACCENT, font=self.f(10), cursor="hand2")
        self.link.pack(side="left")
        self.link.bind("<Button-1>", lambda e: self.toggle_details())
        self.btn_cancel = Btn(bottom, "Cancelar", self.on_close, self.f(11), width=self.S(120), height=self.S(42))
        self.btn_cancel.pack(side="right")
        self.details = False

    def build_done(self) -> None:
        p = self.page("done")
        pad = self.pad
        self.badge = tk.Canvas(p, width=self.S(72), height=self.S(72), bg=BG, highlightthickness=0)
        self.badge.pack(anchor="w", padx=pad, pady=(self.S(46), self.S(14)))
        self.title_done = self.label(p, "", 22, True)
        self.title_done.pack(anchor="w", padx=pad)
        self.msg_done = self.label(p, "", 11, color=MUTED, wraplength=self.S(440))
        self.msg_done.pack(anchor="w", padx=pad, pady=(6, 0))
        self.warn_done = self.label(p, "", 10, color=WARN, wraplength=self.S(440))
        self.warn_done.pack(anchor="w", padx=pad, pady=(10, 0))
        self.err_text = tk.Text(p, bg="#0a1312", fg="#c9d6d3", font=("Consolas" if core.IS_WIN else "Monospace", 9), relief="flat", height=8,
                                wrap="none", padx=8, pady=8)
        bar = tk.Frame(p, bg=BG)
        bar.pack(side="bottom", fill="x", padx=pad, pady=self.S(28))
        self.done_primary = Btn(bar, "Abrir a aplicação", self.open_app, self.f(11, True), primary=True, width=self.S(180), height=self.S(42))
        self.done_primary.pack(side="right")
        self.done_secondary = Btn(bar, "Fechar", self.root.destroy, self.f(11), width=self.S(110), height=self.S(42))
        self.done_secondary.pack(side="right", padx=10)
        self.done_copy = tk.Label(bar, text="Copiar detalhes", bg=BG, fg=ACCENT, font=self.f(10), cursor="hand2")
        self.done_copy.bind("<Button-1>", lambda e: self.copy_log())

    # ------------------------------------------------------------------ fluxo
    def start(self) -> None:
        if self.running:
            return
        self.opts = core.Options(desktop_shortcut=self.var_desktop.get(), menu_shortcut=self.var_menu.get(),
                                 js_support=self.var_js.get(), install_nmap=self.var_nmap.get(), run_tests=self.var_tests.get())
        core.CANCEL.clear()
        self.cancelled, self.running = False, True
        self.full_log.clear()
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")
        self.bar.target = self.bar.shown = 0.0
        self.percent.configure(text="0%")
        self.stages = core.plan(self.opts)
        for w in self.stage_box.winfo_children():
            w.destroy()
        self.stage_labels = []
        for s in self.stages:
            lab = self.label(self.stage_box, f"○  {s.label}", 10, color="#6e7681")
            lab.pack(anchor="w", pady=2)
            self.stage_labels.append(lab)
        self.btn_cancel.set_enabled(True)
        self.show("progress")
        threading.Thread(target=self.worker, daemon=True).start()

    def worker(self) -> None:
        try:
            result = core.install(self.opts, self.queue.put)
            self.queue.put({"done": result})
        except core.InstallError as exc:
            self.queue.put({"error": str(exc), "details": exc.details})
        except Exception as exc:  # qualquer falha inesperada também tem de chegar ao ecrã
            self.queue.put({"error": f"Erro inesperado: {exc}", "details": repr(exc)})

    def pump(self) -> None:
        try:
            while True:
                self.handle(self.queue.get_nowait())
        except queue.Empty:
            pass
        self.root.after(60, self.pump)

    def handle(self, ev: dict[str, Any]) -> None:
        if "stage" in ev:
            for i, lab in enumerate(self.stage_labels):
                s = self.stages[i].label
                if i < ev["stage"]:
                    lab.configure(text=f"✓  {s}", fg=OK)
                elif i == ev["stage"]:
                    lab.configure(text=f"●  {s}", fg=INK, font=self.f(10, True))
        if "progress" in ev:
            self.bar.set(ev["progress"])
            self.percent.configure(text=f"{int(ev['progress'] * 100)}%")
        if "status" in ev:
            self.status.configure(text=ev["status"])
        if "log" in ev:
            self.full_log.append(ev["log"])
            self.log.configure(state="normal")
            self.log.insert("end", ev["log"] + "\n")
            self.log.see("end")
            self.log.configure(state="disabled")
        if "done" in ev:
            self.running = False
            self.result = ev["done"]
            for i, lab in enumerate(self.stage_labels):
                lab.configure(text=f"✓  {self.stages[i].label}", fg=OK, font=self.f(10))
            self.bar.set(1.0)
            self.root.after(500, self.finish_ok)
        if "error" in ev:
            self.running = False
            if self.cancelled:
                self.root.destroy()
                return
            self.finish_error(ev["error"], ev.get("details", ""))

    def draw_badge(self, ok: bool) -> None:
        self.badge.delete("all")
        s = self.S(72)
        color = OK if ok else BAD
        self.badge.create_oval(2, 2, s - 2, s - 2, fill=color, outline="")
        if ok:
            self.badge.create_line(s * .27, s * .52, s * .44, s * .68, s * .74, s * .34, fill="#ffffff", width=self.S(6), capstyle="round", joinstyle="round")
        else:
            for a, b, c, d in ((.3, .3, .7, .7), (.7, .3, .3, .7)):
                self.badge.create_line(s * a, s * b, s * c, s * d, fill="#ffffff", width=self.S(6), capstyle="round")

    def finish_ok(self) -> None:
        r = self.result or core.Result()
        self.draw_badge(True)
        self.title_done.configure(text="Footprinting Helper instalado")
        extra = "  " + r.tests if r.tests else ""
        shortcuts = "Criei um atalho para abrir a aplicação." if r.shortcuts else "Abra a aplicação com dist/footprint gui."
        self.msg_done.configure(text=f"Está tudo pronto. {shortcuts}{extra}")
        self.warn_done.configure(text="\n".join("• " + w for w in r.warnings))
        self.err_text.pack_forget()
        self.done_copy.pack_forget()
        self.done_primary.text, self.done_primary.command = "Abrir a aplicação", self.open_app
        self.done_primary.draw()
        self.show("done")

    def finish_error(self, message: str, details: str) -> None:
        self.draw_badge(False)
        self.title_done.configure(text="A instalação falhou")
        self.msg_done.configure(text=message)
        self.warn_done.configure(text="")
        self.err_text.configure(state="normal")
        self.err_text.delete("1.0", "end")
        self.err_text.insert("end", details or "\n".join(self.full_log[-25:]))
        self.err_text.configure(state="disabled")
        self.err_text.pack(fill="x", padx=self.pad, pady=(14, 0))
        self.done_copy.pack(side="left")
        self.done_primary.text, self.done_primary.command = "Tentar de novo", lambda: self.show("welcome")
        self.done_primary.draw()
        self.show("done")

    def toggle_details(self) -> None:
        self.details = not self.details
        if self.details:
            self.stage_box.pack_forget()
            self.log_box.pack(fill="both", expand=True, padx=self.pad, before=self.link.master)
            self.link.configure(text="Esconder detalhes")
        else:
            self.log_box.pack_forget()
            self.stage_box.pack(fill="both", expand=True, padx=self.pad, before=self.link.master)
            self.link.configure(text="Mostrar detalhes")

    def copy_log(self) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(self.full_log))

    def open_app(self) -> None:
        try:
            core.launch_app()
        finally:
            self.root.destroy()

    def on_close(self) -> None:
        if self.running:
            if messagebox.askyesno("Footprinting Helper", "Cancelar a instalação?", parent=self.root):
                self.cancelled = True
                core.CANCEL.set()
                self.btn_cancel.set_enabled(False)
                self.status.configure(text="A cancelar…")
            return
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


if __name__ == "__main__":
    sys.exit(main())
