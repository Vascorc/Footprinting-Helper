"""Desinstalador do Footprinting Helper.

Abre-se com dist/uninstall.bat (Windows) ou dist/uninstall.sh (Linux e macOS): mostra uma janela de confirmação.
Remove o ambiente isolado (.venv), os atalhos e TODOS os dados do utilizador (definições, palavras-passe, resultados
e relatórios), para nada ficar nesta cópia da aplicação; o código fica.
Opções:  --cli  (modo texto)   --yes  (sem perguntar)   --keep-data  (não apaga os dados)
"""
from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core  # noqa: E402

BG, CARD, INK, MUTED, ACCENT, BAD, OK = "#0e1716", "#152120", "#e3ecea", "#8fa3a0", "#4cc2b8", "#ff8a70", "#3fb950"
ACCENT_INK, ACCENT_HOVER, CARD_HOVER = "#062320", "#6fd3ca", "#1a2826"


def run_cli(remove_data: bool) -> int:
    removed, warnings = core.uninstall(remove_data, print)
    for w in warnings:
        print("AVISO:", w)
    print("Desinstalação concluída." if not warnings else "Desinstalação concluída com avisos.")
    return 0 if not warnings else 1


def main() -> int:
    args = sys.argv[1:]
    data = "--keep-data" not in args
    if "--cli" in args or "--yes" in args:
        if "--yes" not in args:
            if input(f"Remover o Footprinting Helper de {core.APP}? [s/N] ").strip().lower() not in ("s", "y"):
                return 1
        return run_cli(data)
    try:
        import tkinter as tk
    except ImportError:
        return run_cli(data) if input("Remover o Footprinting Helper? [s/N] ").strip().lower() in ("s", "y") else 1

    if core.IS_WIN:
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Footprint.Uninstaller")
        except Exception:
            pass
    root = tk.Tk()
    root.title("Desinstalar o Footprinting Helper")
    k = max(1.0, root.winfo_fpixels("1i") / 96.0)
    S = lambda n: int(round(n * k))
    W, H = S(520), S(400)
    root.geometry(f"{W}x{H}+{(root.winfo_screenwidth() - W) // 2}+{max(0, (root.winfo_screenheight() - H) // 3)}")
    root.resizable(False, False)
    root.configure(bg=BG)
    try:
        icons = [tk.PhotoImage(file=str(core.ASSETS / n)) for n in ("logo-64.png", "logo-128.png")]
        root.iconphoto(True, *icons)
    except Exception:
        pass
    font = ("Segoe UI" if core.IS_WIN else "TkDefaultFont")
    pad = S(30)

    def label(text, size=11, bold=False, color=INK, **kw):
        return tk.Label(root, text=text, bg=BG, fg=color, font=(font, size, "bold" if bold else "normal"),
                        anchor="w", justify="left", wraplength=W - 2 * pad, **kw)

    def button(parent, text, command, primary=False):
        return tk.Button(parent, text=text, command=command, relief="flat", bd=0, cursor="hand2", font=(font, 11, "bold" if primary else "normal"),
                         bg=ACCENT if primary else CARD, fg=ACCENT_INK if primary else INK, activebackground=ACCENT_HOVER if primary else CARD_HOVER,
                         activeforeground=ACCENT_INK if primary else INK, padx=S(22), pady=S(9))

    title = label("Desinstalar o Footprinting Helper", 20, True)
    title.pack(anchor="w", padx=pad, pady=(S(32), 6))
    msg = label("Vai ser removido o ambiente isolado (.venv) e os atalhos do ambiente de trabalho e do menu Iniciar. "
                "O código da aplicação não é apagado, por isso pode voltar a instalar quando quiser.", 11, color=MUTED)
    msg.pack(anchor="w", padx=pad)
    box = tk.Frame(root, bg=CARD)
    box.pack(fill="x", padx=pad, pady=(S(18), S(10)))
    tk.Label(box, text="PASTA", bg=CARD, fg=MUTED, font=(font, 8, "bold"), anchor="w").pack(anchor="w", padx=14, pady=(10, 0))
    tk.Label(box, text=str(core.APP), bg=CARD, fg=INK, font=(font, 10), anchor="w", justify="left",
             wraplength=W - 2 * pad - 30).pack(anchor="w", padx=14, pady=(0, 10))
    warn = label("Serão apagados todos os dados guardados na aplicação: definições, palavra-passe do e-mail, rotinas, "
                 "resultados e relatórios. Se precisar de algum relatório, guarde-o noutro sítio antes.", 10, color=BAD)
    warn.pack(anchor="w", padx=pad)
    result = label("", 10, color=MUTED)
    bar = tk.Frame(root, bg=BG)
    bar.pack(side="bottom", fill="x", padx=pad, pady=S(26))
    state: dict = {}

    def finish() -> None:
        removed, warnings = state["out"]
        title.configure(text="Footprinting Helper desinstalado" if not warnings else "Desinstalado com avisos")
        msg.configure(text=f"Foram removidos {len(removed)} item(ns)." + ("" if warnings else " Está tudo limpo."))
        result.configure(text="\n".join("• " + w for w in warnings), fg=BAD)
        result.pack(anchor="w", padx=pad, pady=(10, 0))
        for w in bar.winfo_children():
            w.destroy()
        button(bar, "Fechar", root.destroy, True).pack(side="right")

    def poll() -> None:
        if "out" in state:
            finish()
        else:
            root.after(100, poll)

    def go() -> None:
        title.configure(text="A desinstalar…")
        msg.configure(text="Isto pode demorar alguns segundos.")
        for w in bar.winfo_children():
            w.destroy()
        remove_data = data
        threading.Thread(target=lambda: state.update(out=core.uninstall(remove_data, lambda _l: None)), daemon=True).start()
        poll()

    button(bar, "Desinstalar", go, True).pack(side="right")
    button(bar, "Cancelar", root.destroy).pack(side="right", padx=10)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
