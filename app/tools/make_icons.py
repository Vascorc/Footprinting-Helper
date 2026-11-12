"""Gera os ícones da aplicação e do instalador a partir de footprinting.png (na raiz do projeto).

Uso:  python tools/make_icons.py        (precisa do Pillow: pip install pillow)

Para trocar o logótipo, substitua footprinting.png por outra imagem (de preferência PNG com fundo
transparente e quadrada) e volte a correr este script.
"""
from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "footprinting.png"
OUT = ROOT / "footprint" / "assets"
PNG_SIZES = (64, 128, 200, 300, 512)
ICO_SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]


def square(im: Image.Image) -> Image.Image:
    """Recorta o espaço vazio à volta e centra a imagem num quadrado transparente."""
    im = im.convert("RGBA")
    box = im.getchannel("A").point(lambda a: 255 if a > 16 else 0).getbbox()
    if box:
        im = im.crop(box)
    side = int(max(im.size) * 1.06)
    canvas = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    canvas.paste(im, ((side - im.width) // 2, (side - im.height) // 2), im)
    return canvas


def main() -> int:
    if not SOURCE.exists():
        print(f"Não encontrei {SOURCE}")
        return 1
    OUT.mkdir(parents=True, exist_ok=True)
    base = square(Image.open(SOURCE))
    for size in PNG_SIZES:
        base.resize((size, size), Image.LANCZOS).save(OUT / f"logo-{size}.png", optimize=True)
    base.resize((256, 256), Image.LANCZOS).save(OUT / "app.ico", sizes=ICO_SIZES)
    print("Gerados:", ", ".join(sorted(p.name for p in OUT.iterdir())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
