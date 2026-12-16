"""Sinh 3 biểu tượng PNG chuẩn (16x16, 48x48, 128x128) cho Chrome/Edge Extension Manifest V3."""

from pathlib import Path
from PIL import Image, ImageDraw

ICONS_DIR = Path(__file__).resolve().parent / "icons"
ICONS_DIR.mkdir(parents=True, exist_ok=True)


def make_icon(size: int) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    pad = max(1, size // 10)
    # Nền bo góc xanh đen
    draw.rounded_rectangle([0, 0, size - 1, size - 1], radius=max(3, size // 5), fill=(7, 13, 25, 255))
    # Hình khiên bảo vệ xanh ngọc
    w = size - 2 * pad
    shield = [
        (size // 2, pad),
        (size - pad, pad + int(w * 0.22)),
        (size - pad, pad + int(w * 0.56)),
        (size // 2, size - pad),
        (pad, pad + int(w * 0.56)),
        (pad, pad + int(w * 0.22)),
    ]
    draw.polygon(shield, fill=(14, 165, 233, 255), outline=(16, 185, 129, 255))
    # Dấu tích trắng ở giữa
    lw = max(2, size // 11)
    p1 = (int(size * 0.34), int(size * 0.52))
    p2 = (int(size * 0.46), int(size * 0.64))
    p3 = (int(size * 0.68), int(size * 0.39))
    draw.line([p1, p2, p3], fill=(255, 255, 255, 255), width=lw)
    return img


for sz in (16, 48, 128):
    make_icon(sz).save(ICONS_DIR / f"icon{sz}.png", format="PNG")
print("Generated extension icons: 16, 48, 128 ->", ICONS_DIR)
