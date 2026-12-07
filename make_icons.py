"""Generate multi-resolution system tray icons for WiFi Pulse."""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw

ASSETS_DIR = Path(__file__).resolve().parent / "assets"
ASSETS_DIR.mkdir(exist_ok=True)


def make_icon(paused: bool) -> Image.Image:
    size = 128
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Dark rounded/circular badge
    draw.ellipse((4, 4, size - 4, size - 4), fill=(15, 23, 42, 255), outline=(34, 211, 238, 220) if not paused else (251, 191, 36, 220), width=6)

    arc_color = (52, 211, 153, 255) if not paused else (251, 191, 36, 255)
    # 3 Wi-Fi arcs
    for r, w in [(40, 8), (26, 8)]:
        bbox = (64 - r, 82 - r, 64 + r, 82 + r)
        draw.arc(bbox, start=225, end=315, fill=arc_color, width=w)

    # Center dot
    draw.ellipse((57, 76, 71, 90), fill=(34, 211, 238, 255) if not paused else arc_color)

    if paused:
        # Small pause badge in bottom-right
        draw.rounded_rectangle((78, 74, 114, 110), radius=6, fill=(15, 23, 42, 240), outline=(251, 191, 36, 255), width=3)
        draw.rectangle((87, 82, 93, 102), fill=(251, 191, 36, 255))
        draw.rectangle((99, 82, 105, 102), fill=(251, 191, 36, 255))

    return img


if __name__ == "__main__":
    sizes = [(16, 16), (32, 32), (48, 48)]
    make_icon(False).save(ASSETS_DIR / "wifi_active.ico", format="ICO", sizes=sizes)
    make_icon(True).save(ASSETS_DIR / "wifi_paused.ico", format="ICO", sizes=sizes)
    print("Generated icons in", ASSETS_DIR)
