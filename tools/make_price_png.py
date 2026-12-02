#!/usr/bin/env python3
"""Render a price as pixels, because pixels have no text nodes.

This is the trap that actually works: to a text extractor the price simply does
not exist. To a human (and to any OCR or vision model) it is right there.
"""

import os

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "site", "price.png")

FONT_CANDIDATES = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSerif-Regular.ttf",
)


def load_font(size: int) -> ImageFont.FreeTypeFont:
    for path in FONT_CANDIDATES:
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    raise SystemExit("no serif font found; add one to FONT_CANDIDATES")


def main() -> None:
    text = "\u00a34.50"
    font = load_font(44)
    img = Image.new("RGBA", (220, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.text((6, 4), text, font=font, fill=(28, 26, 24, 255))
    img.save(OUT)
    print(f"wrote {os.path.normpath(OUT)} ({img.size[0]}x{img.size[1]})")


if __name__ == "__main__":
    main()
