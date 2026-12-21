"""Draw the browser extension's toolbar icon as PNGs (Chrome and Edge don't take SVG icons).

Same padlock as browser-extension/firefox/icons/icon.svg. The PNGs are already in the repository; run this
only if the icon changes. Requires Pillow:  python packaging/make_extension_icons.py
"""

from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "browser-extension" / "chrome" / "icons"
NAVY, SKY = "#0f172a", "#38bdf8"
SIZES = (16, 32, 48, 128)
SUPERSAMPLE = 8


def draw(size: int) -> Image.Image:
    big = size * SUPERSAMPLE
    k = big / 96  # the SVG's viewBox is 96 x 96
    img = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    def box(x0, y0, x1, y1):
        return [round(x0 * k), round(y0 * k), round(x1 * k), round(y1 * k)]

    d.rounded_rectangle(box(4, 4, 92, 92), radius=round(20 * k), fill=NAVY)
    # Shackle: two legs and a half circle, 8 units wide with round ends.
    width = round(8 * k)
    d.arc(box(29, 13, 67, 51), start=180, end=360, fill=SKY, width=width)
    for x in (33, 63):
        d.rectangle(box(x - 4, 32, x + 4, 42), fill=SKY)
        d.ellipse(box(x - 4, 38, x + 4, 46), fill=SKY)
    d.rounded_rectangle(box(24, 42, 72, 78), radius=round(7 * k), fill=SKY)
    d.ellipse(box(43, 51, 53, 61), fill=NAVY)
    d.rounded_rectangle(box(45.5, 58, 50.5, 68), radius=round(2.5 * k), fill=NAVY)
    return img.resize((size, size), Image.LANCZOS)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for size in SIZES:
        draw(size).save(OUT / f"icon{size}.png")
    print(f"Icons written to {OUT}")


if __name__ == "__main__":
    main()
