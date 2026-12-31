"""Draw the app icon (a padlock) and save it as a multi-size .ico.

Only needed if you want to change the icon - the generated file is already in
pwvault/gui/assets/vault.ico. Requires Pillow:  python packaging/make_icon.py
"""

from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "pwvault" / "gui" / "assets" / "vault.ico"
S = 1024  # draw large, then let Pillow downsample to each icon size


def draw() -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    # Background tile: vertical blue gradient in a rounded square.
    tile = Image.new("RGBA", (S, S))
    td = ImageDraw.Draw(tile)
    top, bottom = (45, 110, 215), (20, 60, 150)
    for y in range(S):
        t = y / (S - 1)
        td.line([(0, y), (S, y)], fill=tuple(round(a + (b - a) * t) for a, b in zip(top, bottom)) + (255,))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([40, 40, S - 40, S - 40], radius=200, fill=255)
    img.paste(tile, (0, 0), mask)

    white = (255, 255, 255, 255)
    # Shackle: a thick arch above the body.
    d.rounded_rectangle([300, 170, 724, 620], radius=212, outline=white, width=92)
    # Body.
    d.rounded_rectangle([220, 450, 804, 880], radius=70, fill=white)
    # Keyhole.
    key = (25, 65, 150, 255)
    d.ellipse([462, 570, 562, 670], fill=key)
    d.polygon([(482, 640), (542, 640), (562, 780), (462, 780)], fill=key)
    return img


if __name__ == "__main__":
    OUT.parent.mkdir(parents=True, exist_ok=True)
    icon = draw()
    icon.save(OUT, sizes=[(16, 16), (20, 20), (24, 24), (32, 32), (40, 40), (48, 48), (64, 64),
                          (128, 128), (256, 256)])
    print("wrote", OUT)
    png = OUT.with_suffix(".png")  # Linux: window icon and the app menu's icon
    icon.resize((256, 256), Image.LANCZOS).save(png)
    print("wrote", png)
