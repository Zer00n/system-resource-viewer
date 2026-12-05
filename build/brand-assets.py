"""Draws the logo, the app and tray icons, the favicon and the README images from one set of shapes.

usage (Windows, needs Pillow; fonts come from C:\\Windows\\Fonts):
    python build/brand-assets.py

Writes the files listed in docs/brand.md. The shapes sit on a 256-unit grid; SMALL is a bolder
version drawn for 16-32 px, where the large one's thin ring would blur away.
"""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
SS = 4  # supersampling

NIGHT_TOP, NIGHT_BOTTOM = "#2a2f5c", "#141733"
MOON = "#f3e7c4"
READ = "#338ced"
TILE_RADIUS = 56

# (cx, cy, r, width) of the platter; the pulse as a polyline with its width.
LARGE = {"ring": (128, 128, 82, 14),
         "pulse": ([(28, 128), (78, 128), (100, 86), (128, 178), (152, 108), (170, 128), (228, 128)], 15)}
SMALL = {"ring": (128, 128, 84, 26),
         "pulse": ([(20, 136), (84, 136), (110, 80), (146, 184), (172, 136), (236, 136)], 26)}

# Tray badges: none while only browsing; the colors match the page's ok / service / warn.
TRAY = {"browse": None, "collecting": "#3ccb6a", "service": "#9887ef", "alert": "#f0a531"}
APP_SIZES = [16, 20, 24, 32, 40, 48, 64, 256]
TRAY_SIZES = [16, 20, 24, 32, 40, 48]


def rgb(h):
    return tuple(int(h[i:i + 2], 16) for i in (1, 3, 5))


def shapes(px):
    return SMALL if px <= 32 else LARGE


# ---- SVG ---------------------------------------------------------------------------------------
def svg(design, gradient_id="srv-logo-bg"):
    cx, cy, r, w = design["ring"]
    pts, pw = design["pulse"]
    points = " ".join(f"{x},{y}" for x, y in pts)
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">'
        f'<defs><linearGradient id="{gradient_id}" x1="0" y1="0" x2="0" y2="1">'
        f'<stop offset="0" stop-color="{NIGHT_TOP}"/><stop offset="1" stop-color="{NIGHT_BOTTOM}"/></linearGradient></defs>'
        f'<rect width="256" height="256" rx="{TILE_RADIUS}" fill="url(#{gradient_id})"/>'
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{MOON}" stroke-width="{w}"/>'
        f'<polyline points="{points}" fill="none" stroke="{READ}" stroke-width="{pw}" stroke-linecap="round" stroke-linejoin="round"/>'
        "</svg>"
    )


# ---- raster ------------------------------------------------------------------------------------
def gradient(w, h, top, bottom):
    img = Image.new("RGBA", (w, h))
    d = ImageDraw.Draw(img)
    a, b = rgb(top), rgb(bottom)
    for y in range(h):
        t = y / max(1, h - 1)
        d.line([(0, y), (w, y)], fill=tuple(round(p + (q - p) * t) for p, q in zip(a, b)) + (255,))
    return img


def fill(img, mask, color):
    layer = Image.new("RGBA", img.size, rgb(color) + (255,))
    img.paste(layer, (0, 0), mask)


def icon(px, badge=None):
    n = px * SS
    k = n / 256
    mask = Image.new("L", (n, n), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, n - 1, n - 1], radius=round(TILE_RADIUS * k), fill=255)
    img = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    img.paste(gradient(n, n, NIGHT_TOP, NIGHT_BOTTOM), (0, 0), mask)

    design = shapes(px)
    cx, cy, r, w = design["ring"]
    m = Image.new("L", (n, n), 0)
    ImageDraw.Draw(m).ellipse([(cx - r) * k, (cy - r) * k, (cx + r) * k, (cy + r) * k], outline=255, width=round(w * k))
    fill(img, m, MOON)

    pts, pw = design["pulse"]
    pts = [(x * k, y * k) for x, y in pts]
    m = Image.new("L", (n, n), 0)
    d = ImageDraw.Draw(m)
    d.line(pts, fill=255, width=round(pw * k), joint="curve")
    for x, y in pts:
        h = pw * k / 2
        d.ellipse([x - h, y - h, x + h, y + h], fill=255)
    fill(img, m, READ)

    if badge:
        # A dot in the lower right with a dark rim, so it reads on any taskbar.
        size = n * 0.5
        x0 = y0 = n - size
        m = Image.new("L", (n, n), 0)
        ImageDraw.Draw(m).ellipse([x0, y0, n - 1, n - 1], fill=255)
        fill(img, m, NIGHT_BOTTOM)
        inset = size * 0.16
        m = Image.new("L", (n, n), 0)
        ImageDraw.Draw(m).ellipse([x0 + inset, y0 + inset, n - 1 - inset, n - 1 - inset], fill=255)
        fill(img, m, badge)

    return img.resize((px, px), Image.LANCZOS)


def ico(path, sizes, badge=None):
    images = [icon(s, badge) for s in sizes]
    largest = images[-1]
    largest.save(path, format="ICO", sizes=[(s, s) for s in sizes], append_images=images[:-1], bitmap_format="png")


# ---- README banner and GitHub social preview ---------------------------------------------------
def font(name, size):
    return ImageFont.truetype(f"C:/Windows/Fonts/{name}", size)


def card(w, h, logo_px, path, wide):
    img = gradient(w, h, NIGHT_TOP, NIGHT_BOTTOM)
    pulse = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    d = ImageDraw.Draw(pulse)
    # The data colors as a faint pulse along the bottom: read, then write.
    base, amp = (h * .86, h) if wide else (h * .95, h * .5)
    step = w / 16
    xs = [i * step for i in range(17)]
    ys = [base - amp * a for a in (0, 0, .05, 0, 0, .12, -.03, 0, 0, 0, .07, 0, 0, .03, 0, 0, 0)]
    d.line(list(zip(xs[:9], ys[:9])), fill=rgb(READ) + (110,), width=max(2, h // 120), joint="curve")
    d.line(list(zip(xs[8:], ys[8:])), fill=rgb("#f47230") + (110,), width=max(2, h // 120), joint="curve")
    img.alpha_composite(pulse)
    d = ImageDraw.Draw(img)

    logo = icon(logo_px)
    lx = round(w * (0.08 if wide else 0.5) - (0 if wide else logo_px / 2))
    ly = round(h * 0.5 - logo_px / 2) if wide else round(h * 0.16)
    # A faint rim, so the tile stands out from a background of the same night blue.
    rim = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    ImageDraw.Draw(rim).rounded_rectangle([lx - 2, ly - 2, lx + logo_px + 1, ly + logo_px + 1],
                                          radius=round(TILE_RADIUS * logo_px / 256) + 2, outline=(255, 255, 255, 40), width=2)
    img.alpha_composite(rim)
    img.alpha_composite(logo, (lx, ly))

    zh, en, tag = "系统资源查看器", "System Resource Viewer", "你离开时，电脑在忙什么"
    f_zh, f_en, f_tag = font("msyhbd.ttc", round(h * .13)), font("segoeui.ttf", round(h * .065)), font("msyh.ttc", round(h * .06))
    if wide:
        tx, ty = lx + logo_px + round(w * .04), ly + round(logo_px * .02)
        d.text((tx, ty), zh, font=f_zh, fill=rgb(MOON))
        d.text((tx, ty + round(h * .19)), en, font=f_en, fill=(0xc5, 0xca, 0xd3))
        d.text((tx, ty + round(h * .31)), tag, font=f_tag, fill=(0x8f, 0x97, 0xa5))
    else:
        y = ly + logo_px + round(h * .05)
        for text, f, color, gap in ((zh, f_zh, rgb(MOON), .17), (en, f_en, (0xc5, 0xca, 0xd3), .10), (tag, f_tag, (0x8f, 0x97, 0xa5), 0)):
            tw = d.textlength(text, font=f)
            d.text(((w - tw) / 2, y), text, font=f, fill=color)
            y += round(h * gap)
    img.convert("RGB").save(path, optimize=True)


def main():
    brand = ROOT / "assets" / "brand"
    brand.mkdir(parents=True, exist_ok=True)
    (brand / "logo.svg").write_text(svg(LARGE) + "\n", encoding="utf-8")
    (brand / "logo-small.svg").write_text(svg(SMALL) + "\n", encoding="utf-8")
    icon(512).save(brand / "logo-512.png", optimize=True)
    card(1280, 640, 200, brand / "social-preview.png", wide=False)
    card(1280, 320, 180, brand / "banner.png", wide=True)

    (ROOT / "src" / "Srv.Web" / "wwwroot" / "favicon.svg").write_text(svg(SMALL) + "\n", encoding="utf-8")

    assets = ROOT / "src" / "Srv.Collector" / "Assets"
    assets.mkdir(parents=True, exist_ok=True)
    ico(assets / "app.ico", APP_SIZES)
    for state, badge in TRAY.items():
        ico(assets / f"tray-{state}.ico", TRAY_SIZES, badge)


main()
