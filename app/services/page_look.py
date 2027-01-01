"""Does the page still look the same? Two pictures of Monitoring › Service checks.

A web page can answer HTTP 200 and be wrong: defaced, without its style sheet,
or an error page. :func:`compare` puts the newest screenshot beside a reference
an operator accepted and says how much of the page is different.

* **Tiles, not pixels.** The picture is cut in squares of :data:`TILE` pixels
  and a square counts when enough of it changed. A white error page and a white
  article differ in a few per cent of their pixels, but in most squares that
  held text; and one square of a blinking cursor is nothing.
* **Another size is said, never hidden.** A browser upgrade can change the size
  of the picture. The common part is compared and the size is in the answer.
* **Pictures are untrusted.** The browser that drew them had a hostile page
  open and could write any file into its output folder: only a real PNG file,
  not a link, of a bounded number of bytes and pixels is ever decoded, and the
  reference is written again from the decoded pixels.

shortcut: no search for moved content, so a new banner that pushes the page
down counts as a big change; add it when operators complain about banners.
"""
from __future__ import annotations

import io
import os
import re

from .web_screenshot import HEIGHT, MAX_BYTES, WIDTH

TILE = 16
#: A pixel changed when one of its colours moved by more than this (of 255) ...
_PIXEL = 40
#: ... and a tile when more than this part of 255 of its pixels did (about 2 %).
_TILE_MEAN = 5
#: Four times the picture :mod:`web_screenshot` asks for; more is no screenshot.
MAX_PIXELS = 4 * WIDTH * HEIGHT
DEFAULT_MAX_PCT = 20
MAX_AREAS = 20


class LookError(ValueError):
    """The picture cannot be used; the message is shown to the operator."""


def parse_areas(text) -> list[tuple[float, float, float, float]]:
    """``"left, top, width, height; ..."`` in per cent of the picture."""
    out = []
    for part in re.split(r"[;\n]+", str(text or "")):
        if not part.strip():
            continue
        try:
            left, top, width, height = (float(n) for n in part.split(","))
        except ValueError:
            raise LookError("an area to ignore is four numbers in per cent: left, top, width, height "
                            "(separate areas with ;)") from None
        if not (0 <= left < 100 and 0 <= top < 100 and 0 < width <= 100 and 0 < height <= 100):
            raise LookError("the numbers of an area to ignore go from 0 to 100, "
                            "and its width and height are more than 0")
        out.append((left, top, width, height))
    if len(out) > MAX_AREAS:
        raise LookError("at most %d areas to ignore" % MAX_AREAS)
    return out


def format_areas(areas) -> str:
    return "; ".join(", ".join("%g" % round(n, 1) for n in a) for a in areas)


def load(path: str):
    """The picture at *path* as an RGB image, or :class:`LookError`."""
    from PIL import Image
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise LookError("the picture is too big")
        with Image.open(io.BytesIO(data), formats=("PNG",)) as im:
            if im.width * im.height > MAX_PIXELS or min(im.size) < TILE:
                raise LookError("the picture has an unexpected size (%d×%d)" % im.size)
            return im.convert("RGB")
    except LookError:
        raise
    except Exception as exc:  # noqa: BLE001 — a hostile file can fail in any way
        raise LookError("the picture cannot be read (%s)" % exc.__class__.__name__) from None


def save(image, path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = "%s.%d.tmp" % (path, os.getpid())
    image.save(tmp, "PNG")
    os.replace(tmp, path)


def _tiles(ref, now, areas) -> tuple[int, int, bytes, bytes]:
    """``(columns, rows, changed, ignored)``, one byte per tile, 0 = no."""
    from PIL import Image, ImageChops, ImageDraw
    size = (min(ref.width, now.width) // TILE * TILE, min(ref.height, now.height) // TILE * TILE)
    box = (0, 0, *size)
    r, g, b = ImageChops.difference(ref.crop(box), now.crop(box)).split()
    moved = ImageChops.lighter(ImageChops.lighter(r, g), b).point(lambda v: 255 if v > _PIXEL else 0)
    changed = moved.reduce(TILE).point(lambda v: 255 if v > _TILE_MEAN else 0)
    ignored = Image.new("L", changed.size, 0)
    draw = ImageDraw.Draw(ignored)
    for left, top, width, height in areas:
        # Every tile the area touches: per cent of the whole reference picture.
        x0, y0 = left * ref.width / 100 // TILE, top * ref.height / 100 // TILE
        x1 = (min(100, left + width) * ref.width / 100 - 1) // TILE
        y1 = (min(100, top + height) * ref.height / 100 - 1) // TILE
        draw.rectangle((x0, y0, max(x0, x1), max(y0, y1)), fill=255)
    return changed.width, changed.height, changed.tobytes(), ignored.tobytes()


def compare(ref, now, areas=()) -> dict:
    """``{"pct", "size_ref", "size_now", "same_size"}``: how much of the page
    outside the ignored areas is different, in per cent of its tiles."""
    _cols, _rows, changed, ignored = _tiles(ref, now, areas)
    looked = [c for c, skip in zip(changed, ignored) if not skip]
    if not looked:
        raise LookError("the areas to ignore cover the whole page")
    return {"pct": round(100.0 * sum(1 for c in looked if c) / len(looked), 1),
            "same_size": ref.size == now.size,
            "size_ref": "%d×%d" % ref.size, "size_now": "%d×%d" % now.size}


def marked(ref, now, areas=()) -> bytes:
    """The new picture as a PNG with the changed tiles in red and the ignored
    areas in grey."""
    from PIL import Image
    cols, rows, changed, ignored = _tiles(ref, now, areas)

    def mask(tiles: bytes):
        small = Image.frombytes("L", (cols, rows), tiles)
        full = Image.new("L", now.size, 0)
        full.paste(small.resize((cols * TILE, rows * TILE), Image.Resampling.NEAREST), (0, 0))
        return full.point(lambda v: 110 if v else 0)
    out = now.copy()
    out.paste((220, 38, 38), (0, 0), mask(bytes(c if not s else 0 for c, s in zip(changed, ignored))))
    out.paste((100, 116, 139), (0, 0), mask(ignored))
    buf = io.BytesIO()
    out.save(buf, "PNG")
    return buf.getvalue()
