"""A small, dependency-free PDF writer for NetScout reports (PDF 1.4, the standard Helvetica and Courier
fonts - nothing embedded, nothing downloaded). Text is WinAnsi (Latin-1-ish); characters outside it become '?'.
Content streams are Flate-compressed. Tables use Courier so columns line up exactly."""
from __future__ import annotations

import datetime
import zlib
from typing import Iterable, List, Sequence, Tuple

W, H = 595.28, 841.89                 # A4 in points
MARGIN = 42.0

_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + [
    278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667,
    778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556,
    556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]
_HELVB = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + [
    333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667,
    778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611,
    611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584]
FONTS = {"F1": ("Helvetica", _HELV), "F2": ("Helvetica-Bold", _HELVB), "F3": ("Courier", None), "F4": ("Courier-Bold", None)}


def text_width(s: str, font: str = "F1", size: float = 10.0) -> float:
    table = FONTS[font][1]
    if table is None:
        return len(s) * 0.6 * size
    return sum((table[ord(c) - 32] if 32 <= ord(c) <= 126 else 556) for c in s) * size / 1000.0


def _enc(s: str) -> bytes:
    b = str(s).encode("cp1252", "replace")
    return b.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)").replace(b"\r", b"").replace(b"\n", b" ")


def wrap(s: str, width: float, font: str = "F1", size: float = 10.0) -> List[str]:
    out: List[str] = []
    for para in str(s).split("\n"):
        line = ""
        for word in para.split(" "):
            cand = (line + " " + word) if line else word
            if text_width(cand, font, size) <= width:
                line = cand
                continue
            if line:
                out.append(line)
            while text_width(word, font, size) > width and len(word) > 1:   # one very long token: hard-break
                cut = max(1, int(len(word) * width / max(1.0, text_width(word, font, size))))
                out.append(word[:cut])
                word = word[cut:]
            line = word
        out.append(line)
    return out


class PDF:
    def __init__(self, title: str, footer: str = ""):
        self.title, self.footer = title, footer
        self.pages: List[List[bytes]] = []
        self.y = 0.0
        self.new_page()

    # ---- primitives
    def new_page(self) -> None:
        self.pages.append([])
        self.y = H - MARGIN

    def _op(self, s: bytes) -> None:
        self.pages[-1].append(s)

    def text(self, x: float, y: float, s: str, font: str = "F1", size: float = 10.0,
             color: Tuple[float, float, float] = (0.1, 0.1, 0.12)) -> None:
        self._op(b"BT %.3f %.3f %.3f rg /%s %.2f Tf %.2f %.2f Td (%s) Tj ET" % (
            color[0], color[1], color[2], font.encode(), size, x, y, _enc(s)))

    def rect(self, x: float, y: float, w: float, h: float, fill: Tuple[float, float, float]) -> None:
        self._op(b"%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f" % (fill[0], fill[1], fill[2], x, y, w, h))

    def line(self, x1: float, y1: float, x2: float, y2: float, color=(0.8, 0.8, 0.82), width: float = 0.6) -> None:
        self._op(b"%.3f %.3f %.3f RG %.2f w %.2f %.2f m %.2f %.2f l S" % (color[0], color[1], color[2], width, x1, y1, x2, y2))

    def need(self, h: float) -> None:
        if self.y - h < MARGIN + 24:
            self.new_page()

    # ---- flow
    def banner(self, title: str, lines: Sequence[str]) -> None:
        self.rect(0, H - 118, W, 118, (0.07, 0.07, 0.09))
        self.rect(0, H - 121, W, 3, (0.85, 0.12, 0.16))
        self.text(MARGIN, H - 46, "NET", "F2", 13, (0.95, 0.95, 0.97))
        self.text(MARGIN + text_width("NET", "F2", 13), H - 46, "SCOUT", "F2", 13, (0.9, 0.16, 0.2))
        self.text(MARGIN, H - 74, title, "F2", 20, (0.97, 0.97, 0.98))
        y = H - 94
        for ln in lines[:2]:
            self.text(MARGIN, y, ln, "F1", 8.5, (0.72, 0.72, 0.76))
            y -= 11
        self.y = H - 146

    def heading(self, s: str) -> None:
        self.need(34)
        self.y -= 8
        self.text(MARGIN, self.y, s.upper(), "F2", 11, (0.75, 0.1, 0.14))
        self.y -= 6
        self.line(MARGIN, self.y, W - MARGIN, self.y, (0.85, 0.12, 0.16), 0.8)
        self.y -= 14

    def para(self, s: str, size: float = 9.5, font: str = "F1", color=(0.15, 0.15, 0.17), indent: float = 0.0) -> None:
        for ln in wrap(s, W - 2 * MARGIN - indent, font, size):
            self.need(size + 4)
            self.text(MARGIN + indent, self.y, ln, font, size, color)
            self.y -= size + 3.5
        self.y -= 2

    def kv(self, pairs: Iterable[Tuple[str, str]]) -> None:
        for k, v in pairs:
            self.need(14)
            self.text(MARGIN, self.y, str(k), "F2", 9.5)
            for i, ln in enumerate(wrap(str(v), W - 2 * MARGIN - 170, "F1", 9.5)):
                if i:
                    self.need(13)
                self.text(MARGIN + 170, self.y, ln, "F1", 9.5)
                self.y -= 12.5
            self.y -= 1

    def table(self, columns: Sequence[str], rows: Sequence[Sequence[str]], size: float = 7.4, max_lines: int = 6) -> None:
        """Courier table. Free-text columns (values with spaces) wrap onto several lines; short id-like columns
        (addresses, CVE ids, versions) keep their full width; anything still too long ends in '~'."""
        import textwrap
        sample = rows[:400]
        widths = [max([len(str(c))] + [len(str(r[i])) for r in sample]) for i, c in enumerate(columns)]
        free = [any(" " in str(r[i]) for r in sample) for i in range(len(columns))]
        widths = [min(w, 60 if f else 40) for w, f in zip(widths, free)]
        # a wide table gets a slightly smaller font (down to 6.2 pt) before anything is wrapped or shortened
        fixed = sum(w for w, f in zip(widths, free) if not f) + sum(min(w, 24) for w, f in zip(widths, free) if f) \
            + 2 * (len(widths) - 1)
        size = max(6.2, min(size, (W - 2 * MARGIN) / (0.6 * max(1, fixed))))
        avail = int((W - 2 * MARGIN) / (0.6 * size))
        for floor, only_free in ((18, True), (10, True), (12, False), (5, False)):
            while sum(widths) + 2 * (len(widths) - 1) > avail:
                cand = [k for k in range(len(widths)) if widths[k] > floor and (free[k] or not only_free)]
                if not cand:
                    break
                i = max(cand, key=lambda k: (widths[k], k))
                widths[i] -= 1

        def cell_lines(v, w, f):
            v = str(v if v is not None else "")
            if f and len(v) > w:
                ls = textwrap.wrap(v, w, break_long_words=True, break_on_hyphens=False) or [""]
                if len(ls) > max_lines:
                    ls = ls[:max_lines]
                    ls[-1] = ls[-1][:max(1, w - 1)] + "~"
                return ls
            return [v if len(v) <= w else v[:max(1, w - 1)] + "~"]

        def draw(lines_per_cell, font):
            n = max(len(c) for c in lines_per_cell)
            for k in range(n):
                txt = "  ".join((c[k] if k < len(c) else "").ljust(w) for c, w in zip(lines_per_cell, widths))
                self.text(MARGIN, self.y, txt, font, size)
                self.y -= size + 2.2
            return n
        self.need(size * 3)
        self.rect(MARGIN - 3, self.y - 3, W - 2 * MARGIN + 6, size + 6, (0.93, 0.93, 0.95))
        draw([[str(c)[:w]] for c, w in zip(columns, widths)], "F4")
        self.y -= 3.8
        for n, r in enumerate(rows):
            cells = [cell_lines(r[i] if i < len(r) else "", widths[i], free[i]) for i in range(len(columns))]
            h = max(len(c) for c in cells) * (size + 2.2)
            self.need(h + 2)
            if n % 2:
                self.rect(MARGIN - 3, self.y - h + size + 0.5, W - 2 * MARGIN + 6, h + 0.5, (0.975, 0.975, 0.98))
            draw(cells, "F3")
            self.y -= 0.8
        self.y -= 6

    # ---- output
    def save(self, path: str) -> int:
        n = len(self.pages)
        for i in range(n):                                 # footer on every page, now that the count is known
            self.pages[i].append(b"0.85 0.85 0.87 RG 0.5 w %.2f %.2f m %.2f %.2f l S" % (MARGIN, 34, W - MARGIN, 34))
            self.pages[i].append(b"BT 0.45 0.45 0.5 rg /F1 7.5 Tf %.2f 22 Td (%s) Tj ET" % (
                MARGIN, _enc(f"{self.footer}  -  page {i + 1} of {n}")))
        objs: List[bytes] = []

        def add(b: bytes) -> int:
            objs.append(b)
            return len(objs)
        catalog = add(b"")                                  # filled below
        pages_id = add(b"")
        font_ids = {}
        for key, (base, _w) in FONTS.items():
            font_ids[key] = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>" % base.encode())
        fonts = b" ".join(b"/%s %d 0 R" % (k.encode(), v) for k, v in font_ids.items())
        kids = []
        for ops in self.pages:
            raw = b"\n".join(ops)
            comp = zlib.compress(raw, 6)
            c_id = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(comp) + comp + b"\nendstream")
            kids.append(add(b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << %s >> >> "
                            b"/Contents %d 0 R >>" % (pages_id, W, H, fonts, c_id)))
        objs[catalog - 1] = b"<< /Type /Catalog /Pages %d 0 R >>" % pages_id
        objs[pages_id - 1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (b" ".join(b"%d 0 R" % k for k in kids), len(kids))
        now = datetime.datetime.now().strftime("D:%Y%m%d%H%M%S")
        info = add(b"<< /Title (%s) /Producer (NetScout) /Creator (NetScout reports) /CreationDate (%s) >>" % (
            _enc(self.title), now.encode()))
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for i, b in enumerate(objs, 1):
            offsets.append(len(out))
            out += b"%d 0 obj\n" % i + b + b"\nendobj\n"
        xref = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
        for off in offsets:
            out += b"%010d 00000 n \n" % off
        out += b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, catalog, info, xref)
        with open(path, "wb") as f:
            f.write(bytes(out))
        return len(out)
