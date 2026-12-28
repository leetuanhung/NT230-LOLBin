"""Drawing helpers for deck.py. All sizes are points on a 960x540 slide. Usage: references/slides.md of the skill."""
import hashlib
import json
import re
import subprocess
import sys
from contextlib import contextmanager
from functools import wraps
from pathlib import Path

from lxml import etree
from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LABEL_POSITION, XL_LEGEND_POSITION
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Pt

sys.path.insert(0, str(Path(__file__).resolve().parent))
from motion import Timeline, motion_path

HERE = Path(__file__).resolve().parents[1]  # the deck folder
ASSETS = HERE / "assets"
LABELS = json.loads((ASSETS / "labels.json").read_text(encoding="utf-8"))
FONT = "JetBrains Mono"
INK, MUTED, PAPER, CARD, STAGE, LINE, SAND = "1D1B18", "6F6961", "F4EBE0", "FBF7F1", "FAF3E9", "DDD3C5", "F1E2C6"
DEEP = {"red": "C0392B", "green": "2F7A3E", "blue": "1F6FB0", "amber": "9A6708", "violet": "6A50C4", "ink": INK, "paper": INK, "muted": MUTED}
SOFT = {"red": "F6CFC7", "green": "CFE3B2", "blue": "D6E5F6", "amber": "FBE5BD", "violet": "E7DDF5", "paper": CARD, "sand": SAND}
problems = []


def rgb(value):
    return RGBColor.from_string(value)


def runs_of(text):
    """**bold**, `code`, {red:text}."""
    out = []
    for part in re.split(r"(\*\*.+?\*\*|`.+?`|\{\w+:.+?\})", text):
        if not part:
            continue
        if part.startswith("**"):
            out.append((part[2:-2], True, None))
        elif part.startswith("`"):
            out.append((part[1:-1], True, DEEP["violet"]))
        elif re.match(r"\{\w+:", part):
            tone, body = part[1:-1].split(":", 1)
            out.append((body, True, DEEP[tone]))
        else:
            out.append((part, False, None))
    return out


def lines_needed(text, size, width):
    """JetBrains Mono is fixed width (0.6 em), so wrapping can be computed instead of guessed."""
    plain = "".join(r[0] for r in runs_of(text))
    limit, count = max(1, int(width / (size * 0.6) + 1e-6)), 0
    for row in plain.split("\n"):
        used, count = 0, count + 1
        for word in row.split(" "):
            if used and used + 1 + len(word) > limit:
                count, used = count + 1, 0
            used += len(word) + (1 if used else 0)
            while used > limit:
                count, used = count + 1, used - limit
    return count


def fill_frame(frame, paras, size, color=INK, bold=False, align=None, gap=0, spacing=1.18, mark=None):
    frame.word_wrap = True
    for i, text in enumerate(paras):
        p = frame.paragraphs[0] if i == 0 else frame.add_paragraph()
        if align:
            p.alignment = align
        p.line_spacing = spacing
        p.space_before = Pt(0)
        p.space_after = Pt(gap if i < len(paras) - 1 else 0)
        tone = None
        if mark:
            found = re.match(r"([!+~?\-])\s", text)
            tone = {"!": "red", "+": "green", "~": "amber", "?": "blue"}.get(found.group(1), "muted") if found else "muted"
            text = text[2:] if found else text
            pr = p._p.get_or_add_pPr()
            pr.set("marL", str(int(Pt(mark)))); pr.set("indent", str(-int(Pt(mark))))
            for tag, attrs in (("a:buClr", None), ("a:buFont", {"typeface": "Arial"}), ("a:buChar", {"char": "■"})):
                el = etree.SubElement(pr, qn(tag), attrs or {})
                if attrs is None:
                    etree.SubElement(el, qn("a:srgbClr"), {"val": DEEP[tone]})
        for j, (body, strong, tint) in enumerate(runs_of(text)):
            for k, piece in enumerate(body.split("\n")):
                if k:
                    p.add_line_break()
                r = p.add_run()
                r.text = piece
                r.font.size, r.font.bold, r.font.name = Pt(size), bool(bold or strong), FONT
                r.font.color.rgb = rgb(tint or color)


def unit(draw):
    """Shapes drawn by one outermost call appear together."""
    @wraps(draw)
    def wrapper(self, *args, **kwargs):
        with self.together():
            return draw(self, *args, **kwargs)
    return wrapper


class Slide:
    depth = 1  # title, page number and source line are drawn first and never move

    def __init__(self, deck, part, title, note, source="", cover=False, seconds=0):
        """note = what the speaker says. The time is estimated from it; `seconds` is a minimum (videos)."""
        self.deck, self.title = deck, title
        chip, tone = deck.parts[part]
        backup = part == "+"
        if not note.strip():
            problems.append(f"slide {len(deck.slides) + 1} «{title[:34]}»: thiếu ghi chú lời nói")
        seconds = 0 if backup else round(max(len(note.split()) / deck.wpm * 60 + 8, seconds) / 5) * 5
        self.s = deck.prs.slides.add_slide(deck.layout)
        self.shapes = self.s.shapes
        deck.slides.append((title, seconds, part)); deck.pages.append(self)
        self.n, self.boxes = len(deck.slides), []
        holder = self.shapes.title
        fill_frame(holder.text_frame, [title], 38 if cover else 27, bold=True, spacing=1.05 if cover else 1.0)
        if cover:
            holder.left, holder.top, holder.width, holder.height = Pt(36), Pt(134), Pt(440), Pt(150)
        else:
            self.fits(title, 27, 888 - (len(chip) * 7.2 + 34 if chip else 0), 40, 1.0)
            if chip:
                width = len(chip) * 7.2 + 22
                self.pill(924 - width, 30, width, 25, chip, tone, 12)
            page = self.text(864, 513, 60, 16, "", 10.5, MUTED, align=PP_ALIGN.RIGHT, name="Số trang")
            field = etree.SubElement(page.text_frame.paragraphs[0]._p, qn("a:fld"), {"id": "{B6F15528-21DE-4FAA-801E-634DDDAF4B2B}", "type": "slidenum"})
            etree.SubElement(field, qn("a:rPr"), {"lang": deck.lang, "sz": "1050"})
            etree.SubElement(field, qn("a:t")).text = str(self.n)
            if source:
                self.text(36, 513, 800, 16, source, 10.5, MUTED, name="Nguồn")
        clock = f"[{seconds // 60}:{seconds % 60:02d}] " if seconds else ""
        self.s.notes_slide.notes_text_frame.text = clock + note
        root = self.s._element
        self.timeline, self.depth = Timeline(), 0
        fade = etree.fromstring('<p:transition xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" spd="med"><p:fade/></p:transition>')
        timing = root.find(qn("p:timing"))
        timing.addprevious(fade) if timing is not None else root.append(fade)

    @contextmanager
    def together(self):
        self.depth += 1
        if self.depth == 1:
            first, self.packets = len(self.shapes), []
        try:
            yield
        finally:
            self.depth -= 1
            if self.depth == 0:
                shapes = list(self.shapes)[first:]
                start = self.timeline.enter(shapes, rise=not self.packets)
                for i, (shape, path, ms) in enumerate(self.packets):
                    self.timeline.move(shape, path, ms, start + 500 + 450 * i)

    def click(self):
        self.timeline.click()

    def animate(self):
        if not self.deck.motion:
            return
        root = self.s._element
        old, media = root.find(qn("p:timing")), []
        if old is not None:
            media = old.findall(".//" + qn("p:video"))
            root.remove(old)
        root.find(qn("p:transition")).addnext(self.timeline.xml(media))

    def fits(self, text, size, width, height, spacing=1.18, gap=0, paras=None):
        paras = paras or [text]
        need = sum(lines_needed(re.sub(r"^[!+~?\-]\s", "", p), size, width) for p in paras) * size * 1.32 * spacing + gap * (len(paras) - 1)
        if need > height + 1:
            problems.append(f"slide {self.n} «{self.title[:34]}»: cần {need:.0f}pt, có {height:.0f}pt: {paras[0][:40]!r}")
        return need

    @unit
    def text(self, x, y, w, h, text, size=14, color=INK, bold=False, align=None, anchor=MSO_ANCHOR.TOP, name=None, gap=0, mark=None, spacing=1.18):
        box = self.shapes.add_textbox(Pt(x), Pt(y), Pt(w), Pt(h))
        if name:
            box.name = name
        f = box.text_frame
        f.margin_left = f.margin_right = f.margin_top = f.margin_bottom = 0
        f.vertical_anchor = anchor
        paras = text if isinstance(text, list) else [text]
        need = self.fits("", size, w - (mark or 0), h, spacing, gap, paras)
        if any(paras):
            self.claim("chữ", x, y, w, need)
        fill_frame(f, paras, size, color, bold, align, gap, spacing, mark)
        return box

    def claim(self, kind, x, y, w, h):
        for k, a, b, c, d in self.boxes:
            if x < a + c - 1 and x + w > a + 1 and y < b + d - 1 and y + h > b + 1:
                problems.append(f"slide {self.n}: {kind} đè lên {k} tại ({x:.0f}, {y:.0f})")
        self.boxes.append((kind, x, y, w, h))

    @unit
    def rect(self, x, y, w, h, fill=CARD, line=INK, weight=1.2, radius=10, name=None):
        s = self.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE, Pt(x), Pt(y), Pt(w), Pt(h))
        if radius:
            s.adjustments[0] = min(.5, radius / min(w, h))
        s.shadow.inherit = False
        if fill:
            s.fill.solid(); s.fill.fore_color.rgb = rgb(fill)
        else:
            s.fill.background()
        if line:
            s.line.color.rgb = rgb(line); s.line.width = Pt(weight)
        else:
            s.line.fill.background()
        if name:
            s.name = name
        return s

    @unit
    def card(self, x, y, w, h, fill=CARD, radius=10, name="Thẻ"):
        self.rect(x + 2.5, y + 3.5, w, h, INK, None, radius=radius, name=f"{name} (bóng)")
        return self.rect(x, y, w, h, fill, radius=radius, name=name)

    @unit
    def pill(self, x, y, w, h, text, tone="paper", size=13, bold=True, dashed=False):
        s = self.rect(x, y, w, h, None if dashed else SOFT.get(tone, CARD), MUTED if dashed else "34302B", 1.1, 7, name=f"Nhãn: {text}")
        if dashed:
            s.line.dash_style = 4
        f = s.text_frame
        f.margin_left = f.margin_right = f.margin_top = f.margin_bottom = 0
        f.vertical_anchor = MSO_ANCHOR.MIDDLE
        fill_frame(f, [text], size, DEEP["red"] if tone == "red" else MUTED if dashed else INK, bold, PP_ALIGN.CENTER, spacing=1.0)
        f.word_wrap = False
        return s

    @unit
    def titled(self, x, y, w, h, head, body, tone="paper", size=14, gap=5, mark=None):
        """Card with a small heading chip and body text."""
        self.card(x, y, w, h)
        width = len(head) * 7.8 + 18
        if width > w - 24:
            problems.append(f"slide {self.n}: tiêu đề thẻ quá dài {head!r}")
        self.pill(x + 12, y + 11, width, 23, head, tone)
        return self.text(x + 14, y + 43, w - 26, h - 50, body, size, gap=gap, mark=mark)

    @unit
    def scene(self, name, x, y, frame=True):
        if name not in LABELS:
            raise SystemExit(f"Chưa có cảnh {name!r}. Thêm vào scenes.js rồi chạy ./build.sh")
        data = LABELS[name]
        if x < 0 or y < 0 or x + data["w"] > 960 or y + data["h"] > 540:
            problems.append(f"slide {self.n}: cảnh {name} vượt ra ngoài slide")
        if frame:
            self.claim("hình", x, y, data["w"], data["h"])
        if frame:
            self.rect(x, y, data["w"], data["h"], STAGE, LINE, 1, 14, name="Khung hình")
        pic = self.shapes.add_picture(str(ASSETS / f"{name}.png"), Pt(x), Pt(y), Pt(data["w"]), Pt(data["h"]))
        pic.name = f"Hình isometric: {name}"
        pic._element.nvPicPr.cNvPr.set("descr", f"Sơ đồ isometric minh họa slide: {self.title}. Nhãn: " + ", ".join(l["text"].strip() for l in data["labels"]))
        if data["scale"] < .7:
            problems.append(f"cảnh {name}: hình bị thu nhỏ còn {data['scale']:.0%}, hãy đặt các vật gần nhau hơn")
        for i, a in enumerate(data["labels"]):
            for b in data["labels"][i + 1:]:
                wide, tall = (min(a[p] + a[s], b[p] + b[s]) - max(a[p], b[p]) for p, s in (("x", "w"), ("y", "h")))
                if wide > 2 and tall > 2:
                    problems.append(f"cảnh {name}: nhãn {a['text'].strip()!r} đè lên {b['text'].strip()!r}")
        for flow in data["flows"]:
            (px, py), path, ms = motion_path(flow["points"], flow["at"], flow["length"])
            w, h = 40 * data["scale"], 30 * data["scale"]
            kind = "-".join(v for v in (flow["kind"], flow["glyph"]) if v)
            packet = self.shapes.add_picture(str(ASSETS / f"pkt-{kind}.png"), Pt(x + px - w / 2), Pt(y + py - h / 2), Pt(w), Pt(h))
            packet.name = f"Gói tin: {kind}"
            packet._element.nvPicPr.cNvPr.set("descr", "")
            self.packets.append((packet, path, ms))
        for l in data["labels"]:
            if l["x"] < -1 or l["y"] < -1 or l["x"] + l["w"] > data["w"] + 1 or l["y"] + l["h"] > data["h"] + 1:
                problems.append(f"cảnh {name}: nhãn {l['text']!r} ra ngoài khung")
            self.pill(x + l["x"], y + l["y"], l["w"], l["h"], l["text"].strip(), l["tone"], 12 if l["kind"] == "link" else 13, dashed=l["kind"] == "zone")

    @unit
    def table(self, x, y, widths, rows, size=12.5, pad=6, tones=None, limit=500, center=()):
        """rows[0] is the header. Row heights are computed, so the table never grows by surprise."""
        total = sum(widths)
        heights = [max(lines_needed(str(c), size, widths[j] - 14) for j, c in enumerate(row)) * size * 1.32 + 2 * pad for row in rows]
        if y + sum(heights) > limit:
            problems.append(f"slide {self.n} «{self.title[:34]}»: bảng cao {sum(heights):.0f}pt, vượt {y + sum(heights) - limit:.0f}pt")
        self.rect(x + 2.5, y + 3.5, total, sum(heights), INK, None, radius=0, name="Bảng (bóng)")
        self.claim("bảng", x, y, total, sum(heights))
        frame = self.shapes.add_table(len(rows), len(widths), Pt(x), Pt(y), Pt(total), Pt(sum(heights)))
        frame.name = "Bảng"
        t = frame.table
        style = t._tbl.tblPr.find(qn("a:tableStyleId"))
        if style is not None:
            style.text = "{2D5ABB26-0587-4C30-8999-92F81FD0307C}"  # no style, no grid
        for j, w in enumerate(widths):
            t.columns[j].width = Pt(w)
        for i, row in enumerate(rows):
            t.rows[i].height = Pt(heights[i])
            for j, value in enumerate(row):
                cell = t.cell(i, j)
                cell.margin_left = cell.margin_right = Pt(7)
                cell.margin_top = cell.margin_bottom = Pt(pad - 1)
                cell.vertical_anchor = MSO_ANCHOR.MIDDLE
                cell.fill.solid()
                cell.fill.fore_color.rgb = rgb(SAND if i == 0 else SOFT[(tones or {}).get(i, "paper")])
                fill_frame(cell.text_frame, [str(value)], size, bold=i == 0, spacing=1.0, align=PP_ALIGN.CENTER if j in center else None)
                pr = cell._tc.get_or_add_tcPr()
                edges = []
                for side, on in (("a:lnL", j == 0), ("a:lnR", j == len(widths) - 1), ("a:lnT", i == 0), ("a:lnB", True)):
                    outer = side != "a:lnB" or i == len(rows) - 1
                    ln = etree.Element(qn(side), {"w": str(int(Pt(1.2 if outer else .8))) if on else "0"})
                    if on:
                        etree.SubElement(etree.SubElement(ln, qn("a:solidFill")), qn("a:srgbClr"), {"val": INK if outer or i == 0 else LINE})
                    else:
                        etree.SubElement(ln, qn("a:noFill"))
                    edges.append(ln)
                for k, ln in enumerate(edges):
                    pr.insert(k, ln)
        return sum(heights)

    @unit
    def code(self, x, y, w, h, lines, size=12):
        """Dark card. Each line: list of (text, tone) or a string."""
        self.claim("khung mã", x, y, w, h)
        tint = {"": "E9E1D5", "dim": "A89F92", "red": "FF9D8F", "green": "B7E08A", "blue": "9CCBFA", "amber": "FFD27A"}
        self.card(x, y, w, h, "2B2723", name="Khung mã")
        box = self.shapes.add_textbox(Pt(x + 14), Pt(y + 11), Pt(w - 26), Pt(h - 18))
        box.name = "Mã"
        f = box.text_frame
        f.margin_left = f.margin_right = f.margin_top = f.margin_bottom = 0
        f.word_wrap = True
        need = 0
        for i, line in enumerate(lines):
            p = f.paragraphs[0] if i == 0 else f.add_paragraph()
            p.line_spacing = 1.12
            line = [(line or " ", "")] if isinstance(line, str) else line
            need += lines_needed("".join(t for t, _ in line).replace("`", "'"), size, w - 26) * size * 1.32 * 1.12
            for text, tone in line:
                r = p.add_run(); r.text = text
                r.font.size, r.font.name, r.font.bold = Pt(size), FONT, tone not in ("", "dim")
                r.font.color.rgb = rgb(tint[tone])
        if need > h - 16:
            problems.append(f"slide {self.n}: khung mã cần {need:.0f}pt, có {h - 18:.0f}pt")

    @unit
    def stat(self, x, y, w, h, value, label, tone="paper"):
        self.card(x, y, w, h, SOFT[tone])
        self.text(x + 14, y + 10, w - 24, 44, value, 30, DEEP.get(tone, INK), True, spacing=1.0)
        self.text(x + 14, y + 54, w - 24, h - 60, label, 13, spacing=1.08)

    def cards(self, y, h, items, size=13.5, x=36, total=888, gap=16, mark=None):
        """A row of equal cards. items: (heading, body, tone)."""
        w = (total - gap * (len(items) - 1)) / len(items)
        for i, (head, body, tone) in enumerate(items):
            self.titled(x + i * (w + gap), y, w, h, head, body, tone, size, mark=mark)

    def stats(self, y, h, items, x=36, total=888, gap=16):
        """A row of big numbers. items: (value, label, tone)."""
        w = (total - gap * (len(items) - 1)) / len(items)
        for i, (value, label, tone) in enumerate(items):
            self.stat(x + i * (w + gap), y, w, h, value, label, tone)

    def note_card(self, x, y, w, h, body, size=14, gap=4):
        """A plain card with text and no heading."""
        with self.together():
            self.card(x, y, w, h)
            self.text(x + 16, y + 12, w - 30, h - 18, body, size, gap=gap)

    @unit
    def video(self, file, x=36, y=92, w=612, at=2):
        """Embed assets/<file> (mp4, H.264). The poster is the frame at `at` seconds."""
        path = ASSETS / file
        poster = ASSETS / f"poster-{path.stem}.png"
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-ss", str(at), "-i", str(path), "-frames:v", "1", str(poster)], check=True)
        from PIL import Image
        pw, ph = Image.open(poster).size
        h = w * ph / pw
        self.claim("video", x, y, w, h)
        if y + h > 500:
            problems.append(f"slide {self.n}: video cao {h:.0f}pt, vượt khỏi vùng nội dung")
        self.rect(x - 4, y - 4, w + 8, h + 8, INK, None, radius=6, name="Khung video")
        self.shapes.add_movie(str(path), Pt(x), Pt(y), Pt(w), Pt(h), str(poster), "video/mp4").name = f"Video: {file}"
        return h

    @unit
    def chart(self, x, y, w, h, title, cats, series, colors, top=1, percent=True, horizontal=True, legend=False, label_size=13):
        self.card(x, y, w, h)
        self.text(x + 14, y + 10, w - 28, 20, title, 13.5, bold=True, spacing=1.0)
        data = CategoryChartData()
        data.categories = cats
        for name, values in series:
            data.add_series(name, values)
        kind = XL_CHART_TYPE.BAR_CLUSTERED if horizontal else XL_CHART_TYPE.COLUMN_CLUSTERED
        frame = self.shapes.add_chart(kind, Pt(x + 8), Pt(y + 32), Pt(w - 18), Pt(h - 38), data)
        frame.name = f"Biểu đồ: {title}"
        c = frame.chart
        c.has_title = False
        c.font.size, c.font.name, c.font.color.rgb = Pt(12), FONT, rgb(INK)
        c.has_legend = legend
        if legend:
            c.legend.position, c.legend.include_in_layout = XL_LEGEND_POSITION.BOTTOM, False
        v, a = c.value_axis, c.category_axis
        v.minimum_scale, v.maximum_scale = 0, top
        v.has_major_gridlines = True
        v.major_gridlines.format.line.color.rgb = rgb(LINE)
        v.format.line.fill.background()
        v.tick_labels.font.size, v.tick_labels.font.color.rgb = Pt(11), rgb(MUTED)
        if percent:
            v.tick_labels.number_format, v.tick_labels.number_format_is_linked, v.major_unit = "0%", False, .25 if top >= 1 else .1
        a.format.line.color.rgb = rgb(INK)
        a.tick_labels.font.size = Pt(12)
        a.has_major_gridlines = False
        if horizontal:
            a.reverse_order = True
            from pptx.enum.chart import XL_TICK_LABEL_POSITION
            v.tick_label_position = XL_TICK_LABEL_POSITION.HIGH
        plot = c.plots[0]
        plot.gap_width, plot.overlap = 55, -8
        for i, s in enumerate(plot.series):
            s.format.fill.solid()
            s.format.fill.fore_color.rgb = rgb(DEEP[colors[i if len(series) > 1 else 0]])
            if len(series) == 1:
                for k, tone in enumerate(colors):
                    pt = s.points[k].format
                    pt.fill.solid(); pt.fill.fore_color.rgb = rgb(DEEP[tone])
            dl = s.data_labels
            dl.show_value, dl.position = True, XL_LABEL_POSITION.OUTSIDE_END
            dl.number_format, dl.number_format_is_linked = ("0%" if percent else "0"), False
            dl.font.size, dl.font.bold, dl.font.name = Pt(label_size), True, FONT
            dl.font.color.rgb = rgb(INK)
        return c


class Deck:
    def __init__(self, title, parts=None, lang="vi-VN", wpm=150, motion=True, backup="Dự phòng"):
        """parts: {"A": ("A · Cơ chế", "amber")}. Key "" = no chip, "+" = backup slide, not counted in the time."""
        self.parts = {"": ("", "paper"), "+": (backup, "paper"), **(parts or {})}
        self.title, self.lang, self.wpm, self.motion = title, lang, wpm, motion
        self.prs = Presentation()
        self.prs.slide_width, self.prs.slide_height = Pt(960), Pt(540)
        self.slides, self.pages = [], []
        master = self.prs.slide_master
        self.layout = next(l for l in self.prs.slide_layouts if l.name == "Title Only")
        # Theme: the colours and font of the lesson site, so new shapes in PowerPoint match.
        part = next(r.target_part for r in master.part.rels.values() if r.reltype.endswith("/theme"))
        xml = part.blob.decode("utf-8")
        for key, value in {"dk1": INK, "lt1": CARD, "dk2": MUTED, "lt2": PAPER, "accent1": "C0392B", "accent2": "3F8F4E", "accent3": "2F86CE", "accent4": "C98A12", "accent5": "7C63D0", "accent6": "E8834D"}.items():
            xml = re.sub(rf"(<a:{key}>).*?(</a:{key}>)", rf'\g<1><a:srgbClr val="{value}"/>\g<2>', xml, flags=re.S)
        xml = re.sub(r'(<a:(?:major|minor)Font>\s*<a:latin typeface=")[^"]*', rf"\g<1>{FONT}", xml)
        part._blob = xml.encode("utf-8")
        for layout in list(self.prs.slide_layouts):
            if layout.name != "Title Only":
                self.prs.slide_layouts.remove(layout)
        for owner in (master, self.layout):
            owner.background.fill.solid()
            owner.background.fill.fore_color.rgb = rgb(PAPER)
            for shape in list(owner.placeholders):
                if shape.placeholder_format.type in (13, 15, 16):  # number, footer, date
                    shape._element.getparent().remove(shape._element)
                elif shape.placeholder_format.type == 1:
                    shape.left, shape.top, shape.width, shape.height = Pt(36), Pt(22), Pt(888), Pt(42)
                    f = shape.text_frame
                    f.margin_left = f.margin_right = f.margin_top = f.margin_bottom = 0
                    f.vertical_anchor = MSO_ANCHOR.MIDDLE
                    f.paragraphs[0].alignment = PP_ALIGN.LEFT
        style = master._element.find(".//" + qn("p:titleStyle") + "/" + qn("a:lvl1pPr"))
        if style is not None:
            style.set("algn", "l")
            style.find(qn("a:defRPr")).set("sz", "2700")

    def slide(self, part, title, note, source="", **kwargs):
        return Slide(self, part, title, note, source, **kwargs)

    def cover(self, title, note, kicker="", lines=(), scene=None):
        """Opening or closing slide: big title on the left, a frameless scene (470x400) on the right."""
        s = Slide(self, "", title, note, cover=True)
        if lines_needed(title, 38, 440) > 3:
            problems.append(f"tiêu đề bìa quá dài: {title!r}")
        if kicker:
            s.text(36, 102, 420, 22, kicker, 13.5, MUTED, True)
        if lines:
            s.text(36, 306, 420, 90, list(lines), 14.5, gap=4)
        if scene:
            s.scene(scene, 470, 70, frame=False)
        return s

    def save(self, name):
        """Write <name>.pptx, print the running order, and stop with an error if any layout problem was found."""
        for page in self.pages:
            page.animate()
        core = self.prs.core_properties
        core.title, core.author, core.last_modified_by = self.title, "", ""
        path, stamp = HERE / f"{name}.pptx", ASSETS / f".{name}.sha256"
        digest = lambda: hashlib.sha256(path.read_bytes()).hexdigest()
        locked = any((HERE / f"{mark}{path.name}").exists() for mark in (".~", "~$", ".~lock."))
        if path.exists() and (locked or not stamp.exists() or stamp.read_text() != digest()):
            path = HERE / f"{name}-moi.pptx"
            print(f"!! {name}.pptx đang mở hoặc đã được sửa tay, nên ghi ra {path.name}")
            self.prs.save(path)
        else:
            self.prs.save(path)
            stamp.write_text(digest())
        main = [s for s in self.slides if s[2] != "+"]
        for i, (title, seconds, part) in enumerate(self.slides, 1):
            print(f"{i:2} {part or '·'} {seconds:4}s {title}")
        print(f"{path.name}: {len(main)} slide chính + {len(self.slides) - len(main)} dự phòng, khoảng {sum(s[1] for s in main) / 60:.1f} phút, {path.stat().st_size / 1e6:.1f} MB")
        (ASSETS / ".last").write_text(path.name)
        if problems:
            sys.exit("CẦN SỬA:\n" + "\n".join(problems))
