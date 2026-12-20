"""Native PowerPoint animation: things fade in one after another, packets keep moving along the arrows."""
from lxml import etree
from pptx.oxml.ns import qn

NS = 'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"'
STEP, FADE = 170, 420  # ms between two units, ms of one fade


class Timeline:
    def __init__(self):
        self.groups = [[]]  # groups[0] starts with the slide, every later one waits for a click
        self.clock = [150]

    def click(self):
        self.groups.append([])
        self.clock.append(0)

    def enter(self, shapes, rise=True):
        at = self.clock[-1]
        self.groups[-1] += [("enter", s, at, rise) for s in shapes]
        self.clock[-1] += STEP
        return at

    def move(self, shape, path, ms, delay):
        self.groups[-1].append(("move", shape, delay, (path, ms)))

    def xml(self, media=()):
        ids = iter(range(1, 100000))
        new = lambda: next(ids)
        builds = []

        def target(shape):
            return f'<p:tgtEl><p:spTgt spid="{shape.shape_id}"/></p:tgtEl>'

        def effect(item, node):
            kind, shape, delay, extra = item
            start = f'<p:stCondLst><p:cond delay="{delay}"/></p:stCondLst>'
            if kind == "move":
                path, ms = extra
                return (f'<p:par><p:cTn id="{new()}" presetID="0" presetClass="path" presetSubtype="0" repeatCount="indefinite" fill="hold" nodeType="{node}">{start}<p:childTnLst>'
                        f'<p:animMotion origin="layout" path="{path}" pathEditMode="relative" ptsTypes=""><p:cBhvr><p:cTn id="{new()}" dur="{ms}" fill="hold"/>{target(shape)}'
                        '<p:attrNameLst><p:attrName>ppt_x</p:attrName><p:attrName>ppt_y</p:attrName></p:attrNameLst></p:cBhvr></p:animMotion></p:childTnLst></p:cTn></p:par>')
            group = ""
            if shape.shape_type is not None and shape._element.tag == qn("p:sp"):
                group = ' grpId="0"'
                builds.append(f'<p:bldP spid="{shape.shape_id}" grpId="0"{"" if shape._element.find(".//" + qn("a:prstGeom")) is None or shape._element.nvSpPr.cNvSpPr.get("txBox") else " animBg=" + chr(34) + "1" + chr(34)}/>')
            out = (f'<p:par><p:cTn id="{new()}" presetID="{42 if extra else 10}" presetClass="entr" presetSubtype="0" fill="hold"{group} nodeType="{node}">{start}<p:childTnLst>'
                   f'<p:set><p:cBhvr><p:cTn id="{new()}" dur="1" fill="hold"><p:stCondLst><p:cond delay="0"/></p:stCondLst></p:cTn>{target(shape)}<p:attrNameLst><p:attrName>style.visibility</p:attrName></p:attrNameLst></p:cBhvr><p:to><p:strVal val="visible"/></p:to></p:set>'
                   f'<p:animEffect transition="in" filter="fade"><p:cBhvr><p:cTn id="{new()}" dur="{FADE}"/>{target(shape)}</p:cBhvr></p:animEffect>')
            if extra:
                for axis, first in (("ppt_x", "#ppt_x"), ("ppt_y", "#ppt_y+.025")):
                    out += (f'<p:anim calcmode="lin" valueType="num"><p:cBhvr><p:cTn id="{new()}" dur="{FADE}" fill="hold"/>{target(shape)}<p:attrNameLst><p:attrName>{axis}</p:attrName></p:attrNameLst></p:cBhvr>'
                            f'<p:tavLst><p:tav tm="0"><p:val><p:strVal val="{first}"/></p:val></p:tav><p:tav tm="100000"><p:val><p:strVal val="#{axis}"/></p:val></p:tav></p:tavLst></p:anim>')
            return out + "</p:childTnLst></p:cTn></p:par>"

        root, main, body = new(), new(), ""
        for i, group in enumerate(self.groups):
            if not group:
                continue
            begin = '<p:cond delay="indefinite"/>' + (f'<p:cond evt="onBegin" delay="0"><p:tn val="{main}"/></p:cond>' if i == 0 else "")
            outer, inner = new(), new()
            body += (f'<p:par><p:cTn id="{outer}" fill="hold"><p:stCondLst>{begin}</p:stCondLst><p:childTnLst><p:par><p:cTn id="{inner}" fill="hold"><p:stCondLst><p:cond delay="0"/></p:stCondLst><p:childTnLst>'
                     + "".join(effect(item, "clickEffect" if i and k == 0 else "withEffect") for k, item in enumerate(group)) + "</p:childTnLst></p:cTn></p:par></p:childTnLst></p:cTn></p:par>")
        tree = etree.fromstring(f'<p:timing {NS}><p:tnLst><p:par><p:cTn id="{root}" dur="indefinite" restart="never" nodeType="tmRoot"><p:childTnLst>'
                                f'<p:seq concurrent="1" nextAc="seek"><p:cTn id="{main}" dur="indefinite" nodeType="mainSeq"><p:childTnLst>{body}</p:childTnLst></p:cTn>'
                                '<p:prevCondLst><p:cond evt="onPrev" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:prevCondLst><p:nextCondLst><p:cond evt="onNext" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:nextCondLst></p:seq>'
                                f'</p:childTnLst></p:cTn></p:par></p:tnLst>{"<p:bldLst>" + "".join(builds) + "</p:bldLst>" if builds else ""}</p:timing>')
        place = tree.find(".//" + qn("p:cTn") + "/" + qn("p:childTnLst"))
        for element in media:  # keep the node that lets an embedded video play
            element.find(".//" + qn("p:cTn")).set("id", str(new()))
            place.append(element)
        return tree


def motion_path(points, at, length):
    """Path in slide fractions, relative to where the packet is drawn (the fraction `at` of the route)."""
    total = [0]
    for (ax, ay), (bx, by) in zip(points, points[1:]):
        total.append(total[-1] + ((bx - ax) ** 2 + (by - ay) ** 2) ** .5)
    want = at * total[-1]
    k = next(i for i in range(1, len(total)) if total[i] >= want - 1e-9)
    f = (want - total[k - 1]) / ((total[k] - total[k - 1]) or 1)
    home = [points[k - 1][j] + (points[k][j] - points[k - 1][j]) * f for j in (0, 1)]
    path = " ".join(f'{"M" if i == 0 else "L"} {(x - home[0]) / 960:.5f} {(y - home[1]) / 540:.5f}' for i, (x, y) in enumerate(points)) + " E"
    return home, path, max(1600, round(length / 85 * 1000))
