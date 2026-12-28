#!/usr/bin/env python3
"""Check the built file, then render it to preview/sheet-N.png with OnlyOffice's converter or LibreOffice."""
import os, re, shutil, subprocess, sys, zipfile
from pathlib import Path

from lxml import etree
from PIL import Image

HERE = Path(__file__).resolve().parents[1]
OUT = HERE / "preview"
P = "{http://schemas.openxmlformats.org/presentationml/2006/main}"


def check(path):
    faults, moves, fades = [], 0, 0
    with zipfile.ZipFile(path) as z:
        for name in sorted(n for n in z.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)):
            root, label = etree.fromstring(z.read(name)), Path(name).stem
            ids = [e.get("id") for e in root.iter(P + "cNvPr")]
            if len(ids) != len(set(ids)):
                faults.append(f"{label}: trùng id hình")
            faults += [f"{label}: hiệu ứng trỏ tới hình không tồn tại ({e.get('spid')})" for e in root.iter(P + "spTgt") if e.get("spid") not in ids]
            nodes = [e.get("id") for e in root.iter(P + "cTn")]
            if len(nodes) != len(set(nodes)):
                faults.append(f"{label}: trùng id hiệu ứng")
            text = " ".join(root.itertext())
            faults += [f"{label}: còn ký hiệu định dạng {m!r}" for m in re.findall(r"\*\*|\{(?:red|green|blue|amber|violet):", text)]
            moves += len(list(root.iter(P + "animMotion"))); fades += len(list(root.iter(P + "animEffect")))
        media = [n for n in z.namelist() if n.endswith(".mp4")]
    print(f"kiểm tra {path.name}: {fades} hiệu ứng hiện dần, {moves} gói tin chuyển động, {len(media)} video")
    return faults


def to_pdf(path, pdf):
    roots = [Path("/snap/onlyoffice-desktopeditors/current/opt/onlyoffice/desktopeditors"), Path("/opt/onlyoffice/desktopeditors")]
    fonts = sorted([*Path.home().glob("snap/onlyoffice-desktopeditors/*/.local/share/onlyoffice/desktopeditors/data/fonts"),
                    *Path.home().glob(".local/share/onlyoffice/desktopeditors/data/fonts")])
    tool = next((r / "converter" for r in roots if (r / "converter/x2t").exists()), None)
    if tool and fonts:
        job, tmp = OUT / "job.xml", OUT / "tmp"
        tmp.mkdir(exist_ok=True)
        job.write_text(f'<?xml version="1.0" encoding="utf-8"?><TaskQueueDataConvert><m_sFileFrom>{path}</m_sFileFrom><m_sFileTo>{pdf}</m_sFileTo><m_nFormatTo>513</m_nFormatTo>'
                       f'<m_sFontDir>{fonts[-1]}</m_sFontDir><m_sAllFontsPath>{fonts[-1]}/AllFonts.js</m_sAllFontsPath><m_sThemeDir></m_sThemeDir><m_sTempDir>{tmp}</m_sTempDir></TaskQueueDataConvert>', encoding="utf-8")
        subprocess.run([tool / "x2t", job], env={**os.environ, "LD_LIBRARY_PATH": str(tool)}, timeout=110, capture_output=True)
        job.unlink(); shutil.rmtree(tmp, ignore_errors=True)
        if pdf.exists():
            return "OnlyOffice"
    office = shutil.which("soffice") or shutil.which("libreoffice")
    if office:
        subprocess.run([office, "--headless", "--convert-to", "pdf", "--outdir", OUT, path], timeout=110, capture_output=True)
        made = OUT / f"{path.stem}.pdf"
        if made.exists():
            made.replace(pdf)
            return "LibreOffice"


def main():
    path = HERE / (sys.argv[1] if len(sys.argv) > 1 else (HERE / "assets/.last").read_text())
    faults = check(path)
    shutil.rmtree(OUT, ignore_errors=True); OUT.mkdir()
    pdf = OUT / "deck.pdf"
    engine = to_pdf(path, pdf)
    if engine and shutil.which("pdftoppm"):
        subprocess.run(["pdftoppm", "-r", "96", "-png", pdf, OUT / "s"], check=True)
        pages = sorted(OUT.glob("s-*.png"))
        for k in range(0, len(pages), 6):
            group = pages[k:k + 6]
            sheet = Image.new("RGB", (1930, 550 * ((len(group) + 1) // 2) - 10), "#555")
            for i, page in enumerate(group):
                sheet.paste(Image.open(page).convert("RGB").resize((960, 540)), (970 * (i % 2), 550 * (i // 2)))
            sheet.save(OUT / f"sheet-{k // 6 + 1}.png")
        print(f"preview/: {len(pages)} slide dựng bằng {engine}, xem sheet-*.png")
    else:
        print("!! Không có OnlyOffice, LibreOffice hoặc pdftoppm: chưa xem trước được, phải mở file kiểm tra bằng mắt")
    if faults:
        sys.exit("CẦN SỬA:\n" + "\n".join(faults))


if __name__ == "__main__":
    main()
