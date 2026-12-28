#!/usr/bin/env python3
"""Draw scenes.js with headless Chrome: one transparent PNG per scene, one per packet kind, plus labels.json."""
import functools, html, http.server, json, re, shutil, subprocess, sys, tempfile, threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parents[1]
OUT = HERE / "assets"
WINDOW, SCALE = "--window-size=1000,900", 2.5
CHROME = next((p for p in map(shutil.which, ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "microsoft-edge")) if p), None)


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def chrome(url, *flags):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        return subprocess.run([CHROME, "--headless=new", "--no-first-run", "--disable-gpu", "--hide-scrollbars",
                               f"--user-data-dir={profile}", "--virtual-time-budget=9000", "--enable-logging=stderr", *flags, url],
                              capture_output=True, text=True, timeout=60)


def main():
    if not CHROME:
        sys.exit("Không thấy Chrome hoặc Chromium, cần để vẽ hình isometric.")
    OUT.mkdir(exist_ok=True)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(HERE)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/tool/scenes.html"
    run = chrome(base + "?all=1", WINDOW, "--dump-dom")
    found = re.search(r'<pre id="out">(.*?)</pre>', run.stdout, re.S)
    if not found:
        sys.exit("scenes.js có lỗi:\n" + "\n".join(l for l in run.stderr.splitlines() if "CONSOLE" in l)[-1500:])
    for line in re.findall(r'CONSOLE.*?"(unknown.*?)", source', run.stderr):
        print("!!", line)
    labels = json.loads(html.unescape(found.group(1)))
    (OUT / "labels.json").write_text(json.dumps(labels, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    only = sys.argv[1:] or list(labels)

    def shot(job):
        # Same window as the label run, then crop: media queries and label sizes stay identical.
        path, query, scale, w, h = job
        chrome(f"{base}?{query}", WINDOW, f"--force-device-scale-factor={scale}", "--default-background-color=00000000", f"--screenshot={path}")
        Image.open(path).crop((0, 0, round(w * scale), round(h * scale))).save(path, optimize=True)
    kinds = sorted({(f["kind"], f["glyph"]) for s in labels.values() for f in s["flows"]})
    jobs = [(OUT / f"{n}.png", f"id={n}", SCALE, labels[n]["w"], labels[n]["h"]) for n in only]
    jobs += [(OUT / f"pkt-{'-'.join(filter(None, k))}.png", f"pkt={k[0]}&glyph={k[1]}", 2, 120, 90) for k in kinds]
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(shot, jobs))
    server.shutdown()
    print(f"đã vẽ {len(only)} cảnh, {len(kinds)} loại gói tin")


if __name__ == "__main__":
    main()
