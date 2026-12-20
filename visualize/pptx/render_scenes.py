#!/usr/bin/env python3
"""Draw scenes.js with headless Chrome: one transparent PNG per scene plus labels.json."""
import functools, html, http.server, json, re, subprocess, sys, tempfile, threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
OUT = HERE / "assets"
WINDOW, SCALE = "--window-size=1000,900", 2.5


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def chrome(url, *flags):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        return subprocess.run(["google-chrome", "--headless=new", "--no-first-run", "--disable-gpu", "--hide-scrollbars",
                               f"--user-data-dir={profile}", "--virtual-time-budget=9000", *flags, url],
                              capture_output=True, text=True, timeout=60).stdout


def main():
    OUT.mkdir(exist_ok=True)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(HERE.parent)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/pptx/scenes.html"
    dom = chrome(base + "?all=1", WINDOW, "--dump-dom")
    labels = json.loads(html.unescape(re.search(r'<pre id="out">(.*?)</pre>', dom, re.S).group(1)))
    (OUT / "labels.json").write_text(json.dumps(labels, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    only = sys.argv[1:] or list(labels)

    def packet(key):
        path = OUT / f"pkt-{'-'.join(x for x in key if x)}.png"
        chrome(f"{base}?pkt={key[0]}&glyph={key[1]}", WINDOW, "--force-device-scale-factor=2",
               "--default-background-color=00000000", f"--screenshot={path}")
        Image.open(path).crop((0, 0, 240, 180)).save(path, optimize=True)

    def shot(name):
        # Same window as the label run, then crop: media queries and label sizes stay identical.
        size, path = labels[name], OUT / f"{name}.png"
        chrome(f"{base}?id={name}", WINDOW, f"--force-device-scale-factor={SCALE}",
               "--default-background-color=00000000", f"--screenshot={path}")
        Image.open(path).crop((0, 0, round(size["w"] * SCALE), round(size["h"] * SCALE))).save(path, optimize=True)
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(shot, only))
        list(pool.map(packet, sorted({(f["kind"], f["glyph"]) for s in labels.values() for f in s["flows"]})))
    server.shutdown()
    print(len(only), "scenes")


if __name__ == "__main__":
    main()
