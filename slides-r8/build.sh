#!/usr/bin/env bash
# ./build.sh            draw changed scenes, build the PPTX, check it, render preview/
# ./build.sh --scenes   redraw every scene first
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
PY=""
for p in ./.venv/bin/python python3 "$HOME"/.claude/skills/*/.venv/bin/python; do
  if "$p" -c 'import pptx, lxml, PIL' 2>/dev/null; then PY="$p"; break; fi
done
if [ -z "$PY" ]; then
  echo "Thiếu python-pptx. Tạo môi trường: python3 -m venv .venv && .venv/bin/pip install python-pptx pillow"; exit 1
fi
[ -n "$(fc-list 2>/dev/null | grep -i 'JetBrains *Mono' | head -1 || true)" ] || echo "!! Chưa cài font JetBrains Mono: chữ sẽ bị thay font và lệch bố cục"
if [ "${1:-}" = "--scenes" ] || [ ! -f assets/labels.json ] || [ scenes.js -nt assets/labels.json ] || [ -n "$(find tool/engine tool/scenes.html -newer assets/labels.json)" ]; then
  "$PY" tool/render.py
fi
status=0
"$PY" deck.py || status=$?
"$PY" tool/preview.py || status=$?
exit $status
