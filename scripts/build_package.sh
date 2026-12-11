#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/3] Building compiled React UI into connector/static/..."
(cd "$ROOT_DIR/frontend" && npx vite build --outDir ../connector/static --emptyOutDir)

echo "[2/3] Ensuring Python build backend is installed in .venv..."
if ! "$ROOT_DIR/.venv/bin/python" -c "import build" >/dev/null 2>&1; then
  "$ROOT_DIR/.venv/bin/pip" install --quiet build
fi

echo "[3/3] Building sdist and wheel into dist/..."
rm -rf "$ROOT_DIR/build" "$ROOT_DIR/dist"
"$ROOT_DIR/.venv/bin/python" -m build

echo "Build complete:"
ls -lh "$ROOT_DIR/dist"
