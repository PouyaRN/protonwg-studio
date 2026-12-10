#!/usr/bin/env bash
set -euo pipefail

DEV_MODE=0
for arg in "$@"; do
  case "$arg" in
    --dev) DEV_MODE=1 ;;
    -h|--help)
      echo "Usage: ./setup.sh [--dev]"
      exit 0
      ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

PYTHON_BIN=""
for cand in python3.11 python3.12 python3; do
  if command -v "$cand" >/dev/null 2>&1; then
    if "$cand" -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
      PYTHON_BIN="$cand"
      break
    fi
  fi
done

if [ -z "$PYTHON_BIN" ]; then
  echo "Error: Python 3.10+ is required." >&2
  exit 1
fi

if [ ! -x "$ROOT/.venv/bin/python" ]; then
  echo "Creating virtual environment in .venv..."
  "$PYTHON_BIN" -m venv "$ROOT/.venv"
fi

VENV_PY="$ROOT/.venv/bin/python"
echo "Upgrading pip and installing dependencies from requirements.txt..."
"$VENV_PY" -m pip install --upgrade pip
"$VENV_PY" -m pip install -r "$ROOT/requirements.txt"

if [ "$DEV_MODE" -eq 1 ]; then
  echo "Installing dev/packaging dependency (pyinstaller)..."
  "$VENV_PY" -m pip install pyinstaller
fi

if [ "$(uname -s)" = "Linux" ]; then
  if ! "$PYTHON_BIN" -c "import gi" >/dev/null 2>&1; then
    echo "Note: Linux native window mode requires GTK/WebKit system packages (or use --web):"
    echo "  sudo apt-get install -y python3-gi python3-gi-cairo gir1.2-gtk-3.0 gir1.2-webkit2-4.1"
  fi
fi

echo "Verifying core imports..."
PYTHONPATH="$ROOT" "$VENV_PY" -c "import proton.session.pgp_verify, proton.keyring.os_keyring, cryptography, keyring, fastapi, segno, webview; print('All core modules imported OK.')"

echo ""
echo "Setup complete! Launch ProtonWG Studio with:"
echo "  ./.venv/bin/python ./app.py"
echo "Or in browser mode:"
echo "  ./.venv/bin/python ./app.py --web"
