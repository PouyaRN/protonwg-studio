"""Cross-platform PyInstaller build script for ProtonWG Studio."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parent
    sep = os.pathsep

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--windowed",
        "--onedir" if sys.platform == "darwin" else "--onefile",
        "--name",
        "ProtonWG-Studio",
        "--collect-submodules",
        "keyring.backends",
        "--copy-metadata",
        "keyring",
        "--collect-submodules",
        "uvicorn.lifespan",
        "--collect-submodules",
        "uvicorn.loops",
        "--collect-submodules",
        "uvicorn.protocols.http",
        "--collect-submodules",
        "proton",
        "--collect-all",
        "webview",
        "--add-data",
        f"{root / 'ui'}{sep}ui",
        "--add-data",
        f"{root / 'proton'}{sep}proton",
    ]

    if sys.platform.startswith("win"):
        icon_path = root / "ui" / "assets" / "icon.ico"
    elif sys.platform == "darwin":
        icon_path = root / "ui" / "assets" / "icon.icns"
    else:
        icon_path = root / "ui" / "assets" / "icon.png"

    if icon_path.is_file():
        cmd.extend(["--icon", str(icon_path)])

    cmd.append(str(root / "app.py"))
    print("Running:", " ".join(cmd))
    return subprocess.call(cmd, cwd=str(root))


if __name__ == "__main__":
    raise SystemExit(main())
