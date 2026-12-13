"""Cross-platform PyInstaller build script for ProtonWG Studio."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from core import __version__


def _windows_version_file(root: Path) -> Path:
    """Embed the same product identity in the unsigned and signed binaries."""
    from PyInstaller.utils.win32 import versioninfo as vi

    version = (*map(int, __version__.split(".")), 0)
    fields = {
        "ProductName": "ProtonWG Studio",
        "ProductVersion": __version__,
        "FileDescription": "ProtonWG Studio",
        "FileVersion": __version__,
        "InternalName": "ProtonWG-Studio",
        "OriginalFilename": "ProtonWG-Studio.exe",
    }
    info = vi.VSVersionInfo(
        ffi=vi.FixedFileInfo(filevers=version, prodvers=version, fileType=1),
        kids=[
            vi.StringFileInfo([vi.StringTable("040904B0", [
                vi.StringStruct(key, value) for key, value in fields.items()
            ])]),
            vi.VarFileInfo([vi.VarStruct("Translation", [1033, 1200])]),
        ],
    )
    path = root / "build" / "windows-version.txt"
    path.parent.mkdir(exist_ok=True)
    path.write_text(str(info), encoding="utf-8")
    return path


def _collect_proton_modules(root: Path) -> list[str]:
    """Enumerate local proton package modules without importing _ctsrp."""
    modules: list[str] = []
    proton_dir = root / "proton"
    for py_file in sorted(proton_dir.rglob("*.py")):
        rel_parts = list(py_file.relative_to(root).with_suffix("").parts)
        if rel_parts[-1] == "__init__":
            rel_parts.pop()
        mod_name = ".".join(rel_parts)
        if sys.platform == "darwin" and mod_name == "proton.session.srp._ctsrp":
            continue
        if mod_name and mod_name not in modules:
            modules.append(mod_name)
    return modules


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
        "--collect-all",
        "webview",
        "--add-data",
        f"{root / 'ui'}{sep}ui",
        "--add-data",
        f"{root / 'proton'}{sep}proton",
    ]

    for mod_name in _collect_proton_modules(root):
        cmd.extend(["--hidden-import", mod_name])

    if sys.platform == "darwin":
        cmd.extend(["--exclude-module", "proton.session.srp._ctsrp"])

    if sys.platform.startswith("win"):
        cmd.extend(["--version-file", str(_windows_version_file(root))])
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
