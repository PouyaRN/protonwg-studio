"""Cross-platform desktop launcher for ProtonWG Studio."""

from __future__ import annotations

import argparse
import os
import socket
import sys
import threading
import time
import urllib.request
import webbrowser

import uvicorn

from server import UI_DIR, app as fastapi_app

# Startup probes always target this process on loopback, even on hosts with HTTP_PROXY.
_local_http = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _desktop_window(webview, url: str):
    """Attach the local title bar to this window only."""
    from webview.window import FixPoint

    window = webview.create_window(
        title="ProtonWG Studio",
        url=url,
        width=1120,
        height=720,
        min_size=(360, 520),
        background_color="#181523",
        maximized=True,
        frameless=True,
        easy_drag=False,
    )
    maximized = True

    def set_maximized(value: bool) -> None:
        nonlocal maximized
        maximized = value
        if window.events.loaded.is_set():
            window.run_js(f"window.studioMaximized?.({str(value).lower()})")

    def window_action(action: str) -> bool:
        if str(window.get_current_url()).rstrip("/") != url:
            return False
        if action == "close":
            window.destroy()
        elif action == "minimize":
            window.minimize()
        elif action == "toggle":
            if maximized:
                window.restore()
            else:
                window.maximize()
        return maximized

    def resize_window(width: int, height: int, edge: str) -> None:
        if maximized or str(window.get_current_url()).rstrip("/") != url:
            return
        if edge not in ("n", "ne", "e", "se", "s", "sw", "w", "nw"):
            return
        fixed = (FixPoint.EAST if "w" in edge else FixPoint.WEST) | (
            FixPoint.SOUTH if "n" in edge else FixPoint.NORTH
        )
        window.resize(max(360, min(16384, int(width))), max(520, min(16384, int(height))), fixed)

    if sys.platform == "win32":
        window.expose(window_action, resize_window)
    else:
        # WebKit enforces the page CSP on generated pywebview function wrappers.
        # State events carry only the window controls and need no dynamic script.
        def handle_command(event, key, data):
            if event != "change" or key != "studioWindow" or not isinstance(data, dict):
                return
            action = data.get("action")
            if action == "resize":
                width, height, edge = data.get("width"), data.get("height"), data.get("edge")
                if isinstance(width, int) and isinstance(height, int) and isinstance(edge, str):
                    resize_window(width, height, edge)
            elif action in ("close", "minimize", "toggle", "state"):
                current = window_action(action)
                if action == "state":
                    set_maximized(current)

        window.state += handle_command
    window.events.maximized += lambda: set_maximized(True)
    window.events.restored += lambda: set_maximized(False)

    if sys.platform == "win32":
        def fit_work_area() -> None:
            # WinForms expects maximized bounds relative to the current monitor.
            from System.Drawing import Rectangle
            from System.Windows.Forms import FormWindowState, Screen

            def update_bounds(form, _event) -> None:
                if form.WindowState == FormWindowState.Minimized:
                    return
                screen = Screen.FromControl(form)
                area = screen.WorkingArea
                bounds = Rectangle(
                    area.X - screen.Bounds.X, area.Y - screen.Bounds.Y, area.Width, area.Height
                )
                if form.MaximizedBounds != bounds:
                    form.MaximizedBounds = bounds

            update_bounds(window.native, None)
            window.native.Move += update_bounds

        window.events.before_show += fit_work_area

    return window


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_until_ready(url: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with _local_http.open(f"{url}/api/status", timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.1)


def main() -> int:
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")

    parser = argparse.ArgumentParser(description="Launch ProtonWG Studio GUI")
    parser.add_argument("--web", action="store_true", help="Open in default web browser instead of native window")
    parser.add_argument("--port", type=int, default=0, help="Local port for the backend server (0 = auto)")
    parser.add_argument("--check", action="store_true", help="Verify bundled server starts and serves UI, then exit")
    args = parser.parse_args()
    fastapi_app.state.self_check = args.check

    port = args.port or _find_free_port()
    url = f"http://127.0.0.1:{port}"

    config = uvicorn.Config(
        fastapi_app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        log_config=None,
        use_colors=False,
    )
    server = uvicorn.Server(config)

    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    _wait_until_ready(url)

    if args.check:
        try:
            for endpoint in (
                "/api/status", "/", "/ui/assets/styles.css", "/ui/assets/icon.png",
                "/ui/controls.js", "/ui/app.js",
            ):
                with _local_http.open(f"{url}{endpoint}", timeout=3.0) as resp:
                    if resp.status != 200:
                        raise RuntimeError(f"Unexpected status {resp.status} for {endpoint}")
            print("ProtonWG Studio self-check OK")
            return 0
        finally:
            server.should_exit = True
            thread.join(timeout=3.0)

    if args.web:
        print(f"ProtonWG Studio running at {url}")
        webbrowser.open(url)
        try:
            thread.join()
        except KeyboardInterrupt:
            server.should_exit = True
        return 0

    try:
        import webview

        _desktop_window(webview, url)
        icon = "icon.ico" if sys.platform == "win32" else "icon.png"
        webview.start(icon=str(UI_DIR / "assets" / icon))
    except Exception as exc:
        print(f"pywebview unavailable ({exc}); opening in browser at {url}")
        webbrowser.open(url)
        try:
            thread.join()
        except KeyboardInterrupt:
            pass
    finally:
        server.should_exit = True

    return 0


if __name__ == "__main__":
    sys.exit(main())
