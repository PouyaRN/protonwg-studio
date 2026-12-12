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

from server import app as fastapi_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_until_ready(url: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/api/status", timeout=1.0) as resp:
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
            for endpoint in ("/api/status", "/", "/ui/assets/styles.css"):
                with urllib.request.urlopen(f"{url}{endpoint}", timeout=3.0) as resp:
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

        webview.create_window(
            title="ProtonWG Studio",
            url=url,
            width=1440,
            height=900,
            min_size=(360, 520),
        )
        webview.start()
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
