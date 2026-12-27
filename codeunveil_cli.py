import argparse
import os
import platform
import sys
import threading
import time
import webbrowser


def _is_headless_environment() -> bool:
    if os.environ.get("CODESPACES") or os.environ.get("CI") or os.environ.get("SSH_CONNECTION"):
        return True
    if platform.system() == "Linux" and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return True
    return False


def _open_browser_delayed(url: str, delay: float = 1.0) -> None:
    def _worker() -> None:
        time.sleep(delay)
        try:
            webbrowser.open(url)
        except Exception:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def main() -> None:
    """Cross-platform CLI entry point for CodeUnveil (Windows, macOS, Linux)."""
    parser = argparse.ArgumentParser(
        prog="codeunveil",
        description="CodeUnveil — Cross-Platform Static JavaScript Analysis IDE",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Host interface to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8501, help="Port number to serve on (default: 8501)")
    parser.add_argument(
        "--desktop",
        action="store_true",
        help="Open inside a native desktop window (requires optional 'pywebview': pip install codeunveil[desktop])",
    )
    parser.add_argument("--no-browser", action="store_true", help="Start server without auto-opening a browser tab")
    parser.add_argument("--version", action="version", version="CodeUnveil 2.0.0 (Cross-Platform)")
    args = parser.parse_args()

    import uvicorn

    from app import app

    url = f"http://{args.host}:{args.port}"
    print(f"Starting CodeUnveil v2.0.0 on {platform.system()} ({url})...")

    if args.desktop:
        try:
            import webview
        except ImportError:
            print(
                "Desktop mode requires 'pywebview'. Install it with: pip install pywebview\n"
                "Falling back to standard web server mode...",
                file=sys.stderr,
            )
            args.desktop = False

    if args.desktop:
        config = uvicorn.Config(app, host=args.host, port=args.port, log_level="warning")
        server = uvicorn.Server(config)
        server.install_signal_handlers = lambda: None
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        time.sleep(0.8)
        try:
            webview.create_window("CodeUnveil — Static JS Analysis IDE", url, width=1280, height=820)
            webview.start()
        finally:
            server.should_exit = True
            thread.join(timeout=3)
        return

    if not args.no_browser and not _is_headless_environment():
        _open_browser_delayed(url)

    try:
        uvicorn.run(app, host=args.host, port=args.port)
    except KeyboardInterrupt:
        print("\nCodeUnveil shutdown requested.")


if __name__ == "__main__":
    main()
