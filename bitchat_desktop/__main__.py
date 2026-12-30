import argparse
import logging
import socket
import threading
import webbrowser

from aiohttp import web

from .web import App


def main() -> None:
    a = argparse.ArgumentParser(prog="bitchat", description="bitchat mesh node with a local web interface")
    a.add_argument("--port", type=int, default=8765)
    a.add_argument("--no-browser", action="store_true", help="do not open the page automatically")
    a.add_argument("--no-radio", action="store_true", help="run without Bluetooth")
    a.add_argument("-v", "--verbose", action="store_true")
    args = a.parse_args()
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s %(name)s: %(message)s")
    url = f"http://127.0.0.1:{args.port}"
    with socket.socket() as s:
        if s.connect_ex(("127.0.0.1", args.port)) == 0:
            raise SystemExit(f"Port {args.port} is in use. If bitchat is already running, open {url}\n"
                             "Otherwise start it with a different --port.")
    app = App(args.port, use_radio=not args.no_radio)
    print(f"bitchat is running at {url}\nPress Ctrl+C to leave the mesh. Your identity and messages are forgotten when it stops.")
    if not args.no_browser:
        threading.Timer(1.0, webbrowser.open, [url]).start()
    web.run_app(app.web_app(), host="127.0.0.1", port=args.port, print=None, access_log=None)


if __name__ == "__main__":
    main()
