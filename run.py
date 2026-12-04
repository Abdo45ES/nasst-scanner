#!/usr/bin/env python3
"""Start NASST Scanner.

    python run.py            production server (gunicorn on Linux/macOS, waitress on Windows)
    python run.py --dev      Flask development server with auto-reload
"""
from __future__ import annotations

import os
import sys

from nasst import create_app


def main() -> None:
    dev = "--dev" in sys.argv
    app = create_app()
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))

    if dev:
        # Never expose the debugger beyond this machine.
        app.run(host="127.0.0.1", port=port, debug=True)
        return

    print(f"NASST Scanner is running at http://{host}:{port}  (Ctrl+C to stop)")
    try:
        from gunicorn.app.base import BaseApplication
    except ImportError:
        try:
            from waitress import serve
        except ImportError:
            app.run(host=host, port=port, debug=False, threaded=True)
            return
        serve(app, host=host, port=port, threads=8)
        return

    class Server(BaseApplication):
        def load_config(self):
            # One process: scan jobs live in its thread pool. Threads serve the requests.
            self.cfg.set("bind", f"{host}:{port}")
            self.cfg.set("workers", 1)
            self.cfg.set("threads", 8)
            self.cfg.set("timeout", 120)
            self.cfg.set("accesslog", "-" if os.getenv("ACCESS_LOG") else None)

        def load(self):
            return app

    Server().run()


if __name__ == "__main__":
    main()
