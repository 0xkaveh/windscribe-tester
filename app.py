"""100% Local Offline Web Dashboard for Windscribe 2.26.9 Combination Tester.

Zero third-party dependencies (Python 3.10+ stdlib only) and zero external CDN assets.
Runs on http://127.0.0.1:8765 (or next free port) and opens automatically in the browser.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from engine_settings import (
    read_registry_engine_settings,
    verify_encrypted_settings,
)
from paths import app_dir, backups_dir, results_dir, ui_html_path
from runner import (
    ScanConfig,
    ScanRunner,
    build_profiles,
    count_unique_profiles,
    generate_combinations,
)
from windscribe_ctrl import (
    AMNEZIAWG_EMPTY_MSG,
    DEFAULT_EXTRA_PROBES,
    WINDSCRIBE_NOT_INSTALLED_MSG,
    WindscribeController,
)

APP_DIR = app_dir()
UI_HTML_PATH = ui_html_path()


class AppContext:
    def __init__(self, cli_path: Optional[str] = None) -> None:
        self.ctrl = WindscribeController(
            cli_path=cli_path,
            backup_dir=backups_dir(),
        )
        self.runner = ScanRunner(self.ctrl, results_dir=results_dir())
        self.ctrl._log_cb = self.runner.log
        self._cached_locations: list[dict[str, Any]] = []

    def build_scan_config_from_payload(self, payload: dict[str, Any]) -> ScanConfig:
        raw_locs = payload.get("locations") or []
        loc_map = {l["connect_target"]: l["display_name"] for l in self._cached_locations}
        locations = [(str(t).strip(), loc_map.get(str(t).strip(), str(t).strip())) for t in raw_locs if str(t).strip()]

        proto_ports_raw = payload.get("protocol_ports") or {}
        proto_ports: dict[str, list[int]] = {}
        for proto, ports in proto_ports_raw.items():
            clean_ports = [int(p) for p in ports]
            if clean_ports:
                proto_ports[str(proto).lower()] = clean_ports

        cc_vals = [bool(x) for x in (payload.get("circumvent_values") or [False])]
        include_disabled = bool(payload.get("include_disabled", True))
        include_auto = bool(payload.get("include_auto", True))
        include_enabled = bool(payload.get("include_enabled", True))
        presets = [str(p) for p in (payload.get("presets") or [])] if include_enabled else []

        profiles = build_profiles(
            circumvent_values=cc_vals,
            include_disabled=include_disabled,
            include_auto=include_auto,
            enabled_presets=presets,
        )

        return ScanConfig(
            locations=locations,
            protocol_ports=proto_ports,
            profiles=profiles,
            connect_timeout_s=float(payload.get("connect_timeout_s", 18.0)),
            extra_urls=[str(u).strip() for u in (payload.get("extra_urls") or []) if str(u).strip()],
            restore_on_finish=True,
        )


def make_handler(ctx: AppContext):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, obj: Any, status: int = 200) -> None:
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                if not UI_HTML_PATH.is_file():
                    self._send_json(
                        {"error": f"Dashboard file ui.html was not found at {UI_HTML_PATH}"},
                        status=500,
                    )
                    return
                body = UI_HTML_PATH.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/api/bootstrap":
                try:
                    status = ctx.ctrl.get_status()
                    locs: list[dict[str, Any]] = []
                    ports: dict[str, list[int]] = {}
                    presets: list[str] = []
                    if status.is_logged_in:
                        locs = [l.to_dict() for l in ctx.ctrl.get_locations()]
                        ctx._cached_locations = locs
                        ports = ctx.ctrl.get_all_ports()
                        presets = ctx.ctrl.get_amneziawg_presets()
                    settings_summary = None
                    settings_error = None
                    try:
                        enc = read_registry_engine_settings()
                        settings_summary = verify_encrypted_settings(enc)
                    except Exception as exc:
                        settings_summary = None
                        settings_error = str(exc)
                    hint = None
                    if not ctx.ctrl.cli_available:
                        hint = WINDSCRIBE_NOT_INSTALLED_MSG
                    elif not status.is_logged_in:
                        hint = (
                            "Windscribe is installed but not logged in. Open Windscribe, "
                            "sign in, then click Refresh."
                        )
                    elif not presets:
                        hint = AMNEZIAWG_EMPTY_MSG
                    elif settings_error:
                        hint = settings_error
                    self._send_json(
                        {
                            "status": status.to_dict(),
                            "locations": locs,
                            "ports": ports,
                            "presets": presets,
                            "settings": settings_summary,
                            "settings_error": settings_error,
                            "hint": hint,
                            "has_active_backup": ctx.ctrl.backup_mgr.has_active_original(),
                            "default_extra_probes": list(DEFAULT_EXTRA_PROBES),
                            "app_dir": str(APP_DIR),
                        }
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=500)
                return

            if path == "/api/scan/state":
                self._send_json(ctx.runner.get_state())
                return

            if path == "/api/export/csv":
                st = ctx.runner.get_state()
                csv_path = st.get("csv_path")
                if not csv_path or not os.path.exists(csv_path):
                    self._send_json({"error": "No CSV results available yet"}, status=404)
                    return
                data = Path(csv_path).read_bytes()
                fname = Path(csv_path).name
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            self._send_json({"error": "Not found"}, status=404)

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            try:
                if path == "/api/verify-settings":
                    enc = read_registry_engine_settings()
                    self._send_json(verify_encrypted_settings(enc))
                    return

                if path == "/api/restore":
                    if ctx.runner.is_running:
                        self._send_json({"error": "Stop the active scan first"}, status=409)
                        return
                    ok = ctx.ctrl.restore_original_settings()
                    if not ok:
                        self._send_json({"error": "No backup file found to restore"}, status=404)
                        return
                    self._send_json({"ok": True})
                    return

                if path == "/api/scan/preview":
                    cfg = ctx.build_scan_config_from_payload(self._read_json())
                    combos = generate_combinations(cfg)
                    self._send_json(
                        {
                            "total_combos": len(combos),
                            "restart_count": count_unique_profiles(combos),
                        }
                    )
                    return

                if path == "/api/scan/start":
                    ctx.ctrl.require_cli()
                    status = ctx.ctrl.get_status()
                    if not status.is_logged_in:
                        raise RuntimeError(
                            "Windscribe is not logged in. Open Windscribe, sign in, then start the scan."
                        )
                    enc = read_registry_engine_settings()
                    verify_encrypted_settings(enc)
                    cfg = ctx.build_scan_config_from_payload(self._read_json())
                    combos = ctx.runner.start(cfg, blocking=False)
                    self._send_json(
                        {
                            "ok": True,
                            "total_combos": len(combos),
                            "restart_count": count_unique_profiles(combos),
                        }
                    )
                    return

                if path == "/api/scan/pause":
                    ctx.runner.pause()
                    self._send_json({"ok": True})
                    return

                if path == "/api/scan/resume":
                    ctx.runner.resume()
                    self._send_json({"ok": True})
                    return

                if path == "/api/scan/stop":
                    ctx.runner.stop()
                    self._send_json({"ok": True})
                    return

                if path == "/api/apply":
                    p = self._read_json()
                    res = ctx.runner.apply_and_connect(
                        location_target=str(p["location_target"]),
                        protocol=str(p["protocol"]),
                        port=int(p["port"]),
                        circumvent_censorship=bool(p["circumvent_censorship"]),
                        protocol_tweaks_method=int(p["protocol_tweaks_method"]),
                        amneziawg_preset=str(p.get("amneziawg_preset", "")),
                    )
                    self._send_json(
                        {
                            "status": res.status,
                            "connect_time_s": res.connect_time_s,
                            "latency_ms": res.latency_ms,
                            "vpn_ip": res.vpn_ip,
                            "check_details": res.check_details,
                            "error": res.error,
                        }
                    )
                    return

                self._send_json({"error": "Not found"}, status=404)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=400)

    return Handler


def find_free_port(preferred: int = 8765) -> int:
    for port in (preferred, *range(preferred + 1, preferred + 30), 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return s.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError("Could not bind a local port")


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Windscribe Local Combination Tester Web App")
    p.add_argument("--port", type=int, default=8765, help="Preferred localhost port (default: 8765)")
    p.add_argument("--cli-path", default=None, help="Path to windscribe-cli.exe")
    p.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")
    args = p.parse_args(argv)

    if not UI_HTML_PATH.is_file():
        print(f"ERROR: ui.html was not found at {UI_HTML_PATH}", file=sys.stderr)
        return 1

    port = find_free_port(args.port)
    ctx = AppContext(cli_path=args.cli_path)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(ctx))
    url = f"http://127.0.0.1:{port}"

    print("=" * 64)
    print(f"Windscribe Local Combination Tester running at: {url}")
    print("100% offline -- turn OFF v2rayN before clicking Start Scan.")
    print("Press Ctrl+C to stop.")
    print("=" * 64)

    def _shutdown(signum, frame):
        print("\nShutting down...")
        if ctx.runner.is_running:
            ctx.runner.stop()
            ctx.runner.wait(timeout=30)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
