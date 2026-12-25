"""Windscribe 2.26.9 Windows CLI controller, app lifecycle manager, and connectivity verifier.

Zero third-party dependencies (Python stdlib only).
"""

from __future__ import annotations

import os
import re
import shutil
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional

from engine_settings import (
    PROTOCOL_TWEAKS_NAMES,
    SettingsBackupManager,
    assert_safe_engine_settings_write,
    prepare_safe_engine_settings_update,
    read_registry_engine_settings,
    verify_encrypted_settings,
    write_registry_engine_settings,
)

DEFAULT_CLI_PATHS: tuple[str, ...] = (
    r"C:\Program Files\Windscribe\windscribe-cli.exe",
    r"C:\Program Files (x86)\Windscribe\windscribe-cli.exe",
)

WINDSCRIBE_CLI_NAMES: tuple[str, ...] = ("windscribe-cli.exe", "windscribe-cli")
WINDSCRIBE_NOT_INSTALLED_MSG = (
    "Windscribe Desktop is not installed, or windscribe-cli.exe could not be found. "
    "Install Windscribe for Windows from https://windscribe.com/download, open it, "
    "and log in, then start the tester again. If Windscribe is installed in a custom "
    "folder, pass --cli-path to windscribe-cli.exe."
)
AMNEZIAWG_EMPTY_MSG = (
    "No AmneziaWG presets are cached yet. Open the Windscribe app while you have "
    "internet access, wait until it finishes loading, then refresh this tester. "
    "Until then, Disabled and Auto protocol-tweak modes can still be tested."
)

ALL_PROTOCOLS: tuple[str, ...] = (
    "wireguard",
    "ikev2",
    "udp",
    "tcp",
    "stealth",
    "wstunnel",
)

DEFAULT_PRIMARY_PROBES: tuple[str, ...] = (
    "https://www.gstatic.com/generate_204",
    "https://1.1.1.1/cdn-cgi/trace",
)

DEFAULT_EXTRA_PROBES: tuple[str, ...] = (
    "https://x.com",
    "https://www.youtube.com",
    "https://api.telegram.org",
)


@dataclass
class WindscribeLocation:
    region: str
    city: str
    nickname: str
    is_pro: bool = False
    is_disabled: bool = False
    is_10gbps: bool = False
    connect_target: str = ""
    raw_line: str = ""

    @property
    def display_name(self) -> str:
        base = f"{self.region} - {self.city}"
        if self.nickname:
            base += f" - {self.nickname}"
        tags = []
        if self.is_10gbps:
            tags.append("10 Gbps")
        if self.is_pro:
            tags.append("Pro")
        if self.is_disabled:
            tags.append("Disabled")
        return f"{base} ({', '.join(tags)})" if tags else base

    def to_dict(self) -> dict:
        return {
            "region": self.region,
            "city": self.city,
            "nickname": self.nickname,
            "is_pro": self.is_pro,
            "is_disabled": self.is_disabled,
            "is_10gbps": self.is_10gbps,
            "connect_target": self.connect_target,
            "display_name": self.display_name,
        }


@dataclass
class WindscribeStatus:
    login: str = ""
    connection: str = ""
    protocol: str = ""
    ip: str = ""
    firewall: str = ""
    data_usage: str = ""
    internet: str = ""
    raw: str = ""

    @property
    def is_logged_in(self) -> bool:
        return self.login.lower().startswith("logged in")

    @property
    def is_connected(self) -> bool:
        return self.connection.lower().startswith("connected")

    @property
    def is_connecting(self) -> bool:
        return self.connection.lower().startswith("connecting")

    @property
    def is_disconnected(self) -> bool:
        return self.connection.lower().startswith("disconnected")

    @property
    def is_checking_connection(self) -> bool:
        return "(checking the connection)" in self.connection.lower()

    @property
    def has_network_interference(self) -> bool:
        return "(network interference detected)" in self.connection.lower()

    @property
    def has_error(self) -> bool:
        return self.connection.lower().startswith("error:")

    @property
    def vpn_ip(self) -> str:
        if "(vpn)" in self.ip.lower():
            return self.ip.split()[0].strip()
        return ""

    @property
    def firewall_is_on(self) -> bool:
        fw = self.firewall.lower()
        return fw == "on" or fw.startswith("always")

    def to_dict(self) -> dict:
        return {
            "login": self.login,
            "connection": self.connection,
            "protocol": self.protocol,
            "ip": self.ip,
            "vpn_ip": self.vpn_ip,
            "firewall": self.firewall,
            "data_usage": self.data_usage,
            "internet": self.internet,
            "is_logged_in": self.is_logged_in,
            "is_connected": self.is_connected,
        }


@dataclass
class ProbeOutcome:
    url: str
    ok: bool
    status_code: int = 0
    latency_ms: Optional[float] = None
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "ok": self.ok,
            "status_code": self.status_code,
            "latency_ms": round(self.latency_ms, 1) if self.latency_ms is not None else None,
            "error": self.error,
        }


@dataclass
class ConnectionTestResult:
    status: str  # WORKING, CONNECTED_NO_INTERNET, INTERFERENCE, TIMEOUT, FAILED
    connect_time_s: float = 0.0
    latency_ms: Optional[float] = None
    vpn_ip: str = ""
    check_details: str = ""
    error: str = ""
    probes: list[ProbeOutcome] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Output parsers (pure functions, easy to unit-test)
# ---------------------------------------------------------------------------

def parse_status_output(text: str) -> WindscribeStatus:
    st = WindscribeStatus(raw=text)
    for line in text.splitlines():
        if ":" not in line:
            continue
        label, val = line.split(":", 1)
        key = label.strip().lower()
        val = val.strip()
        if key == "login":
            st.login = val
        elif key == "connection":
            st.connection = val
        elif key == "protocol":
            st.protocol = val
        elif key == "ip":
            st.ip = val
        elif key == "firewall":
            st.firewall = val
        elif key == "data usage":
            st.data_usage = val
        elif key == "internet":
            st.internet = val
    return st


_FLAG_RE = re.compile(r"\s*\((Pro|Disabled|10 Gbps)\)\s*$", re.IGNORECASE)


def parse_locations_output(text: str) -> list[WindscribeLocation]:
    locations: list[WindscribeLocation] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or " - " not in line:
            continue
        is_pro = False
        is_disabled = False
        is_10gbps = False
        cleaned = line
        while True:
            m = _FLAG_RE.search(cleaned)
            if not m:
                break
            tag = m.group(1).lower()
            if tag == "pro":
                is_pro = True
            elif tag == "disabled":
                is_disabled = True
            elif tag == "10 gbps":
                is_10gbps = True
            cleaned = cleaned[: m.start()].rstrip()

        parts = [p.strip() for p in cleaned.split(" - ")]
        if len(parts) >= 3:
            region = parts[0]
            city = parts[1]
            nickname = " - ".join(parts[2:])
        elif len(parts) == 2:
            region, city, nickname = parts[0], parts[1], ""
        else:
            continue

        locations.append(
            WindscribeLocation(
                region=region,
                city=city,
                nickname=nickname,
                is_pro=is_pro,
                is_disabled=is_disabled,
                is_10gbps=is_10gbps,
                raw_line=line,
            )
        )

    # Choose connect_target: nickname if non-empty and unique, else city
    nick_counts: dict[str, int] = {}
    for loc in locations:
        if loc.nickname:
            k = loc.nickname.lower()
            nick_counts[k] = nick_counts.get(k, 0) + 1

    for loc in locations:
        if loc.nickname and nick_counts.get(loc.nickname.lower(), 0) == 1:
            loc.connect_target = loc.nickname
        elif loc.nickname:
            loc.connect_target = loc.nickname
        else:
            loc.connect_target = loc.city

    return locations


def parse_ports_output(text: str) -> list[int]:
    ports: list[int] = []
    seen: set[int] = set()
    for tok in re.findall(r"\b\d+\b", text):
        p = int(tok)
        if 1 <= p <= 65535 and p not in seen:
            seen.add(p)
            ports.append(p)
    return ports


def parse_amneziawg_output(text: str) -> list[str]:
    """Parse 'windscribe-cli amneziawg' output (stops before instructional footer)."""
    presets: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            if presets:
                break
            continue
        lower = line.lower()
        if (
            lower.startswith("no amneziawg")
            or lower.startswith("to use a preset")
            or lower.startswith("set protocol tweaks")
            or lower.startswith("with protocoltweaksmethod")
            or lower.startswith("and with protocoltweaksmethod")
        ):
            break
        presets.append(line)
    return presets


# ---------------------------------------------------------------------------
# Real HTTPS connectivity verification
# ---------------------------------------------------------------------------

def probe_url(url: str, timeout_s: float = 6.0) -> ProbeOutcome:
    """Perform a single HTTPS/HTTP GET request and measure round-trip latency."""
    start = time.perf_counter()
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "WindscribeTester/1.0",
            "Cache-Control": "no-cache",
            "Connection": "close",
        },
        method="GET",
    )
    ctx = ssl.create_default_context()
    # Bypass system/v2ray proxy env vars so traffic goes directly over the VPN tunnel
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
    )
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            code = getattr(resp, "status", 200)
            resp.read(256)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            ok = 200 <= code < 400
            return ProbeOutcome(url=url, ok=ok, status_code=code, latency_ms=elapsed_ms)
    except urllib.error.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        # 3xx/4xx from target server still proves end-to-end TLS + DNS reachability for sites like x.com
        ok = 200 <= exc.code < 500
        return ProbeOutcome(
            url=url,
            ok=ok,
            status_code=exc.code,
            latency_ms=elapsed_ms,
            error="" if ok else f"HTTP {exc.code}",
        )
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return ProbeOutcome(
            url=url,
            ok=False,
            status_code=0,
            latency_ms=elapsed_ms,
            error=str(exc)[:140],
        )


def verify_connectivity(
    primary_urls: Optional[list[str]] = None,
    extra_urls: Optional[list[str]] = None,
    probe_timeout_s: float = 6.0,
) -> tuple[bool, Optional[float], list[ProbeOutcome], str]:
    """Run primary probes and (if primary succeeds) optional extra probes."""
    prim = list(primary_urls) if primary_urls else list(DEFAULT_PRIMARY_PROBES)
    extras = [u.strip() for u in (extra_urls or []) if u and u.strip()]

    outcomes: list[ProbeOutcome] = []
    primary_latencies: list[float] = []
    for url in prim:
        res = probe_url(url, timeout_s=probe_timeout_s)
        outcomes.append(res)
        if res.ok and res.latency_ms is not None:
            primary_latencies.append(res.latency_ms)

    primary_ok = len(primary_latencies) > 0
    if primary_ok and extras:
        for url in extras:
            outcomes.append(probe_url(url, timeout_s=probe_timeout_s))

    latency_ms = min(primary_latencies) if primary_latencies else None
    detail_parts = []
    for o in outcomes:
        host = o.url.split("://", 1)[-1].split("/", 1)[0]
        if o.ok:
            ms_str = f"{o.latency_ms:.0f}ms" if o.latency_ms is not None else "ok"
            detail_parts.append(f"{host}:OK({o.status_code},{ms_str})")
        else:
            detail_parts.append(f"{host}:FAIL({o.error or o.status_code})")
    return primary_ok, latency_ms, outcomes, " | ".join(detail_parts)


# ---------------------------------------------------------------------------
# Install-path discovery
# ---------------------------------------------------------------------------

def _cli_in_dir(directory: str) -> Optional[str]:
    if not directory:
        return None
    candidate = Path(directory) / "windscribe-cli.exe"
    if candidate.is_file():
        return str(candidate)
    return None


def _windows_registry_windscribe_dirs() -> list[str]:
    """Collect likely Windscribe install directories from HKLM/HKCU."""
    if sys.platform != "win32":
        return []
    try:
        import winreg
    except ImportError:
        return []

    dirs: list[str] = []

    def _add(value: object) -> None:
        if not isinstance(value, str):
            return
        text = value.strip().strip('"')
        if not text:
            return
        path = Path(text)
        if path.suffix.lower() == ".exe":
            path = path.parent
        dirs.append(str(path))

    app_path_keys = (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Windscribe.exe"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\windscribe-cli.exe"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Windscribe.exe"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\windscribe-cli.exe"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\Windscribe.exe"),
    )
    for hive, subkey in app_path_keys:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                try:
                    _add(winreg.QueryValueEx(key, "")[0])
                except OSError:
                    pass
                try:
                    _add(winreg.QueryValueEx(key, "Path")[0])
                except OSError:
                    pass
        except OSError:
            continue

    uninstall_roots = (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    )
    for hive, root in uninstall_roots:
        try:
            with winreg.OpenKey(hive, root) as uninstall:
                index = 0
                while True:
                    try:
                        name = winreg.EnumKey(uninstall, index)
                    except OSError:
                        break
                    index += 1
                    try:
                        with winreg.OpenKey(uninstall, name) as item:
                            try:
                                display = str(winreg.QueryValueEx(item, "DisplayName")[0])
                            except OSError:
                                continue
                            if "windscribe" not in display.lower():
                                continue
                            for value_name in ("InstallLocation", "DisplayIcon", "InstallSource"):
                                try:
                                    _add(winreg.QueryValueEx(item, value_name)[0])
                                except OSError:
                                    continue
                    except OSError:
                        continue
        except OSError:
            continue

    # Preserve order while dropping duplicates
    seen: set[str] = set()
    unique: list[str] = []
    for d in dirs:
        key = d.lower()
        if key not in seen:
            seen.add(key)
            unique.append(d)
    return unique


def discover_windscribe_cli(
    explicit: Optional[str] = None,
    *,
    exists: Callable[[str], bool] = os.path.isfile,
    which: Callable[[str], Optional[str]] = shutil.which,
    default_paths: Iterable[str] = DEFAULT_CLI_PATHS,
    registry_dirs: Optional[Callable[[], list[str]]] = None,
) -> Optional[str]:
    """Find windscribe-cli.exe from an explicit path, defaults, PATH, or Registry."""
    if explicit:
        return explicit if exists(explicit) else None

    for cand in default_paths:
        if exists(cand):
            return cand

    for name in WINDSCRIBE_CLI_NAMES:
        found = which(name)
        if found and exists(found):
            return found

    lookup_dirs = registry_dirs if registry_dirs is not None else _windows_registry_windscribe_dirs
    for directory in lookup_dirs():
        cli = str(Path(directory) / "windscribe-cli.exe")
        if exists(cli):
            return cli
        nested = _cli_in_dir(directory)
        if nested and exists(nested):
            return nested
    return None


# ---------------------------------------------------------------------------
# Windscribe Controller
# ---------------------------------------------------------------------------

class WindscribeController:
    """Thread-safe controller for Windscribe CLI, GUI process lifecycle, and Registry settings."""

    def __init__(
        self,
        cli_path: Optional[str] = None,
        backup_dir: Path | str = "backups",
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> None:
        resolved = discover_windscribe_cli(cli_path)
        self.cli_path = resolved or (cli_path or DEFAULT_CLI_PATHS[0])
        self.cli_available = bool(resolved) and os.path.isfile(self.cli_path)
        self.gui_path = str(Path(self.cli_path).parent / "Windscribe.exe")
        self.backup_mgr = SettingsBackupManager(backup_dir)
        self._cli_lock = threading.Lock()
        self._log_cb = log_cb

    def _log(self, msg: str) -> None:
        if self._log_cb:
            self._log_cb(msg)

    def require_cli(self) -> None:
        if not self.cli_available or not os.path.isfile(self.cli_path):
            raise RuntimeError(WINDSCRIBE_NOT_INSTALLED_MSG)

    @staticmethod
    def _resolve_cli_path(cli_path: Optional[str]) -> str:
        found = discover_windscribe_cli(cli_path)
        return found or (cli_path or DEFAULT_CLI_PATHS[0])

    def _run_cli(self, args: list[str], timeout_s: float = 15.0) -> tuple[int, str, str]:
        with self._cli_lock:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            try:
                proc = subprocess.run(
                    [self.cli_path, *args],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_s,
                    creationflags=creationflags,
                )
                return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
            except subprocess.TimeoutExpired:
                return 124, "", f"CLI command timed out after {timeout_s}s: {' '.join(args)}"
            except FileNotFoundError:
                return 127, "", WINDSCRIBE_NOT_INSTALLED_MSG

    def get_status(self, timeout_s: float = 10.0) -> WindscribeStatus:
        if not self.cli_available or not os.path.isfile(self.cli_path):
            return WindscribeStatus(raw=WINDSCRIBE_NOT_INSTALLED_MSG)
        rc, out, err = self._run_cli(["status"], timeout_s=timeout_s)
        if rc != 0 and not out:
            return WindscribeStatus(raw=err or f"exit {rc}")
        return parse_status_output(out)

    def get_locations(self) -> list[WindscribeLocation]:
        self.require_cli()
        rc, out, err = self._run_cli(["locations"], timeout_s=15.0)
        if rc != 0:
            raise RuntimeError(f"windscribe-cli locations failed (rc={rc}): {err or out}")
        return parse_locations_output(out)

    def get_ports(self, protocol: str) -> list[int]:
        self.require_cli()
        rc, out, err = self._run_cli(["ports", protocol], timeout_s=10.0)
        if rc != 0:
            raise RuntimeError(f"windscribe-cli ports {protocol} failed (rc={rc}): {err or out}")
        return parse_ports_output(out)

    def get_all_ports(self) -> dict[str, list[int]]:
        result: dict[str, list[int]] = {}
        for proto in ALL_PROTOCOLS:
            try:
                result[proto] = self.get_ports(proto)
            except Exception as exc:
                self._log(f"Warning: could not fetch ports for {proto}: {exc}")
                result[proto] = []
        return result

    def get_amneziawg_presets(self) -> list[str]:
        self.require_cli()
        rc, out, err = self._run_cli(["amneziawg"], timeout_s=10.0)
        if rc != 0:
            self._log(f"Note: windscribe-cli amneziawg returned rc={rc}: {err or out}")
            self._log(AMNEZIAWG_EMPTY_MSG)
            return []
        presets = parse_amneziawg_output(out)
        if not presets:
            self._log(AMNEZIAWG_EMPTY_MSG)
        return presets

    def disconnect(self, timeout_s: float = 15.0) -> bool:
        rc, _, _ = self._run_cli(["disconnect"], timeout_s=timeout_s)
        if rc != 0:
            # Try non-blocking disconnect and brief poll
            self._run_cli(["disconnect", "-n"], timeout_s=5.0)
            deadline = time.monotonic() + 6.0
            while time.monotonic() < deadline:
                st = self.get_status(timeout_s=5.0)
                if st.is_disconnected:
                    return True
                time.sleep(0.5)
            return False
        return True

    def set_firewall(self, on: bool) -> tuple[bool, str]:
        arg = "on" if on else "off"
        rc, out, err = self._run_cli(["firewall", arg], timeout_s=10.0)
        return rc == 0, out or err

    # -----------------------------------------------------------------------
    # Windscribe.exe process lifecycle & Registry switching
    # -----------------------------------------------------------------------

    def _is_gui_running(self) -> bool:
        if sys.platform != "win32":
            return False
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq Windscribe.exe", "/NH"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=8,
            creationflags=creationflags,
        )
        return "windscribe.exe" in proc.stdout.lower()

    def quit_windscribe(self, wait_timeout_s: float = 12.0) -> None:
        """Disconnect VPN, quit Windscribe.exe, and wait until the process fully exits."""
        self.disconnect(timeout_s=10.0)
        if not self._is_gui_running():
            return

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        # Try graceful close first
        subprocess.run(
            ["taskkill", "/IM", "Windscribe.exe"],
            capture_output=True,
            timeout=6,
            creationflags=creationflags,
        )
        deadline = time.monotonic() + 3.5
        while time.monotonic() < deadline:
            if not self._is_gui_running():
                time.sleep(0.4)
                return
            time.sleep(0.3)

        # Force kill if tray app stayed resident
        subprocess.run(
            ["taskkill", "/IM", "Windscribe.exe", "/F"],
            capture_output=True,
            timeout=6,
            creationflags=creationflags,
        )
        deadline = time.monotonic() + wait_timeout_s
        while time.monotonic() < deadline:
            if not self._is_gui_running():
                time.sleep(0.5)
                return
            time.sleep(0.3)
        raise RuntimeError("Windscribe.exe did not exit in time")

    def launch_windscribe(self, ready_timeout_s: float = 40.0) -> WindscribeStatus:
        """Launch Windscribe.exe detached and wait until IPC responds and user is logged in."""
        self.require_cli()
        if not os.path.exists(self.gui_path):
            raise FileNotFoundError(
                f"Windscribe.exe was not found next to windscribe-cli.exe ({self.gui_path}). "
                "Reinstall Windscribe Desktop, or pass --cli-path to the correct folder."
            )

        creationflags = (
            getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
        subprocess.Popen(
            [self.gui_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            close_fds=True,
            creationflags=creationflags,
        )

        deadline = time.monotonic() + ready_timeout_s
        last_status = WindscribeStatus()
        while time.monotonic() < deadline:
            time.sleep(1.0)
            st = self.get_status(timeout_s=6.0)
            last_status = st
            if st.is_logged_in:
                # Brief settle time so engine finishes loading cached presets/locations
                time.sleep(0.8)
                return st
        if last_status.raw and not last_status.is_logged_in:
            raise RuntimeError(
                "Windscribe started but is not logged in. Open Windscribe, sign in to your "
                f"account, then try again. Last status: {last_status.raw}"
            )
        raise RuntimeError(
            f"Windscribe did not become ready within {ready_timeout_s}s (last status: {last_status.raw!r})"
        )

    def preflight_settings(self) -> dict:
        """Read-only check that current Registry settings match the known layout."""
        raw = read_registry_engine_settings()
        return verify_encrypted_settings(raw)

    def ensure_backup(self) -> Path:
        raw = read_registry_engine_settings()
        # Abort before any later write if this Windscribe build uses an unexpected layout.
        verify_encrypted_settings(raw)
        return self.backup_mgr.create_backup(raw)

    def apply_anti_censorship_profile(
        self,
        *,
        circumvent_censorship: bool,
        protocol_tweaks_method: int,
        amneziawg_preset: str,
    ) -> dict:
        """Quit Windscribe, update Registry engineSettings safely, and relaunch Windscribe."""
        self.require_cli()
        self.ensure_backup()
        method_name = PROTOCOL_TWEAKS_NAMES.get(protocol_tweaks_method, str(protocol_tweaks_method))
        self._log(
            f"Applying profile: Circumvent={circumvent_censorship}, "
            f"Tweaks={method_name}, Preset={amneziawg_preset or '(none)'} — restarting Windscribe..."
        )

        current_enc = read_registry_engine_settings()
        new_enc, summary = prepare_safe_engine_settings_update(
            current_enc,
            circumvent_censorship=circumvent_censorship,
            protocol_tweaks_method=protocol_tweaks_method,
            amneziawg_preset=amneziawg_preset,
        )
        # Safety checks passed in memory; only now quit the GUI and write Registry.
        self.quit_windscribe()
        write_registry_engine_settings(new_enc)

        self.launch_windscribe()
        self._log("Windscribe restarted and ready.")
        return summary

    def restore_original_settings(self, *, restore_firewall_on: Optional[bool] = None) -> bool:
        """Restore the crash-safe original engineSettings backup and restart Windscribe."""
        self.require_cli()
        orig = self.backup_mgr.get_active_original()
        if not orig:
            backups = self.backup_mgr.list_backups()
            if not backups:
                self._log("No backup found to restore.")
                return False
            orig = backups[0].read_text(encoding="utf-8").strip()

        self._log("Restoring original Windscribe engineSettings...")
        assert_safe_engine_settings_write(orig)
        self.quit_windscribe()
        write_registry_engine_settings(orig)
        self.launch_windscribe()
        self.backup_mgr.clear_active_original()
        if restore_firewall_on is not None:
            self.set_firewall(restore_firewall_on)
        self._log("Original Windscribe settings restored.")
        return True

    # -----------------------------------------------------------------------
    # Single combination connection test
    # -----------------------------------------------------------------------

    def test_connection(
        self,
        *,
        location_target: str,
        protocol: str,
        port: int,
        connect_timeout_s: float = 18.0,
        primary_urls: Optional[list[str]] = None,
        extra_urls: Optional[list[str]] = None,
        probe_timeout_s: float = 6.0,
        stop_event: Optional[threading.Event] = None,
        keep_connected: bool = False,
    ) -> ConnectionTestResult:
        """Connect to location_target via protocol:port, poll status, and verify HTTPS reachability."""
        proto_port = f"{protocol}:{port}"
        start = time.monotonic()

        rc, out, err = self._run_cli(["connect", "-n", location_target, proto_port], timeout_s=10.0)
        if rc != 0:
            return ConnectionTestResult(
                status="FAILED",
                connect_time_s=round(time.monotonic() - start, 2),
                error=(err or out or f"connect -n exited {rc}")[:200],
            )

        deadline = start + connect_timeout_s
        saw_connecting = False
        final_status = WindscribeStatus()

        while time.monotonic() < deadline:
            if stop_event and stop_event.is_set():
                if not keep_connected:
                    self.disconnect(timeout_s=8.0)
                return ConnectionTestResult(
                    status="FAILED",
                    connect_time_s=round(time.monotonic() - start, 2),
                    error="Cancelled by user",
                )

            time.sleep(0.8)
            st = self.get_status(timeout_s=6.0)
            final_status = st

            if st.is_connecting:
                saw_connecting = True
                continue

            if st.has_error:
                return ConnectionTestResult(
                    status="FAILED",
                    connect_time_s=round(time.monotonic() - start, 2),
                    error=st.connection,
                )

            if st.is_disconnected and saw_connecting:
                return ConnectionTestResult(
                    status="FAILED",
                    connect_time_s=round(time.monotonic() - start, 2),
                    error="Disconnected during handshake",
                )

            if st.is_connected:
                if st.is_checking_connection:
                    # Wait for Windscribe's tunnel test to settle (within overall timeout)
                    continue

                connect_elapsed = round(time.monotonic() - start, 2)
                vpn_ip = st.vpn_ip

                # Run real HTTPS connectivity verification even if Windscribe flagged interference,
                # so we distinguish true blocking from Windscribe's checkip endpoint being throttled.
                ok, latency_ms, probes, details = verify_connectivity(
                    primary_urls=primary_urls,
                    extra_urls=extra_urls,
                    probe_timeout_s=probe_timeout_s,
                )

                if not keep_connected:
                    self.disconnect(timeout_s=10.0)

                if ok:
                    if st.has_network_interference:
                        details = f"[ws_interference_but_https_ok] {details}"
                    return ConnectionTestResult(
                        status="WORKING",
                        connect_time_s=connect_elapsed,
                        latency_ms=round(latency_ms, 1) if latency_ms is not None else None,
                        vpn_ip=vpn_ip,
                        check_details=details,
                        probes=probes,
                    )

                if st.has_network_interference:
                    return ConnectionTestResult(
                        status="INTERFERENCE",
                        connect_time_s=connect_elapsed,
                        vpn_ip=vpn_ip,
                        check_details=details,
                        error="Network interference detected",
                        probes=probes,
                    )

                return ConnectionTestResult(
                    status="CONNECTED_NO_INTERNET",
                    connect_time_s=connect_elapsed,
                    vpn_ip=vpn_ip,
                    check_details=details,
                    error="Connected to VPN but HTTPS probes failed",
                    probes=probes,
                )

        # Timeout reached
        if not keep_connected:
            self.disconnect(timeout_s=10.0)
        return ConnectionTestResult(
            status="TIMEOUT",
            connect_time_s=round(time.monotonic() - start, 2),
            error=f"Timed out after {connect_timeout_s:.0f}s (last: {final_status.connection or 'unknown'})",
        )
