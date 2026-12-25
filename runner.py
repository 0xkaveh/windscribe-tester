"""Smart combination generator and local test runner for Windscribe 2.26.9.

Groups combinations by (circumvent_censorship, protocol_tweaks_method, amneziawg_preset)
so Windscribe only restarts ONCE per anti-censorship profile, deduplicates IKEv2 across
AmneziaWG presets, persists results incrementally to JSONL + CSV, and always restores
the user's original Registry settings on finish/stop/Ctrl+C.
"""

from __future__ import annotations

import csv
import datetime
import json
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from engine_settings import (
    PROTOCOL_TWEAKS_AUTO,
    PROTOCOL_TWEAKS_DISABLED,
    PROTOCOL_TWEAKS_ENABLED,
    PROTOCOL_TWEAKS_NAMES,
)
from paths import results_dir as default_results_dir
from windscribe_ctrl import (
    ALL_PROTOCOLS,
    AMNEZIAWG_EMPTY_MSG,
    DEFAULT_PRIMARY_PROBES,
    WINDSCRIBE_NOT_INSTALLED_MSG,
    ConnectionTestResult,
    WindscribeController,
)

IRAN_QUICK_PROTOCOLS: tuple[str, ...] = ("wireguard", "stealth", "wstunnel", "tcp", "udp")
IRAN_QUICK_PORTS: tuple[int, ...] = (443, 80, 53, 587, 8443, 8080, 123)

CSV_COLUMNS: tuple[str, ...] = (
    "timestamp",
    "status",
    "location_target",
    "location_label",
    "protocol",
    "port",
    "circumvent_censorship",
    "protocol_tweaks_method",
    "amneziawg_preset",
    "connect_time_s",
    "latency_ms",
    "vpn_ip",
    "check_details",
    "error",
)


@dataclass(frozen=True)
class AntiCensorshipProfile:
    circumvent_censorship: bool
    protocol_tweaks_method: int  # 0=Auto, 1=Enabled, 2=Disabled
    amneziawg_preset: str = ""

    @property
    def tweaks_name(self) -> str:
        return PROTOCOL_TWEAKS_NAMES.get(self.protocol_tweaks_method, str(self.protocol_tweaks_method))

    @property
    def label(self) -> str:
        cc = "CC:On" if self.circumvent_censorship else "CC:Off"
        if self.protocol_tweaks_method == PROTOCOL_TWEAKS_ENABLED:
            return f"{cc} | Tweaks:Enabled ({self.amneziawg_preset})"
        return f"{cc} | Tweaks:{self.tweaks_name}"


@dataclass(frozen=True)
class TestCombo:
    location_target: str
    location_label: str
    protocol: str
    port: int
    profile: AntiCensorshipProfile

    def to_dict(self) -> dict[str, Any]:
        return {
            "location_target": self.location_target,
            "location_label": self.location_label,
            "protocol": self.protocol,
            "port": self.port,
            "circumvent_censorship": self.profile.circumvent_censorship,
            "protocol_tweaks_method": self.profile.protocol_tweaks_method,
            "protocol_tweaks_name": self.profile.tweaks_name,
            "amneziawg_preset": self.profile.amneziawg_preset,
            "profile_label": self.profile.label,
        }


@dataclass
class TestRecord:
    timestamp: str
    status: str
    location_target: str
    location_label: str
    protocol: str
    port: int
    circumvent_censorship: bool
    protocol_tweaks_method: int
    protocol_tweaks_name: str
    amneziawg_preset: str
    connect_time_s: float
    latency_ms: Optional[float]
    vpn_ip: str
    check_details: str
    error: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_csv_row(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "status": self.status,
            "location_target": self.location_target,
            "location_label": self.location_label,
            "protocol": self.protocol,
            "port": self.port,
            "circumvent_censorship": self.circumvent_censorship,
            "protocol_tweaks_method": self.protocol_tweaks_name,
            "amneziawg_preset": self.amneziawg_preset,
            "connect_time_s": self.connect_time_s,
            "latency_ms": "" if self.latency_ms is None else self.latency_ms,
            "vpn_ip": self.vpn_ip,
            "check_details": self.check_details,
            "error": self.error,
        }


@dataclass
class ScanConfig:
    locations: list[tuple[str, str]]  # list of (connect_target, display_label)
    protocol_ports: dict[str, list[int]]
    profiles: list[AntiCensorshipProfile]
    connect_timeout_s: float = 18.0
    probe_timeout_s: float = 6.0
    primary_urls: list[str] = field(default_factory=lambda: list(DEFAULT_PRIMARY_PROBES))
    extra_urls: list[str] = field(default_factory=list)
    restore_on_finish: bool = True


def select_iran_presets(available_presets: list[str]) -> list[str]:
    """Select Iran-specific AmneziaWG presets dynamically from the live preset list."""
    selected: list[str] = []
    for p in available_presets:
        low = p.lower()
        if "iran" in low or low.startswith(("h -", "i -", "j -")):
            if p not in selected:
                selected.append(p)
    if not selected and available_presets:
        selected = available_presets[:3]
    return selected


def build_profiles(
    *,
    circumvent_values: list[bool],
    include_disabled: bool,
    include_auto: bool,
    enabled_presets: list[str],
) -> list[AntiCensorshipProfile]:
    profiles: list[AntiCensorshipProfile] = []
    seen: set[AntiCensorshipProfile] = set()
    for cc in circumvent_values:
        if include_disabled:
            p = AntiCensorshipProfile(cc, PROTOCOL_TWEAKS_DISABLED, "")
            if p not in seen:
                seen.add(p)
                profiles.append(p)
        if include_auto:
            p = AntiCensorshipProfile(cc, PROTOCOL_TWEAKS_AUTO, "")
            if p not in seen:
                seen.add(p)
                profiles.append(p)
        for preset in enabled_presets:
            p = AntiCensorshipProfile(cc, PROTOCOL_TWEAKS_ENABLED, preset)
            if p not in seen:
                seen.add(p)
                profiles.append(p)
    return profiles


def build_preset_scan_config(
    preset_name: str,
    *,
    locations: list[tuple[str, str]],
    all_ports: dict[str, list[int]],
    available_presets: list[str],
    toggle_circumvent: bool = False,
    connect_timeout_s: float = 18.0,
    extra_urls: Optional[list[str]] = None,
) -> ScanConfig:
    """Build a ScanConfig for 'quick' (Iran Quick Scan) or 'full' (Full Exhaustive Scan)."""
    preset_key = preset_name.lower().strip()
    cc_vals = [False, True] if toggle_circumvent else [False]

    if preset_key == "quick":
        proto_ports: dict[str, list[int]] = {}
        for proto in IRAN_QUICK_PROTOCOLS:
            avail = all_ports.get(proto, [])
            chosen = [p for p in IRAN_QUICK_PORTS if p in avail]
            if not chosen and avail:
                chosen = [avail[0]]
            if chosen:
                proto_ports[proto] = chosen
        iran_presets = select_iran_presets(available_presets)
        profiles = build_profiles(
            circumvent_values=cc_vals,
            include_disabled=True,
            include_auto=True,
            enabled_presets=iran_presets,
        )
    elif preset_key == "full":
        proto_ports = {
            proto: list(all_ports.get(proto, []))
            for proto in ALL_PROTOCOLS
            if all_ports.get(proto)
        }
        profiles = build_profiles(
            circumvent_values=cc_vals,
            include_disabled=True,
            include_auto=True,
            enabled_presets=list(available_presets),
        )
    else:
        raise ValueError(f"Unknown scan preset: {preset_name!r} (expected 'quick' or 'full')")

    return ScanConfig(
        locations=locations,
        protocol_ports=proto_ports,
        profiles=profiles,
        connect_timeout_s=connect_timeout_s,
        extra_urls=list(extra_urls or []),
    )


def generate_combinations(config: ScanConfig) -> list[TestCombo]:
    """Generate ordered TestCombo list grouped by AntiCensorshipProfile first.

    IKEv2 ignores protocolTweaksMethod and amneziawgPreset, so each (location, port,
    circumvent_censorship) tuple for IKEv2 is only scheduled once (preferring the
    Disabled profile for that circumvent value, or the first profile with that value).
    """
    if not config.profiles or not config.locations:
        return []

    # Pick which profile carries IKEv2 for each circumvent_censorship value
    ikev2_carrier_by_cc: dict[bool, AntiCensorshipProfile] = {}
    for prof in config.profiles:
        if prof.circumvent_censorship not in ikev2_carrier_by_cc:
            ikev2_carrier_by_cc[prof.circumvent_censorship] = prof
        elif prof.protocol_tweaks_method == PROTOCOL_TWEAKS_DISABLED:
            if ikev2_carrier_by_cc[prof.circumvent_censorship].protocol_tweaks_method != PROTOCOL_TWEAKS_DISABLED:
                ikev2_carrier_by_cc[prof.circumvent_censorship] = prof

    combos: list[TestCombo] = []
    for prof in config.profiles:
        for loc_target, loc_label in config.locations:
            for proto, ports in config.protocol_ports.items():
                if not ports:
                    continue
                if proto == "ikev2" and ikev2_carrier_by_cc.get(prof.circumvent_censorship) != prof:
                    continue
                for port in ports:
                    combos.append(
                        TestCombo(
                            location_target=loc_target,
                            location_label=loc_label,
                            protocol=proto,
                            port=int(port),
                            profile=prof,
                        )
                    )
    return combos


def count_unique_profiles(combos: list[TestCombo]) -> int:
    seen: list[AntiCensorshipProfile] = []
    for c in combos:
        if not seen or seen[-1] != c.profile:
            seen.append(c.profile)
    return len(seen)


class ScanRunner:
    """Background-capable local scan runner with incremental JSONL+CSV output and auto-restore."""

    def __init__(
        self,
        ctrl: WindscribeController,
        results_dir: Path | str | None = None,
        on_log: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.ctrl = ctrl
        self.results_dir = Path(results_dir) if results_dir is not None else default_results_dir()
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self._external_log = on_log

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._pause_event = threading.Event()
        self._pause_event.set()  # set = not paused
        self._thread: Optional[threading.Thread] = None

        self._state: str = "idle"
        self._error: str = ""
        self._total: int = 0
        self._completed: int = 0
        self._restart_total: int = 0
        self._restart_done: int = 0
        self._current_combo: Optional[dict[str, Any]] = None
        self._started_at: Optional[float] = None
        self._finished_at: Optional[float] = None
        self._results: list[TestRecord] = []
        self._logs: deque[str] = deque(maxlen=400)
        self._jsonl_path: Optional[Path] = None
        self._csv_path: Optional[Path] = None

    def log(self, msg: str) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        with self._lock:
            self._logs.append(line)
        if self._external_log:
            self._external_log(line)

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._state in ("running", "paused", "stopping")

    def start(self, config: ScanConfig, *, blocking: bool = False) -> list[TestCombo]:
        combos = generate_combinations(config)
        if not combos:
            raise ValueError("No combinations to test (check locations, protocols, ports, and profiles)")

        with self._lock:
            if self._state in ("running", "paused", "stopping"):
                raise RuntimeError("A scan is already in progress")
            self._stop_event.clear()
            self._pause_event.set()
            self._state = "running"
            self._error = ""
            self._total = len(combos)
            self._completed = 0
            self._restart_total = count_unique_profiles(combos)
            self._restart_done = 0
            self._current_combo = None
            self._started_at = time.monotonic()
            self._finished_at = None
            self._results = []

            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            self._jsonl_path = self.results_dir / f"run_{ts}.jsonl"
            self._csv_path = self.results_dir / f"run_{ts}.csv"

        if blocking:
            self._run_loop(config, combos)
        else:
            self._thread = threading.Thread(
                target=self._run_loop,
                args=(config, combos),
                name="windscribe-scan-runner",
                daemon=True,
            )
            self._thread.start()
        return combos

    def pause(self) -> None:
        with self._lock:
            if self._state == "running":
                self._pause_event.clear()
                self._state = "paused"
                self.log("Scan paused.")

    def resume(self) -> None:
        with self._lock:
            if self._state == "paused":
                self._pause_event.set()
                self._state = "running"
                self.log("Scan resumed.")

    def stop(self) -> None:
        with self._lock:
            if self._state in ("running", "paused"):
                self._state = "stopping"
                self._stop_event.set()
                self._pause_event.set()
                self.log("Stop requested — finishing current step and restoring settings...")

    def wait(self, timeout: Optional[float] = None) -> None:
        t = self._thread
        if t and t.is_alive():
            t.join(timeout=timeout)

    def _append_result(self, rec: TestRecord) -> None:
        with self._lock:
            self._results.append(rec)
            self._completed += 1
            jsonl_p = self._jsonl_path
            csv_p = self._csv_path

        if jsonl_p is not None:
            with jsonl_p.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec.to_dict(), ensure_ascii=False) + "\n")
                f.flush()

        if csv_p is not None:
            write_header = not csv_p.exists() or csv_p.stat().st_size == 0
            with csv_p.open("a", encoding="utf-8", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=list(CSV_COLUMNS))
                if write_header:
                    writer.writeheader()
                writer.writerow(rec.to_csv_row())
                f.flush()

    def _run_loop(self, config: ScanConfig, combos: list[TestCombo]) -> None:
        original_fw_on: Optional[bool] = None
        applied_any_profile = False
        active_profile: Optional[AntiCensorshipProfile] = None

        try:
            self.log(
                f"Starting scan: {len(combos)} combinations across "
                f"{self._restart_total} anti-censorship profile(s)."
            )
            require_cli = getattr(self.ctrl, "require_cli", None)
            if callable(require_cli):
                require_cli()

            st0 = self.ctrl.get_status()
            original_fw_on = st0.firewall_is_on
            if not st0.is_logged_in:
                raise RuntimeError(
                    "Windscribe is not logged in. Open Windscribe, sign in, then start the scan again. "
                    f"(status: {st0.login or st0.raw})"
                )

            preflight = getattr(self.ctrl, "preflight_settings", None)
            if callable(preflight):
                preflight()

            if any(p.protocol_tweaks_method == PROTOCOL_TWEAKS_ENABLED for p in config.profiles):
                if not any(p.amneziawg_preset for p in config.profiles):
                    self.log(f"WARNING: {AMNEZIAWG_EMPTY_MSG}")

            backup_path = self.ctrl.ensure_backup()
            self.log(f"Backed up original engineSettings to {backup_path.name}")

            if st0.is_connected:
                self.ctrl.disconnect()

            for idx, combo in enumerate(combos, start=1):
                # Wait while paused
                while not self._pause_event.is_set() and not self._stop_event.is_set():
                    time.sleep(0.25)
                if self._stop_event.is_set():
                    break

                # Switch anti-censorship profile only when it changes
                if combo.profile != active_profile:
                    with self._lock:
                        self._current_combo = {**combo.to_dict(), "phase": "restarting_windscribe"}
                    self.ctrl.apply_anti_censorship_profile(
                        circumvent_censorship=combo.profile.circumvent_censorship,
                        protocol_tweaks_method=combo.profile.protocol_tweaks_method,
                        amneziawg_preset=combo.profile.amneziawg_preset,
                    )
                    active_profile = combo.profile
                    applied_any_profile = True
                    with self._lock:
                        self._restart_done += 1

                if self._stop_event.is_set():
                    break

                with self._lock:
                    self._current_combo = {**combo.to_dict(), "phase": "testing"}

                self.log(
                    f"[{idx}/{len(combos)}] Testing {combo.location_target} "
                    f"{combo.protocol}:{combo.port} ({combo.profile.label})"
                )

                res: ConnectionTestResult = self.ctrl.test_connection(
                    location_target=combo.location_target,
                    protocol=combo.protocol,
                    port=combo.port,
                    connect_timeout_s=config.connect_timeout_s,
                    primary_urls=config.primary_urls,
                    extra_urls=config.extra_urls,
                    probe_timeout_s=config.probe_timeout_s,
                    stop_event=self._stop_event,
                    keep_connected=False,
                )

                rec = TestRecord(
                    timestamp=datetime.datetime.now().isoformat(timespec="seconds"),
                    status=res.status,
                    location_target=combo.location_target,
                    location_label=combo.location_label,
                    protocol=combo.protocol,
                    port=combo.port,
                    circumvent_censorship=combo.profile.circumvent_censorship,
                    protocol_tweaks_method=combo.profile.protocol_tweaks_method,
                    protocol_tweaks_name=combo.profile.tweaks_name,
                    amneziawg_preset=combo.profile.amneziawg_preset,
                    connect_time_s=res.connect_time_s,
                    latency_ms=res.latency_ms,
                    vpn_ip=res.vpn_ip,
                    check_details=res.check_details,
                    error=res.error,
                )
                self._append_result(rec)

                lat_str = f"{rec.latency_ms:.0f}ms" if rec.latency_ms is not None else "-"
                self.log(
                    f"  -> {rec.status} (connect={rec.connect_time_s}s, latency={lat_str}"
                    + (f", ip={rec.vpn_ip}" if rec.vpn_ip else "")
                    + (f", err={rec.error}" if rec.error else "")
                    + ")"
                )

        except Exception as exc:
            with self._lock:
                self._error = str(exc)
                self._state = "error"
            self.log(f"ERROR: {exc}")
        finally:
            try:
                self.ctrl.disconnect(timeout_s=10.0)
            except Exception as exc:
                self.log(f"Warning during final disconnect: {exc}")

            if config.restore_on_finish and applied_any_profile:
                try:
                    self.ctrl.restore_original_settings(restore_firewall_on=original_fw_on)
                except Exception as exc:
                    self.log(f"CRITICAL WARNING: failed to auto-restore original settings: {exc}")
            elif original_fw_on is not None:
                try:
                    self.ctrl.set_firewall(original_fw_on)
                except Exception:
                    pass

            with self._lock:
                self._current_combo = None
                self._finished_at = time.monotonic()
                if self._state != "error":
                    self._state = "finished"
            self.log("Scan finished.")

    def apply_and_connect(
        self,
        *,
        location_target: str,
        protocol: str,
        port: int,
        circumvent_censorship: bool,
        protocol_tweaks_method: int,
        amneziawg_preset: str,
        connect_timeout_s: float = 20.0,
    ) -> ConnectionTestResult:
        """Apply a winning combination permanently and stay connected."""
        if self.is_running:
            raise RuntimeError("Stop the active scan before applying a combination")

        self.log(
            f"Applying & connecting: {location_target} {protocol}:{port} "
            f"(CC={circumvent_censorship}, Tweaks={PROTOCOL_TWEAKS_NAMES.get(protocol_tweaks_method)}, "
            f"Preset={amneziawg_preset or 'none'})"
        )
        self.ctrl.apply_anti_censorship_profile(
            circumvent_censorship=circumvent_censorship,
            protocol_tweaks_method=protocol_tweaks_method,
            amneziawg_preset=amneziawg_preset,
        )
        res = self.ctrl.test_connection(
            location_target=location_target,
            protocol=protocol,
            port=int(port),
            connect_timeout_s=connect_timeout_s,
            keep_connected=True,
        )
        self.log(
            f"Apply & Connect result: {res.status} "
            f"(ip={res.vpn_ip or '-'}, latency={res.latency_ms or '-'}ms)"
        )
        return res

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            now = self._finished_at if self._finished_at is not None else time.monotonic()
            elapsed = (now - self._started_at) if self._started_at is not None else 0.0
            eta_s: Optional[float] = None
            if self._state in ("running", "paused") and self._completed > 0 and self._total > self._completed:
                rate = elapsed / self._completed
                eta_s = round(rate * (self._total - self._completed), 1)

            counts = {
                "WORKING": 0,
                "CONNECTED_NO_INTERNET": 0,
                "INTERFERENCE": 0,
                "TIMEOUT": 0,
                "FAILED": 0,
            }
            for r in self._results:
                counts[r.status] = counts.get(r.status, 0) + 1

            return {
                "state": self._state,
                "error": self._error,
                "total": self._total,
                "completed": self._completed,
                "restart_total": self._restart_total,
                "restart_done": self._restart_done,
                "current_combo": self._current_combo,
                "elapsed_s": round(elapsed, 1),
                "eta_s": eta_s,
                "counts": counts,
                "results": [r.to_dict() for r in self._results],
                "logs": list(self._logs),
                "csv_path": str(self._csv_path) if self._csv_path else "",
                "jsonl_path": str(self._jsonl_path) if self._jsonl_path else "",
                "has_active_backup": self.ctrl.backup_mgr.has_active_original(),
            }
