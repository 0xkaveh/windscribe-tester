"""Command-line interface for the local Windscribe 2.26.9 combination tester.

Examples:
  python cli.py --verify-settings
  python cli.py --list-locations --filter Paris
  python cli.py --scan quick --location Jardin
  python cli.py --scan full --location Jardin --toggle-circumvent
  python cli.py --scan custom --location Jardin --protocols wireguard,stealth --ports 443,80 --modes disabled,auto,enabled --presets "H - Iran 6 Nov 2026"
  python cli.py --restore
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
from typing import Optional

from engine_settings import (
    read_registry_engine_settings,
    verify_encrypted_settings,
)
from paths import backups_dir, results_dir
from runner import (
    ScanConfig,
    ScanRunner,
    build_preset_scan_config,
    build_profiles,
    count_unique_profiles,
    generate_combinations,
)
from windscribe_ctrl import (
    ALL_PROTOCOLS,
    AMNEZIAWG_EMPTY_MSG,
    WindscribeController,
    WindscribeLocation,
)


def _resolve_locations(
    targets: list[str], available: list[WindscribeLocation]
) -> list[tuple[str, str]]:
    resolved: list[tuple[str, str]] = []
    for raw in targets:
        q = raw.strip()
        if not q:
            continue
        low = q.lower()
        match: Optional[WindscribeLocation] = None
        for loc in available:
            if loc.nickname.lower() == low or loc.connect_target.lower() == low:
                match = loc
                break
        if match is None:
            for loc in available:
                if low in loc.display_name.lower():
                    match = loc
                    break
        if match is not None:
            resolved.append((match.connect_target, match.display_name))
        else:
            resolved.append((q, q))
    return resolved


def cmd_verify_settings() -> int:
    try:
        enc = read_registry_engine_settings()
        summary = verify_encrypted_settings(enc)
    except Exception as exc:
        print(f"VERIFY FAILED: {exc}", file=sys.stderr)
        return 1

    print("VERIFY OK — Exact byte-for-byte QDataStream & SimpleCrypt round-trip matched!")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def cmd_list_locations(ctrl: WindscribeController, query: str) -> int:
    ctrl.require_cli()
    locs = ctrl.get_locations()
    q = query.strip().lower()
    count = 0
    for loc in locs:
        if q and q not in loc.display_name.lower():
            continue
        print(f"{loc.connect_target:<22} | {loc.display_name}")
        count += 1
    print(f"\nTotal shown: {count}")
    return 0


def cmd_list_presets(ctrl: WindscribeController) -> int:
    ctrl.require_cli()
    presets = ctrl.get_amneziawg_presets()
    if not presets:
        print(AMNEZIAWG_EMPTY_MSG, file=sys.stderr)
        return 1
    for p in presets:
        print(p)
    return 0


def cmd_list_ports(ctrl: WindscribeController) -> int:
    ctrl.require_cli()
    all_ports = ctrl.get_all_ports()
    for proto, ports in all_ports.items():
        print(f"{proto:<10}: {', '.join(str(p) for p in ports)}")
    return 0


def cmd_restore(ctrl: WindscribeController) -> int:
    ctrl.require_cli()
    ok = ctrl.restore_original_settings()
    if not ok:
        print("No backup file found to restore.", file=sys.stderr)
    return 0 if ok else 1


def _print_summary(runner: ScanRunner) -> None:
    st = runner.get_state()
    working = [r for r in st["results"] if r["status"] == "WORKING"]
    working.sort(key=lambda r: (r["latency_ms"] if r["latency_ms"] is not None else 999999.0))

    print("\n" + "=" * 72)
    print(
        f"SCAN COMPLETE — Tested: {st['completed']}/{st['total']} | "
        f"WORKING: {st['counts']['WORKING']} | "
        f"INTERFERENCE: {st['counts']['INTERFERENCE']} | "
        f"TIMEOUT: {st['counts']['TIMEOUT']} | "
        f"FAILED: {st['counts']['FAILED']}"
    )
    if st["csv_path"]:
        print(f"CSV saved to:   {st['csv_path']}")
    if st["jsonl_path"]:
        print(f"JSONL saved to: {st['jsonl_path']}")
    print("=" * 72)

    if working:
        print("\nTop working combinations (sorted by latency):")
        for i, r in enumerate(working[:20], start=1):
            lat = f"{r['latency_ms']:.0f}ms" if r["latency_ms"] is not None else "-"
            preset_txt = r["amneziawg_preset"] if r["protocol_tweaks_method"] == 1 else "-"
            cc_txt = "On" if r["circumvent_censorship"] else "Off"
            print(
                f"  {i:>2}. {r['location_target']:<14} {r['protocol']}:{r['port']:<5} "
                f"| Tweaks={r['protocol_tweaks_name']:<8} | Preset={preset_txt:<26} "
                f"| CC={cc_txt:<3} | {lat:>7} | IP={r['vpn_ip']}"
            )
    else:
        print("\nNo working combinations found in this run.")


def cmd_scan(args: argparse.Namespace, ctrl: WindscribeController) -> int:
    ctrl.require_cli()
    status = ctrl.get_status()
    if not status.is_logged_in:
        raise RuntimeError(
            "Windscribe is not logged in. Open Windscribe, sign in to your account, "
            f"then run the scan again. Status: {status.login or status.raw or 'unknown'}"
        )
    enc = read_registry_engine_settings()
    verify_encrypted_settings(enc)

    print("Fetching Windscribe locations, ports, and AmneziaWG presets locally...")
    all_locs = ctrl.get_locations()
    all_ports = ctrl.get_all_ports()
    all_presets = ctrl.get_amneziawg_presets()
    if not all_presets:
        print(f"WARNING: {AMNEZIAWG_EMPTY_MSG}", file=sys.stderr)

    raw_locs = [x.strip() for x in args.location.split(",") if x.strip()]
    locations = _resolve_locations(raw_locs or ["Jardin"], all_locs)
    extra_urls = [x.strip() for x in args.extra_urls.split(",") if x.strip()] if args.extra_urls else []

    if args.scan in ("quick", "full"):
        config = build_preset_scan_config(
            args.scan,
            locations=locations,
            all_ports=all_ports,
            available_presets=all_presets,
            toggle_circumvent=args.toggle_circumvent,
            connect_timeout_s=args.timeout,
            extra_urls=extra_urls,
        )
    else:
        # Custom scan
        chosen_protos = (
            [p.strip().lower() for p in args.protocols.split(",") if p.strip()]
            if args.protocols
            else list(ALL_PROTOCOLS)
        )
        port_filter = (
            {int(p.strip()) for p in args.ports.split(",") if p.strip()}
            if args.ports
            else None
        )
        proto_ports: dict[str, list[int]] = {}
        for proto in chosen_protos:
            avail = all_ports.get(proto, [])
            if port_filter is not None:
                selected = [p for p in avail if p in port_filter]
            else:
                selected = list(avail)
            if selected:
                proto_ports[proto] = selected

        modes = {m.strip().lower() for m in args.modes.split(",") if m.strip()}
        if args.presets:
            if args.presets.strip().lower() == "all":
                chosen_presets = list(all_presets)
            else:
                chosen_presets = [p.strip() for p in args.presets.split(",") if p.strip()]
        else:
            chosen_presets = list(all_presets) if "enabled" in modes else []

        cc_vals = [False, True] if args.toggle_circumvent else ([True] if args.circumvent_on else [False])
        profiles = build_profiles(
            circumvent_values=cc_vals,
            include_disabled="disabled" in modes,
            include_auto="auto" in modes,
            enabled_presets=chosen_presets if "enabled" in modes else [],
        )
        config = ScanConfig(
            locations=locations,
            protocol_ports=proto_ports,
            profiles=profiles,
            connect_timeout_s=args.timeout,
            extra_urls=extra_urls,
            restore_on_finish=not args.no_restore,
        )

    config.restore_on_finish = not args.no_restore
    combos = generate_combinations(config)
    restarts = count_unique_profiles(combos)
    print(f"Planned: {len(combos)} combination(s), {restarts} Windscribe restart(s).")
    if args.dry_run:
        for i, c in enumerate(combos, start=1):
            print(f"  {i:>3}. {c.location_target} {c.protocol}:{c.port} | {c.profile.label}")
        return 0

    runner = ScanRunner(ctrl, results_dir=results_dir(), on_log=print)

    def _handle_sigint(signum, frame):
        print("\nCtrl+C received — stopping scan and restoring original settings...")
        runner.stop()

    signal.signal(signal.SIGINT, _handle_sigint)
    runner.start(config, blocking=True)
    _print_summary(runner)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Local Windscribe 2.26.9 Port + Location + Anti-Censorship Combination Tester"
    )
    p.add_argument("--cli-path", default=None, help="Path to windscribe-cli.exe")
    p.add_argument("--verify-settings", action="store_true", help="Read-only verify of Registry engineSettings round-trip")
    p.add_argument("--list-locations", action="store_true", help="List Windscribe locations")
    p.add_argument("--filter", default="", help="Filter string for --list-locations")
    p.add_argument("--list-presets", action="store_true", help="List cached AmneziaWG presets")
    p.add_argument("--list-ports", action="store_true", help="List available ports per protocol")
    p.add_argument("--restore", action="store_true", help="Restore backed-up original engineSettings")

    p.add_argument("--scan", choices=["quick", "full", "custom"], default=None, help="Run a local combination scan")
    p.add_argument("--location", default="Jardin", help="Comma-separated location nickname(s) or city (default: Jardin)")
    p.add_argument("--protocols", default="", help="[custom] Comma-separated protocols")
    p.add_argument("--ports", default="", help="[custom] Comma-separated port filter")
    p.add_argument("--modes", default="disabled,auto,enabled", help="[custom] Comma-separated tweaks modes: disabled,auto,enabled")
    p.add_argument("--presets", default="", help="[custom] Comma-separated AmneziaWG preset names or 'all'")
    p.add_argument("--toggle-circumvent", action="store_true", help="Test both Circumvent Censorship Off and On")
    p.add_argument("--circumvent-on", action="store_true", help="[custom] Test with Circumvent Censorship On only")
    p.add_argument("--timeout", type=float, default=18.0, help="Per-connection timeout in seconds (default: 18)")
    p.add_argument("--extra-urls", default="", help="Comma-separated extra HTTPS URLs to test when connected")
    p.add_argument("--no-restore", action="store_true", help="Do not restore original settings after scan")
    p.add_argument("--dry-run", action="store_true", help="Print planned combinations without running tests")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.verify_settings:
        return cmd_verify_settings()

    try:
        ctrl = WindscribeController(
            cli_path=args.cli_path,
            backup_dir=backups_dir(),
            log_cb=print,
        )

        if args.list_locations:
            return cmd_list_locations(ctrl, args.filter)
        if args.list_presets:
            return cmd_list_presets(ctrl)
        if args.list_ports:
            return cmd_list_ports(ctrl)
        if args.restore:
            return cmd_restore(ctrl)
        if args.scan:
            return cmd_scan(args, ctrl)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
