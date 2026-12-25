"""Unit tests for CLI output parsers, combination grouping, IKEv2 dedup, and ScanRunner."""

from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from engine_settings import (
    PROTOCOL_TWEAKS_AUTO,
    PROTOCOL_TWEAKS_DISABLED,
    PROTOCOL_TWEAKS_ENABLED,
)
from runner import (
    ScanRunner,
    build_preset_scan_config,
    count_unique_profiles,
    generate_combinations,
    select_iran_presets,
)
from windscribe_ctrl import (
    ConnectionTestResult,
    WindscribeStatus,
    parse_amneziawg_output,
    parse_locations_output,
    parse_ports_output,
    parse_status_output,
)

SAMPLE_LOCATIONS = """
France - Paris - Jardin (10 Gbps)
France - Paris - Seine (10 Gbps)
Germany - Frankfurt - Castle (Pro) (10 Gbps)
United Kingdom - London - Crumpets (Disabled)
"""

SAMPLE_AMNEZIAWG = """
A - Default
E - Baseline No Junk
H - Iran 6 Nov 2026
I - Iran Legacy
J - Iran Junk Packets

To use a preset, open Preferences > Connection > Anti-Censorship Settings in the app,
set Protocol Tweaks to Enabled, and choose the preset under Amnezia Config.
"""

SAMPLE_STATUS_CONNECTED = """
Login:       Logged in
Connection:  Connected to Paris
Protocol:    wireguard:443
IP:          185.10.20.30 (VPN)
Firewall:    Off
Data usage:  1.2 GB / Unlimited
Internet:    Available
"""

SAMPLE_STATUS_INTERFERENCE = """
Login:       Logged in
Connection:  Connected to Paris (network interference detected)
Protocol:    stealth:443
Firewall:    Off
Internet:    Available
"""


class TestParsers(unittest.TestCase):
    def test_parse_locations(self) -> None:
        locs = parse_locations_output(SAMPLE_LOCATIONS)
        self.assertEqual(len(locs), 4)
        jardin = locs[0]
        self.assertEqual(jardin.region, "France")
        self.assertEqual(jardin.city, "Paris")
        self.assertEqual(jardin.nickname, "Jardin")
        self.assertEqual(jardin.connect_target, "Jardin")
        self.assertTrue(jardin.is_10gbps)
        self.assertFalse(jardin.is_pro)

        frankfurt = locs[2]
        self.assertTrue(frankfurt.is_pro)
        self.assertTrue(frankfurt.is_10gbps)
        self.assertEqual(frankfurt.connect_target, "Castle")

        london = locs[3]
        self.assertTrue(london.is_disabled)

    def test_parse_ports_comma_and_multiline(self) -> None:
        self.assertEqual(parse_ports_output("443, 80, 53, 123, 1194, 65142"), [443, 80, 53, 123, 1194, 65142])
        self.assertEqual(parse_ports_output("500\n"), [500])

    def test_parse_amneziawg_strips_footer(self) -> None:
        presets = parse_amneziawg_output(SAMPLE_AMNEZIAWG)
        self.assertEqual(
            presets,
            [
                "A - Default",
                "E - Baseline No Junk",
                "H - Iran 6 Nov 2026",
                "I - Iran Legacy",
                "J - Iran Junk Packets",
            ],
        )

    def test_parse_status(self) -> None:
        st = parse_status_output(SAMPLE_STATUS_CONNECTED)
        self.assertTrue(st.is_logged_in)
        self.assertTrue(st.is_connected)
        self.assertEqual(st.vpn_ip, "185.10.20.30")
        self.assertFalse(st.firewall_is_on)
        self.assertFalse(st.has_network_interference)

        st2 = parse_status_output(SAMPLE_STATUS_INTERFERENCE)
        self.assertTrue(st2.is_connected)
        self.assertTrue(st2.has_network_interference)
        self.assertEqual(st2.vpn_ip, "")


class TestCombinationGroupingAndRunner(unittest.TestCase):
    def setUp(self) -> None:
        self.all_ports = {
            "wireguard": [443, 80, 53, 123, 1194, 65142],
            "ikev2": [500],
            "udp": [443, 80, 53, 123, 1194, 54783],
            "tcp": [443, 587, 21, 22, 80, 123, 143, 3306, 8080, 54783, 1194],
            "stealth": [443, 587, 21, 22, 80, 123, 143, 3306, 8080, 54783, 8443],
            "wstunnel": [443],
        }
        self.presets = [
            "A - Default",
            "B - Alt",
            "H - Iran 6 Nov 2026",
            "I - Iran Legacy",
            "J - Iran Junk Packets",
        ]

    def test_select_iran_presets(self) -> None:
        iran = select_iran_presets(self.presets)
        self.assertEqual(iran, ["H - Iran 6 Nov 2026", "I - Iran Legacy", "J - Iran Junk Packets"])

    def test_full_scan_groups_by_profile_and_dedups_ikev2(self) -> None:
        cfg = build_preset_scan_config(
            "full",
            locations=[("Jardin", "France - Paris - Jardin (10 Gbps)")],
            all_ports=self.all_ports,
            available_presets=self.presets,
            toggle_circumvent=False,
        )
        combos = generate_combinations(cfg)
        # 7 profiles total: Disabled, Auto, + 5 presets
        self.assertEqual(count_unique_profiles(combos), 7)

        # Verify contiguous profile grouping (each profile appears in one unbroken run)
        seen_profiles = []
        for c in combos:
            if not seen_profiles or seen_profiles[-1] != c.profile:
                self.assertNotIn(c.profile, seen_profiles)
                seen_profiles.append(c.profile)

        # IKEv2 must appear ONLY ONCE (under Disabled), not 7 times!
        ikev2_combos = [c for c in combos if c.protocol == "ikev2"]
        self.assertEqual(len(ikev2_combos), 1)
        self.assertEqual(ikev2_combos[0].profile.protocol_tweaks_method, PROTOCOL_TWEAKS_DISABLED)

    def test_runner_executes_saves_csv_jsonl_and_restores(self) -> None:
        mock_ctrl = MagicMock()
        mock_ctrl.backup_mgr.has_active_original.return_value = False
        mock_ctrl.get_status.return_value = parse_status_output(
            "Login: Logged in\nConnection: Disconnected\nFirewall: Off\n"
        )
        mock_ctrl.ensure_backup.return_value = Path("backups/engineSettings_test.bak")
        mock_ctrl.test_connection.side_effect = [
            ConnectionTestResult(status="WORKING", connect_time_s=3.2, latency_ms=145.5, vpn_ip="185.1.2.3", check_details="ok"),
            ConnectionTestResult(status="TIMEOUT", connect_time_s=18.0, error="Timed out"),
            ConnectionTestResult(status="WORKING", connect_time_s=4.1, latency_ms=110.2, vpn_ip="185.1.2.4", check_details="ok"),
            ConnectionTestResult(status="INTERFERENCE", connect_time_s=5.0, error="Network interference detected"),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            runner = ScanRunner(mock_ctrl, results_dir=Path(tmp))
            cfg = build_preset_scan_config(
                "quick",
                locations=[("Jardin", "France - Paris - Jardin")],
                all_ports={"wireguard": [443, 80]},
                available_presets=["H - Iran 6 Nov 2026"],
            )
            # Filter to 2 profiles x 2 ports = 4 combos
            cfg.profiles = cfg.profiles[:2]
            runner.start(cfg, blocking=True)

            st = runner.get_state()
            self.assertEqual(st["state"], "finished")
            self.assertEqual(st["completed"], 4)
            self.assertEqual(st["counts"]["WORKING"], 2)
            self.assertEqual(st["counts"]["TIMEOUT"], 1)
            self.assertEqual(st["counts"]["INTERFERENCE"], 1)

            # Windscribe restarted only ONCE per profile (2 times total, not 4!)
            self.assertEqual(mock_ctrl.apply_anti_censorship_profile.call_count, 2)
            # Original settings restored automatically on finish
            mock_ctrl.restore_original_settings.assert_called_once_with(restore_firewall_on=False)

            # Verify CSV & JSONL files exist and have 4 rows
            with Path(st["csv_path"]).open(encoding="utf-8") as cf:
                csv_rows = list(csv.DictReader(cf))
            jsonl_rows = [json.loads(line) for line in Path(st["jsonl_path"]).read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(csv_rows), 4)
            self.assertEqual(len(jsonl_rows), 4)


if __name__ == "__main__":
    unittest.main()
