"""Unit tests for SimpleCrypt, Qt QDataStream, EngineSettings v1..v13, and BackupManager."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from engine_settings import (
    ENGINE_SETTINGS_MAGIC,
    ENGINE_SETTINGS_VERSION,
    PROTOCOL_TWEAKS_AUTO,
    PROTOCOL_TWEAKS_DISABLED,
    PROTOCOL_TWEAKS_ENABLED,
    SIMPLE_CRYPT_KEY,
    ApiResolutionSettings,
    ConnectedDnsInfo,
    ConnectionSettings,
    DecoyTrafficSettings,
    EngineSettings,
    FirewallSettings,
    MacAddrSpoofing,
    NetworkInterface,
    PacketSize,
    ProxySettings,
    QDataStreamReader,
    QDataStreamWriter,
    SettingsBackupManager,
    SimpleCrypt,
    SimpleCryptError,
    qt_checksum_iso3309,
    qt_compress,
    qt_uncompress,
    verify_encrypted_settings,
)


class TestSimpleCryptAndQtHelpers(unittest.TestCase):
    def test_qt_checksum_iso3309_known_vectors(self) -> None:
        # Standard CRC-16/X-25 (ISO 3309): "123456789" -> 0x906E
        self.assertEqual(qt_checksum_iso3309(b"123456789"), 0x906E)
        self.assertEqual(qt_checksum_iso3309(b""), 0x0000)

    def test_qt_compress_uncompress_roundtrip(self) -> None:
        for payload in (b"", b"hello", b"A" * 500, bytes(range(256)) * 4):
            comp = qt_compress(payload, 9)
            self.assertEqual(qt_uncompress(comp), payload)

    def test_simplecrypt_auto_compression_and_checksum(self) -> None:
        sc = SimpleCrypt(SIMPLE_CRYPT_KEY)
        # Small payload (uncompressed)
        small = b"short"
        enc_small = sc.encrypt_to_string(small, random_byte=0x42)
        self.assertEqual(sc.decrypt_string_to_bytes(enc_small), small)

        # Repetitive payload (triggers CompressionAuto -> FlagCompression set)
        large = b"WindscribeEngineSettings" * 40
        enc_large = sc.encrypt_to_bytes(large, random_byte=0x7F)
        self.assertEqual(enc_large[0], 0x03)
        self.assertTrue(enc_large[1] & SimpleCrypt.FLAG_COMPRESSION)
        self.assertTrue(enc_large[1] & SimpleCrypt.FLAG_CHECKSUM)
        self.assertEqual(sc.decrypt_to_bytes(enc_large), large)

    def test_simplecrypt_detects_tampering_and_wrong_key(self) -> None:
        sc = SimpleCrypt(SIMPLE_CRYPT_KEY)
        raw = bytearray(sc.encrypt_to_bytes(b"sensitive payload", random_byte=11))
        raw[-1] ^= 0x01
        with self.assertRaises(SimpleCryptError):
            sc.decrypt_to_bytes(bytes(raw))

        other = SimpleCrypt(0x1122334455667788)
        enc = sc.encrypt_to_string(b"hello world")
        with self.assertRaises(SimpleCryptError):
            other.decrypt_string_to_bytes(enc)

    def test_simplecrypt_sha1_mode(self) -> None:
        sc = SimpleCrypt(SIMPLE_CRYPT_KEY, protection_mode=SimpleCrypt.PROTECTION_HASH)
        enc = sc.encrypt_to_string(b"sha1 protected data" * 10)
        self.assertEqual(sc.decrypt_string_to_bytes(enc), b"sha1 protected data" * 10)

    def test_qstring_null_vs_empty_preserved(self) -> None:
        w = QDataStreamWriter()
        w.write_qstring(None)
        w.write_qstring("")
        w.write_qstring("H - Iran 6 Nov 2026")
        w.write_qstring("سلام")
        r = QDataStreamReader(w.to_bytes())
        self.assertIsNone(r.read_qstring())
        self.assertEqual(r.read_qstring(), "")
        self.assertEqual(r.read_qstring(), "H - Iran 6 Nov 2026")
        self.assertEqual(r.read_qstring(), "سلام")
        self.assertEqual(r.remaining, 0)


class TestEngineSettingsRoundTrip(unittest.TestCase):
    def _build_populated_v13(self) -> EngineSettings:
        return EngineSettings(
            magic=ENGINE_SETTINGS_MAGIC,
            version=ENGINE_SETTINGS_VERSION,
            language="en",
            update_channel=0,
            is_terminate_sockets=True,
            is_allow_lan_traffic=True,
            firewall_settings=FirewallSettings(version=1, mode=0, when=0),
            connection_settings=ConnectionSettings(version=1, protocol=5, port=443, is_automatic=False),
            api_resolution_settings=ApiResolutionSettings(version=1, is_automatic=True, manual_address=None),
            proxy_settings=ProxySettings(
                version=1,
                option=1,
                address="127.0.0.1",
                port=10808,
                username="secret_user",
                password="secret_password",
            ),
            packet_size=PacketSize(version=1, is_automatic=False, mtu=1380),
            mac_addr_spoofing=MacAddrSpoofing(
                version=1,
                is_enabled=False,
                mac_address="",
                is_auto_rotate=False,
                selected_network_interface=NetworkInterface(version=2, interface_index=3, interface_name="Wi-Fi"),
                network_interfaces=[
                    NetworkInterface(version=2, interface_index=3, interface_name="Wi-Fi", mtu=1500),
                ],
            ),
            dns_policy=1,
            tap_adapter=1,
            custom_ovpn_configs_path="",
            is_keep_alive_enabled=True,
            connected_dns_info=ConnectedDnsInfo(
                version=3,
                dns_type=1,
                upstream1="1.1.1.1",
                is_split_dns=True,
                upstream2="8.8.8.8",
                hostnames=["example.com", "test.local"],
                controld_api_key="super_secret_controld_key",
                controld_devices=[("PC", "https://dns.controld.com/abc")],
            ),
            dns_manager=0,
            network_preferred_protocols=[
                ("HomeWiFi", ConnectionSettings(version=1, protocol=3, port=443, is_automatic=False)),
                ("WorkLAN", ConnectionSettings(version=1, protocol=5, port=1194, is_automatic=True)),
            ],
            is_api_anti_censorship=False,
            decoy_traffic_settings=DecoyTrafficSettings(version=1, enabled=False, volume=1),
            amneziawg_preset="H - Iran 6 Nov 2026",
            server_routing_method=0,
            protocol_tweaks_method=PROTOCOL_TWEAKS_ENABLED,
            ip_stack_egress=0,
            custom_sni_domain="",
        )

    def test_v13_exact_byte_for_byte_roundtrip(self) -> None:
        es = self._build_populated_v13()
        enc = es.to_encrypted_string()
        summary = verify_encrypted_settings(enc)
        self.assertTrue(summary["roundTripExactMatch"])
        self.assertEqual(summary["version"], 13)
        self.assertEqual(summary["protocolTweaksMethod"], PROTOCOL_TWEAKS_ENABLED)
        self.assertEqual(summary["amneziawgPreset"], "H - Iran 6 Nov 2026")
        # Ensure credentials never appear in safe_summary
        summary_text = str(summary)
        self.assertNotIn("secret_user", summary_text)
        self.assertNotIn("secret_password", summary_text)
        self.assertNotIn("super_secret_controld_key", summary_text)

    def test_with_anti_censorship_preserves_other_fields(self) -> None:
        es = self._build_populated_v13()
        modified = es.with_anti_censorship(
            circumvent_censorship=True,
            protocol_tweaks_method=PROTOCOL_TWEAKS_AUTO,
            amneziawg_preset="I - Iran Legacy",
        )
        # Original unchanged
        self.assertFalse(es.is_api_anti_censorship)
        self.assertEqual(es.protocol_tweaks_method, PROTOCOL_TWEAKS_ENABLED)
        # Clone updated
        self.assertTrue(modified.is_api_anti_censorship)
        self.assertEqual(modified.protocol_tweaks_method, PROTOCOL_TWEAKS_AUTO)
        self.assertEqual(modified.amneziawg_preset, "I - Iran Legacy")
        # Other fields preserved
        self.assertEqual(modified.proxy_settings.password, "secret_password")
        self.assertEqual(modified.connected_dns_info.hostnames, ["example.com", "test.local"])
        self.assertEqual(len(modified.network_preferred_protocols), 2)

        # Round-trip modified blob
        enc = modified.to_encrypted_string()
        parsed, _ = EngineSettings.from_encrypted_string(enc)
        self.assertEqual(parsed, modified)

    def test_legacy_v11_roundtrip(self) -> None:
        es = self._build_populated_v13()
        es.version = 11
        es.legacy_ignore_ssl_errors = True
        es.custom_sni_domain = None
        raw = es.to_bytes()
        parsed = EngineSettings.from_bytes(raw)
        self.assertEqual(parsed.version, 11)
        self.assertTrue(parsed.legacy_ignore_ssl_errors)
        self.assertEqual(parsed.to_bytes(), raw)


class TestBackupManager(unittest.TestCase):
    def test_crash_safe_original_not_overwritten(self) -> None:
        es1 = EngineSettings(amneziawg_preset="OriginalPreset", protocol_tweaks_method=PROTOCOL_TWEAKS_DISABLED)
        es2 = EngineSettings(amneziawg_preset="TempScanPreset", protocol_tweaks_method=PROTOCOL_TWEAKS_ENABLED)
        enc1 = es1.to_encrypted_string()
        enc2 = es2.to_encrypted_string()

        with tempfile.TemporaryDirectory() as tmp:
            mgr = SettingsBackupManager(Path(tmp))
            self.assertFalse(mgr.has_active_original())
            mgr.create_backup(enc1)
            self.assertTrue(mgr.has_active_original())
            self.assertEqual(mgr.get_active_original(), enc1)

            # Second backup during an active run must NOT overwrite latest_original.bak
            mgr.create_backup(enc2)
            self.assertEqual(mgr.get_active_original(), enc1)
            self.assertEqual(len(mgr.list_backups()), 2)

            # Clearing active original keeps timestamped backups intact
            mgr.clear_active_original()
            self.assertFalse(mgr.has_active_original())
            self.assertEqual(len(mgr.list_backups()), 2)


if __name__ == "__main__":
    unittest.main()
