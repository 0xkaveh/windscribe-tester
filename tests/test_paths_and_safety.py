"""Unit tests for portable path resolution, Registry write safety, and CLI discovery."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import paths
from engine_settings import (
    ENGINE_SETTINGS_MAGIC,
    ENGINE_SETTINGS_VERSION,
    PROTOCOL_TWEAKS_AUTO,
    PROTOCOL_TWEAKS_DISABLED,
    EngineSettings,
    assert_safe_engine_settings_write,
    prepare_safe_engine_settings_update,
    verify_encrypted_settings,
    write_registry_engine_settings,
)
from windscribe_ctrl import discover_windscribe_cli


class TestPortablePaths(unittest.TestCase):
    def test_source_layout_keeps_data_beside_app(self) -> None:
        root = Path(paths.__file__).resolve().parent
        self.assertEqual(paths.app_dir().resolve(), root)
        self.assertEqual(paths.resource_dir().resolve(), root)
        self.assertEqual(paths.ui_html_path().resolve(), (root / "ui.html").resolve())
        self.assertEqual(paths.backups_dir().resolve(), (root / "backups").resolve())
        self.assertEqual(paths.results_dir().resolve(), (root / "results").resolve())
        self.assertTrue(paths.ui_html_path().is_file())

    def test_frozen_uses_meipass_for_ui_and_exe_dir_for_data(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            meipass = tmp_path / "mei_unpack"
            exe_dir = tmp_path / "portable_app"
            meipass.mkdir()
            exe_dir.mkdir()
            (meipass / "ui.html").write_text("<html></html>", encoding="utf-8")
            fake_exe = exe_dir / "WindscribeTester.exe"
            # Compare resolved paths so Windows 8.3 short names (RUNNER~1) match
            # the long names returned by Path.resolve().
            meipass_resolved = meipass.resolve()
            exe_dir_resolved = exe_dir.resolve()

            with patch.object(sys, "frozen", True, create=True), patch.object(
                sys, "_MEIPASS", str(meipass), create=True
            ), patch.object(sys, "executable", str(fake_exe)):
                self.assertEqual(paths.resource_dir().resolve(), meipass_resolved)
                self.assertEqual(paths.ui_html_path().resolve(), (meipass / "ui.html").resolve())
                self.assertEqual(paths.app_dir().resolve(), exe_dir_resolved)
                self.assertEqual(paths.backups_dir().resolve(), (exe_dir / "backups").resolve())
                self.assertEqual(paths.results_dir().resolve(), (exe_dir / "results").resolve())
                self.assertNotEqual(paths.backups_dir().resolve(), (meipass / "backups").resolve())
                self.assertNotEqual(paths.results_dir().resolve(), (meipass / "results").resolve())


class TestPreWriteSafetyCheck(unittest.TestCase):
    def test_valid_blob_passes_round_trip_safety_check(self) -> None:
        enc = EngineSettings(
            amneziawg_preset="H - Iran 6 Nov 2026",
            protocol_tweaks_method=PROTOCOL_TWEAKS_AUTO,
        ).to_encrypted_string()
        summary = assert_safe_engine_settings_write(enc)
        self.assertTrue(summary["roundTripExactMatch"])
        self.assertEqual(summary["version"], ENGINE_SETTINGS_VERSION)

    def test_tampered_blob_is_rejected_before_write(self) -> None:
        enc = EngineSettings().to_encrypted_string()
        tampered = enc[:-4] + ("A" if enc[-4] != "A" else "B") + enc[-3:]
        with self.assertRaises(RuntimeError) as ctx:
            assert_safe_engine_settings_write(tampered)
        self.assertIn("round-trip safety check failed", str(ctx.exception))
        self.assertIn("left unchanged", str(ctx.exception))

    def test_newer_engine_settings_version_is_rejected(self) -> None:
        raw = EngineSettings().to_bytes(force_version=ENGINE_SETTINGS_VERSION + 1)
        with self.assertRaises(ValueError) as ctx:
            EngineSettings.from_bytes(raw)
        self.assertIn("Unsupported EngineSettings version", str(ctx.exception))
        self.assertIn("Refusing to modify Registry settings", str(ctx.exception))

        # Encrypting a future-version payload must also fail the write safety check.
        from engine_settings import SimpleCrypt, SIMPLE_CRYPT_KEY

        future_enc = SimpleCrypt(SIMPLE_CRYPT_KEY).encrypt_to_string(raw)
        with self.assertRaises(RuntimeError):
            assert_safe_engine_settings_write(future_enc)

    def test_prepare_update_verifies_before_returning_new_blob(self) -> None:
        original = EngineSettings(
            is_api_anti_censorship=False,
            protocol_tweaks_method=PROTOCOL_TWEAKS_DISABLED,
            amneziawg_preset="",
        ).to_encrypted_string()
        new_enc, summary = prepare_safe_engine_settings_update(
            original,
            circumvent_censorship=True,
            protocol_tweaks_method=PROTOCOL_TWEAKS_AUTO,
            amneziawg_preset="I - Iran Legacy",
        )
        self.assertTrue(summary["roundTripExactMatch"])
        parsed, _ = EngineSettings.from_encrypted_string(new_enc)
        self.assertTrue(parsed.is_api_anti_censorship)
        self.assertEqual(parsed.protocol_tweaks_method, PROTOCOL_TWEAKS_AUTO)
        self.assertEqual(parsed.amneziawg_preset, "I - Iran Legacy")
        verify_encrypted_settings(new_enc)

    def test_registry_write_is_not_attempted_when_safety_check_fails(self) -> None:
        with patch("engine_settings._import_winreg") as import_winreg:
            with self.assertRaises(RuntimeError):
                write_registry_engine_settings("this-is-not-valid-engine-settings")
            import_winreg.assert_not_called()

    def test_magic_mismatch_fails_verify(self) -> None:
        es = EngineSettings()
        es.magic = ENGINE_SETTINGS_MAGIC ^ 0x1
        # to_bytes writes the mutated magic, which from_bytes must reject.
        from engine_settings import SimpleCrypt, SIMPLE_CRYPT_KEY

        enc = SimpleCrypt(SIMPLE_CRYPT_KEY).encrypt_to_string(es.to_bytes())
        with self.assertRaises(RuntimeError):
            assert_safe_engine_settings_write(enc)


class TestWindscribeCliDiscovery(unittest.TestCase):
    def test_prefers_default_program_files_path(self) -> None:
        existing = {r"C:\Program Files\Windscribe\windscribe-cli.exe"}
        found = discover_windscribe_cli(
            exists=lambda p: p in existing,
            which=lambda _name: None,
            registry_dirs=lambda: [],
        )
        self.assertEqual(found, r"C:\Program Files\Windscribe\windscribe-cli.exe")

    def test_falls_back_to_x86_then_path_then_registry(self) -> None:
        x86 = r"C:\Program Files (x86)\Windscribe\windscribe-cli.exe"
        found = discover_windscribe_cli(
            exists=lambda p: p == x86,
            which=lambda _name: None,
            registry_dirs=lambda: [],
        )
        self.assertEqual(found, x86)

        path_cli = r"D:\Tools\windscribe-cli.exe"
        found = discover_windscribe_cli(
            exists=lambda p: p == path_cli,
            which=lambda name: path_cli if "windscribe-cli" in name else None,
            registry_dirs=lambda: [],
        )
        self.assertEqual(found, path_cli)

        custom_dir = r"E:\Custom\Windscribe"
        custom = str(Path(custom_dir) / "windscribe-cli.exe")
        found = discover_windscribe_cli(
            exists=lambda p: p == custom,
            which=lambda _name: None,
            registry_dirs=lambda: [custom_dir],
        )
        self.assertEqual(found, custom)

    def test_returns_none_when_windscribe_is_missing(self) -> None:
        found = discover_windscribe_cli(
            exists=lambda _p: False,
            which=lambda _name: None,
            registry_dirs=lambda: [r"C:\Missing\Windscribe"],
        )
        self.assertIsNone(found)

    def test_explicit_path_must_exist(self) -> None:
        explicit = r"F:\Portable\Windscribe\windscribe-cli.exe"
        self.assertEqual(
            discover_windscribe_cli(explicit, exists=lambda p: p == explicit),
            explicit,
        )
        self.assertIsNone(discover_windscribe_cli(explicit, exists=lambda _p: False))


if __name__ == "__main__":
    unittest.main()
