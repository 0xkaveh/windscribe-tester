# Windscribe Local Combination Tester

100% local, offline tester for **Windscribe Desktop on Windows**. It tries combinations of **Location × Protocol × Port × Anti-Censorship / AmneziaWG presets**, checks real HTTPS reachability and latency, then automatically backs up and restores your original Windscribe settings.

This project is unofficial and is not affiliated with Windscribe Limited.

## فارسی

این برنامه روی ویندوز و **کاملاً محلی و آفلاین** کار می‌کند. ترکیب‌های **مکان × پروتکل × پورت × تنظیمات ضدسانسور / پیش‌تنظیم‌های AmneziaWG** را روی Windscribe Desktop تست می‌کند، اتصال واقعی HTTPS و تأخیر را اندازه می‌گیرد، و تنظیمات اصلی Windscribe را قبل از شروع پشتیبان می‌گیرد و در پایان برمی‌گرداند.

### ساده‌ترین روش برای استفاده

1. فایل `WindscribeTester-Portable-Windows.zip` را از [GitHub Releases](https://github.com/0xkaveh/windscribe-tester/releases) دانلود کنید.
2. ZIP را Extract کنید.
3. Windscribe را نصب کنید و وارد حساب شوید.
4. **v2rayN یا هر VPN/پروکسی دیگر را خاموش کنید.**
5. روی `Start-Windscribe-Tester.bat` دوبار کلیک کنید.

نیازی به نصب پایتون نیست. نسخه Portable خودش پایتون را همراه دارد.

### روش جایگزین

اگر پایتون 3.10 یا جدیدتر دارید، مخزن را Clone یا Download کنید و `Start-Windscribe-Tester.bat` را اجرا کنید، یا:

```bat
py -3 app.py
py -3 cli.py --help
```

## What it does

- Tests Windscribe Desktop combinations locally: location, protocol, port, Circumvent Censorship, Protocol Tweaks, and AmneziaWG presets.
- Verifies each connection with real HTTPS probes and records latency.
- Backs up `HKCU\Software\Windscribe\Windscribe2\engineSettings` before any change and restores it when a scan stops or finishes.
- Runs a read-only round-trip safety check before writing Registry settings. If a future Windscribe update changes the settings layout, the tester refuses to write and leaves your settings untouched.
- Needs no third-party Python packages and no cloud service.

Compatibility: tested on **Windscribe Desktop v2.26.9 for Windows**.

## Easiest way to run (recommended)

1. Download **`WindscribeTester-Portable-Windows.zip`** from [GitHub Releases](https://github.com/0xkaveh/windscribe-tester/releases).
2. Extract the ZIP to a folder you can write to.
3. Install Windscribe Desktop and log in.
4. Turn **off** v2rayN or any other VPN/proxy.
5. Double-click **`Start-Windscribe-Tester.bat`**.

The portable ZIP includes its own Python runtime. Keep the `python\` folder next to the `.bat` file.

## Alternative: clone or download this repo

Requires **Python 3.10+** on Windows.

```bat
git clone https://github.com/0xkaveh/windscribe-tester.git
cd windscribe-tester
Start-Windscribe-Tester.bat
```

Or:

```bat
py -3 app.py
```

The dashboard opens at `http://127.0.0.1:8765`.

## CLI usage

```bat
:: Read-only check that Registry engineSettings decrypts and round-trips exactly
py -3 cli.py --verify-settings

:: List locations
py -3 cli.py --list-locations --filter Paris

:: Iran Quick Scan on Paris Jardin
py -3 cli.py --scan quick --location Jardin

:: Full exhaustive scan
py -3 cli.py --scan full --location Jardin

:: Custom scan
py -3 cli.py --scan custom --location Jardin --protocols wireguard,stealth --ports 443,80 --modes disabled,auto,enabled --presets all

:: Restore the backed-up original settings
py -3 cli.py --restore
```

If Windscribe is installed in a custom folder:

```bat
py -3 cli.py --cli-path "D:\Apps\Windscribe\windscribe-cli.exe" --list-locations
```

## Safety and backups

- Before the first settings change, the tester writes `backups\engineSettings_<timestamp>.bak` and `backups\latest_original.bak` next to the app.
- `latest_original.bak` is not overwritten while a scan is active, so a crash or power loss still leaves the original blob on disk.
- Stop, finish, or Ctrl+C disconnects Windscribe and restores the original settings.
- `--verify-settings` is read-only. Modified settings are written only after an in-memory decrypt → parse → re-serialize check succeeds.
- Results are saved under `results\` next to the app, including in the portable ZIP.

## If something goes wrong

- **Windscribe is not installed:** install Windscribe Desktop, open it, and log in.
- **Not logged in:** sign in to Windscribe, then click Refresh.
- **AmneziaWG list is empty:** open Windscribe while online once so presets can sync. Disabled and Auto modes can still be tested.
- **Verify Settings fails after a Windscribe update:** do not force a scan. The tester will refuse to write Registry settings until the layout is supported again.

## License

MIT. See [LICENSE](LICENSE).
