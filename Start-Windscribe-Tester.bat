@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
chcp 65001 >nul

echo ================================================================
echo  Windscribe Local Combination Tester (100%% Offline)
echo ================================================================
echo.
echo  Reminder: Turn OFF v2rayN right before clicking "Start Scan".
echo.

if exist "%~dp0python\python.exe" (
    "%~dp0python\python.exe" "%~dp0app.py"
    goto :done
)

where py >nul 2>&1
if %errorlevel%==0 (
    py -3 "%~dp0app.py"
    goto :done
)

where python >nul 2>&1
if %errorlevel%==0 (
    python "%~dp0app.py"
    goto :done
)

echo Python 3 was not found on this PC.
echo.
echo Easiest option:
echo   1. Download WindscribeTester-Portable-Windows.zip from GitHub Releases
echo   2. Extract the ZIP
echo   3. Double-click Start-Windscribe-Tester.bat again
echo.
echo Or install Python 3.10 or newer from:
echo   https://www.python.org/downloads/
echo During setup, tick "Add python.exe to PATH".
echo.
pause
exit /b 1

:done
if errorlevel 1 (
    echo.
    echo The tester exited with an error. Read the message above, then press any key.
)
pause
