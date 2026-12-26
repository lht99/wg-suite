@echo off
for /f "tokens=2 delims=:." %%a in ('chcp') do set "wgcp=%%a"
chcp 65001 >nul
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Uninstall.ps1" %*
echo.
echo Bấm phím bất kỳ để đóng cửa sổ này.
pause >nul
chcp %wgcp% >nul 2>&1
