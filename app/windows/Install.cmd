@echo off
for /f "tokens=2 delims=:." %%a in ('chcp') do set "wgcp=%%a"
chcp 65001 >nul
if not exist "%~dp0Install.ps1" (echo Hãy giải nén cả file zip ra một thư mục rồi chạy lại. & pause >nul & exit /b 1)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install.ps1" %*
echo.
echo Bấm phím bất kỳ để đóng cửa sổ này.
pause >nul
chcp %wgcp% >nul 2>&1
