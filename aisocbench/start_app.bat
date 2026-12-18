@echo off
rem Double-click launcher: starts the full application via start_app.ps1.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0start_app.ps1"
pause
