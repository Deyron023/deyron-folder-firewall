@echo off
setlocal
if not exist "%~dp0dist\Deyron-Folder-Firewall-OSS.exe" call "%~dp0Construire.cmd"
if not exist "%~dp0dist\Deyron-Folder-Firewall-OSS.exe" (
  echo Impossible de compiler. Consulte README.md.
  pause
  exit /b 1
)
start "" "%~dp0dist\Deyron-Folder-Firewall-OSS.exe"

