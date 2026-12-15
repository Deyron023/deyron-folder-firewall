@echo off
setlocal
call "%~dp0Construire.cmd"
if errorlevel 1 exit /b 1
set "MODE=--self-test"
if "%~1"=="--ui" set "MODE=--smoke-ui"
start "" /wait "%~dp0dist\Deyron-Folder-Firewall-OSS.exe" %MODE%
set "RESULT=%errorlevel%"
if "%RESULT%"=="0" echo Tests OK.
exit /b %RESULT%

