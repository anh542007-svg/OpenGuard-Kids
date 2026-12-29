@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
set PYTHONUTF8=1
if exist ".venv\Scripts\python.exe" goto deps
py -3.12 -m venv .venv
if errorlevel 1 (
 echo Can Python 3.12 x64 va Python Launcher tren may nay.
 if /i not "%~1"=="--no-pause" pause
 exit /b 1
)
:deps
".venv\Scripts\python.exe" -m pip install -r agent\requirements.txt "pyinstaller>=6.12,<7"
if errorlevel 1 (
 if /i not "%~1"=="--no-pause" pause
 exit /b 1
)
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean ogk-agent.spec
if errorlevel 1 (
 if /i not "%~1"=="--no-pause" pause
 exit /b 1
)
echo Build OK: dist\OGKService\OGKService.exe + OGKAgent.exe
if /i not "%~1"=="--no-pause" pause
