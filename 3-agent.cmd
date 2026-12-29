@echo off
setlocal
cd /d "%~dp0"
chcp 65001 >nul
set PYTHONUTF8=1
powershell.exe -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; $script=Get-Item -LiteralPath 'lab/web-session.ps1'; $h=(Get-FileHash -LiteralPath $script.FullName -Algorithm SHA256).Hash.ToLowerInvariant(); if ($h -notin @('0229aac24a4982c44180dadb22ff782d0bbe86a209e827907ea102a5576efd89','8bb17fbfe3470df1bd7cd02bd7f058327b7bad9620fd051d6c84a33143f838e6','afbe31701b8e5f44cde8bbfdca09a56e8716ae83491523cc8e76df89ff620b29','5bffcc891f43e8d57b83d47f44be5f5928bc8b8f1e7aa88d67cb0e52f48fc251')) { throw 'web-session.ps1 sai phien ban. Hay giai nen lai ban va OGK.' }; Unblock-File -LiteralPath $script.FullName"
if errorlevel 1 (
 pause
 exit /b 1
)
if exist ".venv\Scripts\python.exe" goto deps
py -3.12 -m venv .venv
if errorlevel 1 goto missing
:deps
".venv\Scripts\python.exe" -m pip install -r agent\requirements.txt
if errorlevel 1 goto end
echo Agent se tu mo bo loc web. Chon Yes khi Windows hoi quyen quan tri.
".venv\Scripts\python.exe" -m agent.lab3 demo
goto end
:missing
echo Can Python 3.12 x64 va Python Launcher tren may nay.
:end
pause
