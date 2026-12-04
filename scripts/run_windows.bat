@echo off
rem NASST Scanner - Windows setup and start.
rem Needs Python 3.10+ (python.org) and nmap with Npcap (nmap.org/download).
rem Right-click "Run as administrator" for SYN / UDP scans and OS detection.
cd /d "%~dp0\.."

if not exist .venv (
    echo Creating the Python environment in .venv ...
    py -3 -m venv .venv || python -m venv .venv || goto :error
    .venv\Scripts\python -m pip install --quiet --upgrade pip
    .venv\Scripts\python -m pip install --quiet -r requirements.txt || goto :error
)
if not exist .env copy .env.example .env >nul

where nmap >nul 2>nul
if errorlevel 1 if not exist "%ProgramFiles(x86)%\Nmap\nmap.exe" if not exist "%ProgramFiles%\Nmap\nmap.exe" (
    echo WARNING: nmap was not found. Install it from https://nmap.org/download and start again.
)

.venv\Scripts\python run.py %*
goto :eof

:error
echo Setup failed. Check that Python 3.10 or newer is installed and on PATH.
pause
exit /b 1
