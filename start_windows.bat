@echo off
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (set PY=py -3) else (set PY=python)
%PY% -m pip install -r requirements.txt
if errorlevel 1 (
 echo Dependency installation failed. Please install Python 3.11 or newer.
 pause
 exit /b 1
)
%PY% setup_local.py
if not exist data\assembly.sqlite3 (
 echo.
 echo Before using the management portal, create your administrator account:
 echo %PY% -m assembly.cli create-admin --name "Yonetici" --email "your@email.com"
)
%PY% run_local.py
pause
