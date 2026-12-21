@echo off
rem Builds "Local Password Vault.exe" - a single self-contained executable that
rem runs on Windows without Python installed.
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Setting up a Python environment in .venv ...
    py -3 -m venv .venv 2>nul || python -m venv .venv
    if errorlevel 1 goto :fail
)

echo Installing build tools ...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements-build.txt
if errorlevel 1 goto :fail

echo Running tests ...
".venv\Scripts\python.exe" -m unittest discover -s tests -t . 2>&1
if errorlevel 1 (
    echo Tests failed - not building.
    goto :fail
)

echo Building the exe (this takes a minute) ...
".venv\Scripts\python.exe" packaging\build.py
if errorlevel 1 (
    echo If the error says the file is in use, close Local Password Vault and run this again.
    goto :fail
)
echo.
echo Done: "%~dp0Local Password Vault.exe"
pause
exit /b 0

:fail
echo Build failed.
pause
exit /b 1
