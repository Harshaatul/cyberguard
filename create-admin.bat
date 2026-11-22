@echo off
REM ======================================================================
REM  CyberGuard - create an administrator account (Windows)
REM  Double-click this file. It asks for a username, email and password.
REM  Administrators can open every lesson without unlocking it.
REM  Run run.bat at least once first (it creates the venv and database).
REM ======================================================================
cd /d "%~dp0"
if not exist venv\Scripts\activate.bat (
  echo [X] Run run.bat once first: it sets everything up.
  pause
  exit /b 1
)
call venv\Scripts\activate.bat
python -m app.cli create-admin
echo.
pause
