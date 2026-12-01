@echo off
REM ======================================================================
REM  CyberGuard - one-click setup and run (Windows)
REM  Double-click this file, or type "run" in Command Prompt.
REM  First run: creates the virtual environment, installs packages,
REM  creates .env with a random SECRET_KEY, and builds the database.
REM  Every run: applies new migrations, opens the browser, starts the server.
REM  Stop the server with Ctrl + C.
REM ======================================================================
title CyberGuard server
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
  echo [X] Python was not found. Install Python 3.11+ from python.org and tick "Add python.exe to PATH".
  pause
  exit /b 1
)

if not exist venv\Scripts\activate.bat (
  echo [1/4] Creating virtual environment...
  python -m venv venv || goto :failed
)
call venv\Scripts\activate.bat

echo [2/4] Installing packages (first time takes a minute)...
python -m pip install --disable-pip-version-check -q -r requirements.txt || goto :failed

if not exist .env (
  echo [3/4] Creating .env with a new random SECRET_KEY...
  copy /y .env.example .env >nul
  python -c "import secrets,pathlib;p=pathlib.Path('.env');s=p.read_text();p.write_text(s.replace('change-me-to-a-long-random-string-of-at-least-32-characters',secrets.token_urlsafe(48)))" || goto :failed
) else (
  echo [3/4] .env already exists - keeping it.
)

echo [4/4] Updating the database...
alembic upgrade head || goto :failed

echo.
echo  CyberGuard is starting at http://127.0.0.1:8000
echo  Your browser will open in a few seconds. Press Ctrl + C here to stop.
echo.
start "" cmd /c "timeout /t 4 /nobreak >nul & start http://127.0.0.1:8000"
uvicorn app.main:app --reload
goto :eof

:failed
echo.
echo [X] Something went wrong above. Copy the red error text and send it to Claude.
pause
exit /b 1
