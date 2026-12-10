@echo off
REM ======================================================================
REM  CyberGuard - switch the database to MySQL (report section 3.5.1)
REM  Needs: MySQL Server 8 installed and running, and its root password.
REM  1. Creates the database "cyberguard" and a MySQL user "cyberguard"
REM     with a new random password (only allowed to use this database).
REM  2. Creates all tables, then offers to copy your existing SQLite data.
REM  3. Changes DATABASE_URL in .env (the old line is kept as a comment).
REM  To go back to SQLite: put the old DATABASE_URL line back in .env.
REM ======================================================================
title CyberGuard - set up MySQL
cd /d "%~dp0"
if not exist venv\Scripts\activate.bat (
  echo [X] Run run.bat once first: it sets everything up.
  pause
  exit /b 1
)
call venv\Scripts\activate.bat
python -m pip install --disable-pip-version-check -q -r requirements.txt || goto :failed
python -m app.cli mysql-setup || goto :failed
echo.
pause
goto :eof

:failed
echo.
echo [X] Something went wrong above. Copy the error text and send it to Claude.
pause
exit /b 1
