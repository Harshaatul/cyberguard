@echo off
REM ======================================================================
REM  CyberGuard - build the dataset and train the AI Threat Intelligence models
REM  Double-click this file, or type "train-model" in Command Prompt.
REM
REM  1. Installs the AI packages (scikit-learn, TensorFlow, SHAP; about 500 MB the
REM     first time).
REM  2. Downloads about 5 MB of public attack lists from GitHub (pinned versions,
REM     every file checked against its SHA-256 hash) and builds the dataset.
REM  3. Shows you the sources and licences and asks you to approve them.
REM  4. Trains, tests and saves the model (a few minutes). The first model
REM     becomes active automatically. Then start the site with run.bat.
REM ======================================================================
title CyberGuard - train the AI model
cd /d "%~dp0"

if not exist venv\Scripts\activate.bat (
  echo [X] No virtual environment yet. Run run.bat once first, then run this file again.
  pause
  exit /b 1
)
call venv\Scripts\activate.bat

echo [1/5] Installing packages (TensorFlow is about 400 MB the first time)...
python -m pip install --disable-pip-version-check -q -r requirements.txt || goto :failed

echo [2/5] Updating the database...
alembic upgrade head || goto :failed

echo [3/5] Building the dataset...
python -m app.cli ml-build || goto :failed

echo.
echo [4/5] Review the dataset below, then type y and press Enter to approve it.
python -m app.cli ml-approve || goto :failed

echo.
echo [5/5] Training all models (5-15 minutes; the screen stays quiet between steps)...
python -m app.cli ml-train --activate || goto :failed

echo.
python -m app.cli ml-list
echo.
echo  Done. Start the site with run.bat and open http://127.0.0.1:8000/intel
pause
goto :eof

:failed
echo.
echo [X] Something went wrong above. Copy the red error text and send it to Claude.
pause
exit /b 1
