# CyberGuard — AI Security Lab

A gamified cybersecurity training platform. Learners watch real attack techniques step by step,
run them in safe sandboxes and a simulated terminal (CyberGuard Terminal), and catch them with a
Random Forest threat detector. Built as a BCA final-year project.

> Everything runs locally on generated data. CyberGuard never attacks or scans real systems.

**Status:** Phase 5 of 10 complete.

- Phase 1: project structure, database, secure authentication, app shell.
- Phase 2: XP ledger and reward engine, levels and ranks, badges, streaks, notifications, onboarding, Command Center dashboard.
- Phase 3: Training Academy: 5 learning paths, 9 step-by-step lessons (Path 1 and the SQL injection, XSS and brute-force attack lessons), attack replays, 5 server-verified sandboxes, log-analysis exercises, optional self-checks, course badges.
- Phase 3+: CyberGuard Terminal (a simulated Linux terminal in the browser), Path 3 Web Application Security and Path 5 Security Operations lessons.
- Phase 4: Mission Center: daily and weekly missions, multi-step missions checked by the server, findings, mission badges.
- Phase 5: AI Threat Intelligence: a Random Forest that classifies requests as Normal, SQL Injection, XSS, Brute Force or DDoS, tested on data it never saw, compared with simple rules, and explained in plain sentences.

## Tech stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3.11+, FastAPI, Uvicorn |
| Database | SQLite, SQLAlchemy 2, Alembic migrations |
| Security | Argon2 password hashing (pwdlib), JWT in httpOnly cookies (PyJWT), CSRF tokens, rate limiting, CSP headers |
| Frontend | HTML, CSS, vanilla JavaScript modules, Jinja2 layouts, Lucide icons, self-hosted fonts |
| Machine learning (Phase 5) | scikit-learn Random Forest, NumPy, SciPy, joblib |

## Quick start on Windows

Double-click `run.bat` in the project folder. It sets everything up on the first run and starts the server every time. Stop it with `Ctrl + C`.

## Setup on Windows, step by step (Command Prompt)

Run these from the project folder (the folder containing `requirements.txt`).

```bat
:: 1. Create a virtual environment (a private set of packages for this project)
python -m venv venv

:: 2. Activate it - your prompt now starts with (venv)
venv\Scripts\activate

:: 3. Install the packages
pip install -r requirements.txt

:: 4. Create your .env file from the example
copy .env.example .env

:: 5. Generate a secret key, then paste it into .env as SECRET_KEY=...
python -c "import secrets; print(secrets.token_urlsafe(48))"

:: 6. Create the database tables
alembic upgrade head

:: 7. Start the server
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000 and create an account.
The interactive API documentation is at http://127.0.0.1:8000/docs.

Stop the server with `Ctrl + C`. Leave the virtual environment with `deactivate`.

## Updating to a new phase

After copying in a new phase's files, run these once (venv active):

```bat
pip install -r requirements.txt
alembic upgrade head
```

The first installs any new packages; the second adds any new database tables without losing your data.

## Everyday commands

| Task | Command |
| --- | --- |
| Activate the environment | `venv\Scripts\activate` |
| Run the app | `uvicorn app.main:app --reload` |
| Run all tests | `pytest -v` |
| Create an admin (or promote a user) | `python scripts\create_admin.py` |
| Reload badges after editing content/badges.json | restart the server (or `python -m app.gamification.seed`) |
| Apply new database migrations | `alembic upgrade head` |
| Build the dataset and train the AI model | double-click `train-model.bat` |
| List model versions / switch to one | `python -m app.cli ml-list` / `python -m app.cli ml-activate 2` |
| Deactivate the environment | `deactivate` |

## Project structure

```text
app/
  main.py            app entry point: middleware, routers, error pages
  config.py          settings from .env
  database.py        SQLAlchemy engine and sessions
  dependencies.py    get_current_user, require_admin
  navigation.py      sidebar menu as data
  templating.py      Jinja2 setup and the render() helper
  models/            database tables
  schemas/           request/response shapes and validation
  routers/           pages.py (HTML) and api/ (JSON)
  services/          business logic (auth, audit, users)
  security/          hashing, tokens, CSRF, rate limiting, headers
  gamification/      reward engine: levels, XP ledger, badges, streaks, events, avatars
  academy/           content loader and the safe sandboxes (SQLi, XSS, brute force, crypto, passwords)
  cgos/              the CyberGuard Terminal: virtual file system, commands, machines
  missions/          mission content loader
  ml/                features, dataset builder, training, prediction, rules baseline
  simulations/       the traffic simulator (request behaviour for the ML dataset)
  cli.py             server command line: admins and the ML workflow
  templates/         HTML layouts and pages
  static/            css/, js/, fonts/, img/, vendor/
content/             badges.json, academy/, missions/, ml/sources.json (pinned public data sources)
data/                raw/ downloaded public lists, processed/ built dataset (both created by train-model.bat)
ml_models/           trained model files (rf_v1.joblib, ...), created by train-model.bat
migrations/          Alembic database migrations
scripts/             command-line tools (create_admin.py)
tests/               pytest test suite
```

## Credits

- Charts: [Chart.js](https://www.chartjs.org) (MIT licence), stored in `app/static/vendor/`.
- Icons: [Lucide](https://lucide.dev) (ISC licence), stored in `app/static/vendor/`.
- ML training data (attack strings only, pinned by commit and SHA-256 in `content/ml/sources.json`):
  [SecLists](https://github.com/danielmiessler/SecLists) (MIT),
  [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) (MIT),
  [fuzzdb](https://github.com/fuzzdb-project/fuzzdb) (CC BY 3.0 / Apache-2.0),
  [english-words](https://github.com/dwyl/english-words) (Unlicense). Request behaviour around them is simulated.
- Fonts: Chakra Petch, IBM Plex Sans and JetBrains Mono (SIL Open Font Licence), stored in `app/static/fonts/`.
