# CyberGuard — AI Security Lab

A gamified cybersecurity training platform with an AI attack-simulation and threat-detection lab.
Learners study attacks step by step, run them in safe sandboxes and a simulated terminal
(CyberGuard Terminal), launch simulated attacks on a deliberately vulnerable practice shop, and
watch an ensemble of five AI models detect them, raise alerts and explain why.
Built as a final-year project; the design follows the Stage-I report
"CyberGuard: AI Attack Simulation & Threat Detection System".

> Everything runs on your own computer. The practice shop listens on 127.0.0.1 only, attack
> traffic uses reserved documentation addresses, and CyberGuard never attacks or scans real systems.

**What is built**

- Secure accounts: Argon2 passwords, login sessions with a 30-minute inactivity timeout, roles (trainee, admin), password reset by an administrator, CSRF protection, rate limiting, security headers, audit log.
- Training: Training Academy (lessons, sandboxes, quizzes), Mission Center, CyberGuard Terminal, XP, levels, badges and streaks.
- Attack Simulation Lab: SQL injection, XSS, brute force and DDoS against the local practice shop, with intensity, duration, target and payload settings, pause / resume / stop, history, replay, and CSV / JSON / PCAP export.
- AI threat detection: Random Forest, Gradient Boosting, LSTM, Transformer and an Autoencoder combined in a weighted ensemble; risk score 0-100 with Critical / High / Medium / Low; SHAP explanations; a benchmark on the public NSL-KDD dataset.
- Security Events: alerts grouped by source, automatic escalation of critical alerts, acknowledge / escalate / resolve, search and filters, live dashboard.
- Reports: daily, weekly, monthly and custom reports as HTML, CSV and PDF, plus schedules.
- Admin Panel: users and roles, settings and maintenance mode, backup / restore, data retention and archiving, audit and application logs, health checks and performance, AI model versions.
- Databases: SQLite by default, MySQL with one command (`setup-mysql.bat`).

See `docs/requirements-traceability.md` for every report requirement and where it is implemented,
and `docs/stage-2-report-notes.md` for what changed from the Stage-I plan and why.

## Tech stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3.11+, FastAPI, Uvicorn |
| Database | SQLite or MySQL 8 / MariaDB, SQLAlchemy 2, Alembic migrations, PyMySQL |
| Security | Argon2 password hashing (pwdlib), JWT in httpOnly cookies (PyJWT) tied to server-side sessions, CSRF tokens, rate limiting, CSP headers |
| Frontend | HTML, CSS, vanilla JavaScript modules, Jinja2 layouts, Chart.js, Lucide icons, self-hosted fonts |
| Machine learning | scikit-learn (Random Forest, Gradient Boosting), TensorFlow / Keras (LSTM, Transformer, Autoencoder), SHAP, NumPy, SciPy, joblib |
| Reports and monitoring | ReportLab (PDF), psutil (memory and CPU) |

## Quick start on Windows

1. Double-click `run.bat` in the project folder. It sets everything up on the first run and starts the server every time. Stop it with `Ctrl + C`. (The first run downloads about 600 MB of packages, mostly TensorFlow.)
2. Create the first administrator: `venv\Scripts\activate` then `python scripts\create_admin.py`.
3. Train the AI models once: double-click `train-model.bat` (5-15 minutes). Until then the Attack Lab cannot detect anything.

If Windows Defender quarantines files in the `data` folder (attack strings, captured attack traffic or backups look like attacks to it), add the CyberGuard `data` folder as an exclusion in Windows Security, then run `train-model.bat` again.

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

## Updating to a new version

After copying in new files (or `git pull`), run these once with the venv active. `run.bat` does both for you:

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
| Reset a forgotten password (prints a temporary one) | `python -m app.cli reset-password USERNAME` |
| Switch to MySQL (copies your data) | double-click `setup-mysql.bat` |
| Which database am I using? | `python -m app.cli db-info` |
| Back up, restore, archive old data, view logs | Admin Panel in the browser (`/admin`) |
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
  dependencies.py    get_current_user, require_admin, maintenance mode gate
  logging_setup.py   rotating application log file (data/logs/cyberguard.log)
  db_tools.py        MySQL setup and copying between databases
  navigation.py      sidebar menu as data
  templating.py      Jinja2 setup and the render() helper
  models/            database tables
  schemas/           request/response shapes and validation
  routers/           pages.py (HTML) and api/ (JSON)
  services/          business logic: auth, sessions, lab, alerts, reports, admin, settings, backups, metrics
  security/          hashing, tokens, CSRF, rate limiting, headers
  gamification/      reward engine: levels, XP ledger, badges, streaks, events, avatars
  academy/           content loader and the safe sandboxes (SQLi, XSS, brute force, crypto, passwords)
  cgos/              the CyberGuard Terminal: virtual file system, commands, machines
  missions/          mission content loader
  ml/                features, dataset, training, deep models, ensemble, SHAP, NSL-KDD benchmark, prediction
  lab/               practice shop (vulnerable on purpose), attack engine, collector, payloads, PCAP export
  simulations/       the traffic simulator (request behaviour for the ML dataset)
  cli.py             server command line: admins and the ML workflow
  templates/         HTML layouts and pages
  static/            css/, js/, fonts/, img/, vendor/
content/             badges.json, academy/, missions/, ml/sources.json (pinned public data sources)
data/                raw/ public lists, processed/ dataset (train-model.bat); logs/, backups/, archive/ (created while running)
docs/                requirement traceability and Stage-II report notes
ml_models/           trained model folders (v1, v2, ...), created by train-model.bat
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
- Benchmark dataset: [NSL-KDD](https://www.unb.ca/cic/datasets/nsl.html) (Canadian Institute for Cybersecurity), KDDTrain+ and KDDTest+, pinned by SHA-256 in `content/ml/sources.json`.
- Fonts: Chakra Petch, IBM Plex Sans and JetBrains Mono (SIL Open Font Licence), stored in `app/static/fonts/`.
