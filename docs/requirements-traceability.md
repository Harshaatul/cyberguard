# CyberGuard: requirement traceability

This table maps every requirement in the Stage-I report ("CyberGuard: AI Attack Simulation &
Threat Detection System") to where it is implemented and how it is tested. Use it to answer
"where is requirement X?" during reviews and to write the Stage-II report.

**Status key**

- **Done**: implemented as the report describes.
- **Done, changed**: the requirement is met, but by a different method than the report planned. The reason is in `stage-2-report-notes.md`.
- **Partly**: some of it is built. The gap is stated.
- **Not built**: planned for later. The reason is stated.

Paths are relative to the project folder. Measurements were taken on the development machine (2 CPU cores, 8 GB RAM, SQLite) on 10 December 2026, with model v3.

---

## 1. Objectives (report 1.3.2)

| Objective | Status | Where |
| --- | --- | --- |
| Simulate Brute Force, SQL Injection, XSS and DDoS safely | Done, changed | Attack Simulation Lab (`app/lab/`). The attacks are real HTTP requests against a deliberately vulnerable practice shop on 127.0.0.1, not virtual machines. |
| Configurable attack parameters, real-time progress | Done | Lab launch form (`/lab/attack`); live run page (`/lab/attack/runs/{id}`) |
| Collect network packets and system/application logs | Done, changed | The practice shop writes an Apache-style access log (`data/logs/practice-site-access.log`). The collector stores every request in `network_data`. PCAP files are rebuilt from those records. Live packet capture is not used. |
| Preprocess data and extract features | Done | `app/ml/features.py`: 19 features (request text plus per-source and whole-site behaviour windows) |
| Detect with multiple AI models and an ensemble | Done | `app/ml/train.py`, `deep.py`, `ensemble.py`: Random Forest, Gradient Boosting, LSTM, Transformer, Autoencoder |
| Classify, with confidence and risk | Done | `app/ml/predict.py`: class, confidence %, risk 0-100, Critical/High/Medium/Low |
| Explainable AI outputs | Done | SHAP per request (`app/ml/explain.py`), model votes, anomaly score, feature importance |
| Preventive and mitigation recommendations | Done | `ACTIONS` in `app/ml/predict.py`, shown on every detection and alert, marked advisory |
| Hacker vs Defender training | Partly | Single-user: you attack in the Attack Lab, then defend on Security Events. The Academy has attack and defence sandboxes. There is no two-player mode. |
| Dashboard, alerts, reports, visualisations, admin controls | Done | Command Center, Security Events, Reports, Admin Panel |
| MySQL with indexing, retention, backup and recovery | Done | MySQL or SQLite (`setup-mysql.bat`), indexes in the models, retention and backups in the Admin Panel |
| Modular foundation for new attacks and models | Done | Attack types are data in `app/lab/engine.py` (`TARGETS`); models are listed in `app/ml/ensemble.py` |

## 2. Functional requirements (report 3.2)

### 3.2.1 User interface and authentication

| Requirement | Status | Where | Tests |
| --- | --- | --- | --- |
| Username/password authentication | Done | `app/services/auth_service.py`, `/login` | `tests/test_auth.py` |
| Session management, 30-minute timeout | Done | `user_sessions` table, `app/services/session_service.py`. Inactivity limit is set on the Admin Panel (default 30). | `tests/test_sessions.py` |
| Role-based access control | Done | `require_admin` in `app/dependencies.py`; roles trainee and admin | `tests/test_auth.py`, `tests/test_admin_panel.py` |
| Dashboard and navigation | Done | Command Center (`/`), sidebar (`app/navigation.py`) | `tests/test_gamification.py`, `tests/test_pages_and_security.py` |
| Administrator-controlled account creation and deletion | Done | Admin Panel → Users | `tests/test_admin_panel.py` |
| Password reset | Done | Admin Panel → Users → Reset password (temporary password, must be changed at next login); also `python -m app.cli reset-password` | `tests/test_sessions.py`, `tests/test_admin_panel.py` |

### 3.2.2 Attack simulation

| Requirement | Status | Where |
| --- | --- | --- |
| Brute Force, SQL Injection, XSS, DDoS | Done | `app/lab/engine.py` |
| Configure intensity, duration, target, payload | Done | Intensity 1-200 requests/s, duration 5-120 s, target per attack (e.g. search box or login form), payload chosen from the library or typed |
| Launch, progress monitoring | Done | Live counters, chart and event feed |
| Pause/resume, termination | Done | Run states: configured → ready → running ↔ paused → completed / terminated / failed |
| Attack history | Done | History list on `/lab/attack` |
| Scenario playback | Done | Replay timeline on the run page |

### 3.2.3 Data collection and management

| Requirement | Status | Where |
| --- | --- | --- |
| Capture network packets | Done, changed | Requests are captured at the web-server level. PCAP export (libpcap format, opens in Wireshark) is rebuilt from the captured requests (`app/lab/pcap.py`). |
| Collect system and application logs | Done | Practice-site access log; CyberGuard's own rotating log (`data/logs/cyberguard.log`); audit log |
| Aggregate multiple data sources | Done | Each request record (method, path, query, form body, status, timing) is combined with its behaviour context: this source's last 60 s and the whole site's last 10 s (`app/lab/collector.py`) |
| Validate collected data | Partly | Records come from the practice site in a fixed shape and are stored through typed database columns; the AI's input features are checked when the model is trained. There is no separate rejection step for malformed records. |
| Persist records in MySQL | Done | `network_data`, `detections`, `attack_runs` tables; MySQL or SQLite |
| Archive old data | Done | Admin Panel → Backups & data → Retention and archiving (`app/services/backup_service.py`) |
| Export CSV/JSON | Done | Run export (CSV, JSON, PCAP); alerts and audit log as CSV |
| Backup capabilities | Done | Admin Panel → Backups & data; automatic daily backup |

### 3.2.4 AI threat detection

| Requirement | Status | Where |
| --- | --- | --- |
| Preprocess data, extract features | Done | `app/ml/features.py`, `app/ml/dataset.py` |
| Autoencoder | Done | Trained on normal traffic only; flags unusual requests; anomaly threshold at the 99.5th percentile |
| LSTM | Done | Bidirectional LSTM over request bytes plus behaviour features (`app/ml/deep.py`) |
| Transformer | Done | Small Transformer encoder over request bytes (`app/ml/deep.py`) |
| Gradient Boosting | Done | scikit-learn HistGradientBoosting with a small parameter search |
| Ensemble prediction | Done | Weighted soft vote; weights chosen on held-out data (`app/ml/ensemble.py`). Model v3 weights: RF 0.1, GB 0.6, LSTM 0.1, Transformer 0.2 |
| Risk scores | Done | r = 100 × P(attack) × severity × intensity, 0-100 |
| Classify threats | Done | Normal, Brute Force, SQL Injection, XSS, DDoS, Other/Unknown (from the Autoencoder) |
| Confidence information | Done | Ensemble probability, per-model votes |

### 3.2.5 Explainable AI and analysis

| Requirement | Status | Where |
| --- | --- | --- |
| SHAP support | Done | SHAP values for every analysed request (`app/ml/explain.py`) |
| LIME support | Not built | SHAP covers the same need with exact values for tree models. See the notes. |
| Feature importance ranking | Done | AI Threat Intelligence page |
| Decision-path explanation | Done, changed | Per-request SHAP contributions plus each model's vote, in plain sentences |
| Anomaly visualisation | Done | Autoencoder score against its threshold |
| Confidence explanation | Done | Confidence and how it was computed, shown with each result |
| Recommendation generation, prioritisation, rationale | Done | Recommendations per attack type, most important first, next to the SHAP reasons; marked advisory (no automatic remediation, as the report requires) |

### 3.2.6 Alerting and response

| Requirement | Status | Where |
| --- | --- | --- |
| Generate alerts on detection | Done | `app/services/alert_service.py` |
| Severity Critical/High/Medium/Low | Done | Risk bands ≥80 / 60-79 / 40-59 / <40 |
| Persist alerts | Done | `alerts` table |
| Acknowledgement | Done | Security Events → alert → Acknowledge |
| Escalation for critical threats | Done | Critical alerts escalate automatically; administrators are notified |
| Dashboard notification | Done | Notification bell; live alert feed |
| Historical search and filtering | Done | Security Events filters: severity, type, status, source, date |

### 3.2.7 Reporting and visualisation

| Requirement | Status | Where |
| --- | --- | --- |
| Monitoring dashboard, real-time chart updates | Done | Security Events refreshes itself; run page charts update live |
| Attack timelines | Done | Security Events timeline; run replay |
| Risk heatmaps where geographic data exists | Not built | Simulated addresses come from reserved ranges with no geography. A risk distribution chart is shown instead. |
| Daily/weekly/monthly reports | Done | Reports page |
| PDF/CSV/HTML export | Done | Report downloads |
| Custom reports | Done | Custom date range, up to 366 days |
| Report scheduling | Done | Daily, weekly or monthly schedules |

### 3.2.8 System administration

| Requirement | Status | Where | Tests |
| --- | --- | --- | --- |
| User management | Done | Admin Panel → Users | `tests/test_admin_panel.py` |
| Role management | Done | Role per user; you cannot change your own; one active admin always remains | `tests/test_admin_panel.py` |
| Configuration | Done | Admin Panel → Settings (stored in `system_settings`); `.env` values shown read-only | `tests/test_admin_panel.py` |
| Database backup/restore | Done | Admin Panel → Backups & data | `tests/test_admin_panel.py` |
| Log management | Done | Admin Panel → Logs (audit log with filters and CSV; application log with level filter and download; rotation at 1 MB × 5) | `tests/test_admin_panel.py` |
| Performance monitoring | Done | Admin Panel → Overview: requests per minute, p50/p95/p99, slowest routes, memory, CPU, database size | `tests/test_admin_panel.py` |
| System health checks | Done | Admin Panel → Overview: database, migrations, disk, AI model, practice site, background jobs, backups, log file, maintenance mode | `tests/test_admin_panel.py` |
| Maintenance mode | Done | Settings → Maintenance mode: non-admins see a 503 page on pages, API calls, WebSockets and login | `tests/test_admin_panel.py` |

## 3. External interfaces (report 3.3)

| Requirement | Status | Where |
| --- | --- | --- |
| Login, dashboard, attack simulation, results, reports, admin views | Done | All pages listed above |
| Dashboard: navigation, alert feed, system status, key metrics, timeline, risk distribution | Done | Security Events |
| Attack interface: selection, intensity, duration, target, payload, launch/stop/reset, progress, event logs | Done | Attack Simulation Lab |
| REST endpoints: authentication, dashboard, attack launch/status, threats, reporting, administration | Done | `/api/auth`, `/api/dashboard`, `/api/lab`, `/api/alerts`, `/api/reports`, `/api/admin`. In development mode they are listed at `/docs`. |
| JSON API, PDF/CSV/HTML reports, PCAP captures, timestamped text logs | Done | As above |
| MySQL over TCP 3306 | Done | `setup-mysql.bat` |
| WebSocket (optional, Phase 2) | Done | CyberGuard Terminal uses a WebSocket |
| HTTP on Flask port 5000 | Done, changed | FastAPI on port 8000 (see the notes) |

## 4. Non-functional requirements (report 3.4)

| Requirement | Target | Measured / how | Status |
| --- | --- | --- | --- |
| Detection latency | < 5 s | Time from request to detection in the lab: about 0.4 s. One request analysed on its own: 0.6-1.0 s, including SHAP. | Done |
| Dashboard load | < 2 s | Command Center page 4-11 ms; dashboard data 26-29 ms; Security Events data 7-18 ms | Done |
| Standard report generation | < 10 s | Weekly whole-system report 19-52 ms; PDF download 20-67 ms | Done |
| Standard database queries | < 1 s | Alert search 4-7 ms; p95 of all requests is shown live on the Admin Panel | Done |
| Core memory | < 2 GB | About 1.0 GB with all AI models loaded, rising to about 1.5 GB after heavy lab runs | Done |
| 1000+ packets/s | 1000 packets/s | Not measured as packets. The lab is capped at 200 requests/s per run by design, so a laptop stays usable. | Partly |
| Password hashing (bcrypt) | bcrypt | Argon2id, the newer recommendation | Done, changed |
| RBAC, input sanitisation, audit logging | as stated | Pydantic validation on every API input; output escaped (`textContent` only); Content Security Policy; audit log of security and admin actions | Done |
| 30-minute inactivity timeout | 30 min | Default 30, adjustable 5-240 on the Admin Panel | Done |
| HTTPS, protected database connections | as stated | Runs on 127.0.0.1. `COOKIE_SECURE=true` for HTTPS deployments; the MySQL user has rights on its own database only. | Partly (HTTPS is a deployment step) |
| WCAG 2.1 AA, responsive | as stated | Keyboard-usable tabs and forms, labels on inputs, colour plus icons/text for status, every page checked at 390 px width | Partly (no formal audit) |
| Daily backups, restoration within one hour | as stated | Automatic daily backup; restore of the development database (38,161 rows) takes seconds | Done |
| PEP 8, modular design, Git, unit tests, external config, configurable logging, pinned dependencies | as stated | 221 automated tests pass on SQLite and on MariaDB (a MySQL-compatible server); `tests/test_migrations.py` checks the migrations match the models; `requirements.txt` fully pinned; `.env` plus Admin Panel settings; log level setting | Done |
| Windows 10/11 and Ubuntu | as stated | Developed and tested on Linux. Earlier versions ran on two Windows laptops (Python 3.11 and 3.13), and every pinned package has Windows builds for both. | Done (run this version once on Windows to confirm) |

## 5. Data entities (report 4.4)

| Report entity | Table(s) | Notes |
| --- | --- | --- |
| User | `users`, `user_profiles` | Profile holds XP, level and avatar |
| Session | `user_sessions` | Stores only a SHA-256 hash of the session id |
| Attack | `attack_runs` | Type, parameters, status, timings |
| Detection | `detections` | Class, confidence, risk score, risk band, model version, votes |
| Alert | `alerts` | Severity, status, acknowledgement, escalation, sources, notes |
| NetworkData | `network_data` | One row per captured request, with true label kept apart from the features |
| Report | `reports`, `report_schedules` | Saved report content and schedules |
| TrainedModel | `model_versions`, `ml_datasets` | Version, metrics, dataset fingerprint, active flag |
| (added) | `audit_logs`, `system_settings`, `notifications` | Audit trail, admin settings, user notifications |

## 6. Modules (report table 4.1)

| Module | Where |
| --- | --- |
| User Interface | `app/templates/`, `app/static/` |
| Attack Simulation | `app/lab/engine.py`, `app/services/lab_service.py` |
| Data Collection | `app/lab/target.py`, `app/lab/collector.py` |
| Preprocessing | `app/ml/features.py`, `app/ml/dataset.py` |
| AI Detection | `app/ml/train.py`, `deep.py`, `ensemble.py`, `predict.py` |
| Classification & Risk | `app/ml/predict.py` |
| XAI | `app/ml/explain.py` |
| Response & Recommendation | `ACTIONS` in `app/ml/predict.py`; alert actions in `app/services/alert_service.py` |
| Knowledge Base | Training Academy lessons (`content/academy/`) |
| Reports & Visualization | `app/services/report_service.py`, Security Events |
| Model Management | `app/services/ml_service.py`; Admin Panel → AI models. Analyst feedback for retraining is not built yet (see notes). |
| Administration | `app/services/admin_service.py`, `settings_service.py`, `backup_service.py`; `/admin` |

## 7. Measured detection results (model v3)

All data below is simulated traffic labelled by the simulator, except NSL-KDD, which is a public benchmark.

| Measure | Result |
| --- | --- |
| Ensemble accuracy on held-out test data | 99.53% |
| Ensemble macro F1 | 0.9957 |
| Hard test set (attacks disguised to look normal), accuracy | 96.22% |
| Autoencoder ROC-AUC (normal vs attack) | 0.92 |
| NSL-KDD benchmark (KDDTest+), Gradient Boosting accuracy | 79.3% |
| NSL-KDD Autoencoder ROC-AUC | 0.962 (detects 58% of attacks with 2.9% false alarms) |

Live Attack Lab runs:

| Attack | Attack requests caught | Normal shoppers wrongly flagged |
| --- | --- | --- |
| Brute force | 97.8% | 0% |
| SQL injection | 95% | 0% |
| XSS | 97.4% | 5% |
| Normal traffic only | not applicable | 6% |
| DDoS | about 68% | about 27% during the flood |

DDoS is the weakest. During a flood, real shoppers look similar to bots for a short time. This is a known limit and is discussed in the notes.
