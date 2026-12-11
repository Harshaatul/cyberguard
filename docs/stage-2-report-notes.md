# Notes for the Stage-II report

The Stage-I report described a plan. Building it taught us where the plan needed to change.
This file lists every difference between the Stage-I report and the system as built, with the
reason, so the Stage-II report can explain each one honestly. Each item is written so it can be
adapted into a "Design changes" or "Implementation" section.

For where each requirement is implemented, see `requirements-traceability.md`.

---

## 1. Technology choices that changed

### FastAPI instead of Flask (report 3.3.3, 3.5.2)

**Planned:** Flask 2.0+ on port 5000.
**Built:** FastAPI on Uvicorn, port 8000.

**Why:**
- FastAPI checks every API input against a typed schema (Pydantic) before our code runs. That is the "input sanitisation" requirement built into the framework.
- It generates the API documentation automatically at `/docs`.
- It supports WebSockets natively. The CyberGuard Terminal needs them, and the report lists WebSocket as a Phase-2 enhancement.

The layered architecture in report 4.1 is unchanged; only the framework in the application layer differs.

### Argon2 instead of bcrypt (report 3.4, Security)

**Planned:** bcrypt.
**Built:** Argon2id (through pwdlib).

**Why:** Argon2 won the Password Hashing Competition and is the current first recommendation of OWASP. It is "memory-hard": it uses a lot of memory per guess, which makes cracking with graphics cards much slower than bcrypt. The requirement's goal (passwords stored as slow, salted hashes) is met more strongly.

### SQLite by default, MySQL supported (report 3.5.1)

**Planned:** MySQL.
**Built:** the same code runs on SQLite (the default) or MySQL 8 / MariaDB.
- `setup-mysql.bat` creates the MySQL database and user, switches CyberGuard to it, and copies the existing data.
- Every automated test runs on both.

**Why:** a fresh laptop can run CyberGuard with no database server to install, which matters for demonstrations and for examiners. MySQL remains available for the multi-user lab deployment the report describes.

Two MySQL-specific fixes were needed and are worth mentioning:
- **Isolation level.** MySQL's default transaction isolation (REPEATABLE READ) hid fresh changes from long-running connections, so CyberGuard uses READ COMMITTED.
- **Decimal sums.** MySQL returns sums as decimals, which had to be converted before being saved as JSON in reports.

### Simulated attacks on a local practice site instead of Docker / VirtualBox (report 3.1, 4.1)

**Planned:** attacks executed inside virtual machines or containers, with traffic captured by Wireshark.
**Built:** "ShopLab", a small, deliberately vulnerable online shop that CyberGuard starts on 127.0.0.1:8080. The attack engine sends real HTTP requests to it:
- real SQL injection against a real in-memory SQL database;
- stored XSS through a review form;
- password guessing against the login;
- floods from many simulated bots.

**Why:**
- **Safety.** Nothing can leave the computer. The practice site listens on the loopback address only, and the simulated attacker addresses come from ranges reserved for documentation and testing (203.0.113.x, 198.18.x.x, 100.64.x.x).
- **Portability.** Docker on Windows needs virtualisation enabled in the BIOS and WSL 2, which many student laptops lack. A dependency that stops the project starting on an examiner's machine is a bigger risk than the realism it adds.
- **Ground truth.** Because CyberGuard generates the attacks, every request carries a true label. That label is stored separately and never shown to the AI, so detection accuracy can be measured exactly. Captured real traffic has no reliable labels.

**Honest limitation:** this is application-layer (HTTP) simulation, not packet-level network simulation. All four attack types in the report are web-application attacks, so the HTTP level is where they actually happen.

### PCAP rebuilt from captured requests, not live packet capture (report 3.2.3)

**Built:** every captured request can be exported as a standard `.pcap` file, which opens in Wireshark. The packets are rebuilt from the stored request records (IPv4 + TCP + the HTTP request).

**Why:**
- Live capture needs administrator rights and a capture driver (Npcap on Windows).
- The requests travel over the loopback interface, which Windows cannot capture without extra drivers.

Rebuilding gives the same file format and lets students practise Wireshark analysis. State clearly in the report that these packets are reconstructed, not captured off the wire.

### LIME not used (report 3.2.5)

**Built:** SHAP only.

**Why:**
- For tree models (Random Forest, Gradient Boosting), SHAP's TreeExplainer gives exact contributions quickly.
- LIME gives approximate explanations by sampling, and can give a different answer each time for the same request. For students, a stable explanation is more useful.
- Adding LIME would mean a second explanation that sometimes disagrees with the first, with no added capability.

### No geographic risk heatmap (report 3.2.7)

The report itself says "where geographic data is available". The simulated attacker addresses come from reserved ranges that have no location, so a map would be invented data. A risk-distribution chart and an attack timeline are shown instead. If real logs with public IP addresses are imported in future, a GeoIP database could add this.

## 2. AI and data: what we learned

### Training data

- **Attack strings** come from public security lists: SecLists, PayloadsAllTheThings and fuzzdb. Each file is pinned by its Git commit and its SHA-256 hash in `content/ml/sources.json`.
- **Normal text** comes from an English word list.
- **The behaviour around each request** (how fast, how many failures, how many addresses) is simulated. The report should say plainly that the behaviour data is simulated.
- **NSL-KDD** (from KDD99, report 3.1) is used as an independent benchmark, not mixed into training. It describes network connections, not web requests, so its features do not match ours. Training on it would teach the model the wrong things.

### The training–serving skew problem and its fix

The first live tests in the Attack Lab showed the model flagging 98% of ordinary shoppers as attacks.

**Cause:** in the training data, only attackers ever sent many requests per second. In the lab, busy real shoppers sometimes did too, so the model had learned "fast means attack". This is called training–serving skew: the data a model learns from differs from the data it sees in use.

**Fix:** the simulator now also produces busy but innocent sources (25% of normal and XSS training rows come with a heavy, legitimate concurrent source). After retraining, false alarms on normal traffic in brute-force runs fell to 0%.

This is a good example for the report's testing chapter: it was found by testing the whole system end to end, not by the model's test score, which was already above 99%.

### DDoS is the hardest class

Results:
- **Caught:** about 68% of DDoS requests.
- **False alarms:** about 27% of genuine shoppers during the flood. Brute force, SQL injection and XSS are each above 95% caught.

**Cause:** during a flood the whole site is overloaded, so for a short time a real shopper's request looks like a bot's: same pages, same moment, same slow responses. Telling them apart needs information our features do not have, such as long-term history per user or browser fingerprints.

**Mitigation built:** DDoS alerts are grouped into one "botnet" alert per simulation instead of one per address. The first version created 1,091 separate alerts for one attack, which would overwhelm an analyst.

### The "Other/Unknown" class

The report's class list includes Other/Unknown. It is implemented with the Autoencoder: a request the classifiers call normal, but which looks unlike any normal training traffic, is reported as unknown. The threshold is the 99.5th percentile of the Autoencoder's error on normal traffic (the 95th percentile for the NSL-KDD benchmark).

## 3. Features added beyond the Stage-I report

Built because the project needed them, not because the report asked for them:
- **Server-side sessions.** Login tokens are tied to a session record, so logging out, a password reset or an administrator can end a login immediately.
- **Forced password change** after an administrator reset.
- **Maintenance mode** that also blocks WebSocket connections and new logins.
- **Safety backup before every restore**, and restores refused when the backup comes from a different database version.
- **Self-protection rules** for administrators: no self-demotion or self-deletion, and at least one active administrator always remains.
- **Request timing** with p50 / p95 / p99 on the Admin Panel.
- **Gamified training:** Training Academy, CyberGuard Terminal, XP, levels and ranks. This supports the report's teaching motivation (section 1.2). (A Mission Center, badges, daily streaks and avatars were built earlier and then removed in December 2026 to keep the project close to the reported scope.)

## 4. Not built yet (candidates for future work)

| Item | Report | Why not yet |
| --- | --- | --- |
| Analyst feedback for retraining (mark an alert "false positive" and feed it to the next model) | Table 4.1, Model Management | Needs a review process so that wrong feedback does not poison the model |
| Two-player Hacker vs Defender mode | 1.3.2 | Current version is single-player: attack in the lab, defend in Security Events |
| HTTPS | 3.4 | A deployment step (certificate plus `COOKIE_SECURE=true`); not needed on 127.0.0.1 |
| 1000+ packets per second | 3.4 | The lab caps a run at 200 requests per second so a laptop stays usable |
| Formal WCAG 2.1 AA audit | 3.4 | Built with labels, keyboard access and text with every colour, but not audited |
| UNSW-NB15 dataset | 3.1 | NSL-KDD covers the benchmark role; UNSW-NB15 is larger and could be added the same way |

## 5. Numbers to quote (model v3, 10 December 2026)

**Test data**
- Ensemble: 99.53% accuracy, macro F1 0.9957.
- Hard test set (attacks disguised to look normal): 96.22%.
- Ensemble weights chosen on held-out data: Gradient Boosting 0.6, Transformer 0.2, Random Forest 0.1, LSTM 0.1.

**NSL-KDD benchmark (KDDTest+)**
- Gradient Boosting: 79.3% accuracy.
- Autoencoder: ROC-AUC 0.962.

**Live lab, attack requests caught**
- Brute force: 97.8%.
- SQL injection: 95%.
- XSS: 97.4%.
- DDoS: about 68%.

**Live lab, other**
- Time to first detection: about 0.4 s.

**Performance**
- Pages and API calls: 4-67 ms (all well under the report's 2 s and 10 s targets).
- Memory: about 1-1.5 GB with all models loaded (target: under 2 GB).
- Automated tests: 203, passing on SQLite and MariaDB.

**Wording for the report:** the 79.3% NSL-KDD figure is typical for that test set, because KDDTest+ deliberately contains attack types that are absent from the training set. It shows that the method also works on a recognised public dataset; it is not the main result.
