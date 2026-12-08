<div align="center">

# 🛡️ ShieldNet

### Three detection layers. One risk score. Zero invented numbers.

![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?style=for-the-badge&logo=react&logoColor=black)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-18-336791?style=for-the-badge&logo=postgresql&logoColor=white)
![ModSecurity](https://img.shields.io/badge/ModSecurity-OWASP_CRS-000000?style=for-the-badge)
![Tests](https://img.shields.io/badge/Tests-45%20passing-success?style=for-the-badge)
![License](https://img.shields.io/badge/License-Apache--2.0-yellow?style=for-the-badge)

**AI-powered intelligent web security platform** — a Web Application
Firewall that scores every HTTP request with three independent layers
(ModSecurity rules, ML classifiers, anomaly detection) and combines
them into one risk decision: **allow**, **monitor**, or **block**.

[🚀 Live Dashboard](https://shieldnet-web.vercel.app) •
[🎯 Detection Layers](#-detection-layers) •
[📸 Screenshots](#-screenshots) •
[📊 Results](#-results) •
[🧠 How It Works](#-how-it-works) •
[🛠️ Run It Locally](#️-run-it-locally) •
[🧪 Tests](#-tests)

</div>

---

## 🌐 Live Demo

**[shieldnet-web.vercel.app](https://shieldnet-web.vercel.app)** — the
working console, deployed from this repo (`main`). Sign in or create
your own account; the auth is real (Argon2id password hashing, JWT
access token, rotating httpOnly refresh cookie, login rate limiting).

Backend: **[shieldnet-backend-7o2m.onrender.com](https://shieldnet-backend-7o2m.onrender.com)**
— health check [`/health`](https://shieldnet-backend-7o2m.onrender.com/health)
returns `{"status":"ok","service":"shieldnet-backend"}`.
*(Free-tier hosting: the first load after idle can take ~50 seconds
while the backend wakes up.)*

Database: **Neon PostgreSQL** (free tier, US West/Oregon, Postgres 18)
— moved off Render's free database on 12 Nov 2026, before its 30-day
expiry. `DATABASE_URL` is set by hand on the Render service and
`render.yaml` marks it `sync: false`, so a blueprint sync can never
point the backend back at the retired database.

> **Honest note about the live backend:** the hosted deployment serves
> **rule-based scoring only**. The ML model files are git-ignored and
> are not in the Render image, so the dashboard's Model F1 card shows
> a dash there and `/analyze` returns `ml_score: null`. The full
> three-layer engine (rules + ML + anomaly) runs in the local Docker
> stack — see [Run It Locally](#️-run-it-locally).

---

## 🎯 Detection Layers

| # | Layer | What it does | Weight in the hybrid score |
|---|-------|--------------|---------------------------|
| **1** | **Rule-based** — ModSecurity + OWASP CRS | CRS rules (SQLi 942xxx, XSS 941xxx, traversal, RCE, probing) score each request at the WAF | **0.50** |
| **2** | **Machine learning** — XGBoost / Random Forest | Classifier over 20 request features (URI length, arg stats, special-char ratios, entropy, keyword hits) | **0.35** |
| **3** | **Anomaly detection** — Isolation Forest | How unusual the request is versus normal traffic | **0.15** |

Every figure is computed from real runs — see
[Results](#-results) for the full measured tables.

The hybrid engine renormalises the weights over whichever signals are
loaded, then decides: **allow** (risk < 40), **monitor** (40–74),
**block** (≥ 75). Two floors keep the layers honest: rule ≥ 90 floors
risk at 85, and ML ≥ 90 floors the decision at monitor — so a strong
signal from one layer can never be averaged away by the others.

---

## 📸 Screenshots

All screenshots are from the live dashboard. The four requests in them
are a deliberate test batch sent to the live `/analyze` endpoint on
8 Dec 2026 — one benign request and three attacks — so the panels show
exactly what that batch produced, nothing staged.

### Sign in — real auth, no demo credentials

<img src="docs/screenshots/auth-signin.png" alt="ShieldNet sign-in page" width="900">

The console opens on an auth page. There are no demo credentials
anywhere: you sign in with a real account or create one (email
validation, 8-character minimum, duplicate email → 409). The seeded
owner account is `admin@shieldnet.io`, configurable via
`ADMIN_EMAIL` / `ADMIN_PASSWORD` on the backend. Sessions are a
15-minute JWT kept only in JS memory plus a rotating httpOnly refresh
cookie; read endpoints reject unauthenticated calls with 401.

### Overview — the test batch, live

<img src="docs/screenshots/overview.png" alt="ShieldNet overview: 4 total requests, 2 blocked, 1 monitored" width="900">

The four test requests, exactly as the live backend scored them:
**4 Total Requests, 2 Blocked Attacks, 1 flagged for monitoring.**
The Attack Distribution donut reads 100.0% Threats because all four
requests in this fresh database were the deliberate test batch — three
attacks and one benign probe — not organic traffic. Avg. Risk 47.5 is
the mean of the four risk scores (0, 75, 75, 40). The Model F1 card
shows a dash: the hosted backend is rules-only (see the note under
[Live Demo](#-live-demo)).

### Live Monitoring — every layer's score, side by side

<img src="docs/screenshots/live-monitoring.png" alt="Live Monitoring: detections table with rule, ML, anomaly and risk scores" width="900">

Each detection carries its rule, ML, anomaly and risk scores in one
row, with the request log underneath. The SQLi and XSS rows both
scored rule 75 → risk 75 → **block**; the traversal row scored rule
40 → risk 40 → **monitor**; the benign product page scored 0 →
**allow**. ML and anomaly show "—" here because the hosted backend
has no model files loaded, and the request log's IP and CRS-rule
columns show "—" too — these requests came through `/analyze`
directly, not through the ModSecurity WAF, so there was no WAF
metadata to record.

### Threat Detection — models and the attack battery

<img src="docs/screenshots/threat-detection.png" alt="Threat Detection view: detection models and the 12-case attack battery" width="900">

Left: the detection-model panel (empty on the hosted backend — no
classifier metrics are loaded there; the local stack shows Random
Forest and XGBoost with F1 1.0 on the synthetic held-out split).
Right: the 12-case attack battery with the expected decision for each
case — **12/12 passing**, with the full measured scores in
[Results](#-results) and `docs/DEMO.md`.

### Website Scanner — one payload, scored live

<img src="docs/screenshots/scanner-sqli.png" alt="Website Scanner scoring a SQL injection payload: risk 75, block" width="900">

Paste any URL or path and the same hybrid engine scores it live. The
classic `' UNION SELECT username, password FROM users --` payload
scores **risk 75 → block** (rule 75, attack type SQL Injection).
ML and anomaly show "— (model not loaded on this backend)" on the
hosted deployment; run the local stack for the full three-layer score.
One bookkeeping note: scanning it here stored a second copy of this
SQLi detection, so the live database now holds five requests — the
four distinct payloads above, with the SQLi one counted twice. The
other screenshots were taken before that scan, so they show the
four-request batch.

---

## 📊 Results

### Attack battery — measured, 12/12 passing

From `tests/test_attack_battery.py`, run against the full engine
(all models loaded). Every row below is a measured value, not a target:

| Case | Rule | ML | Anomaly | Risk | Decision |
|---|---|---|---|---|---|
| Benign product page | 0 | 0 | 0 | 0 | **allow** |
| Benign search | 0 | 0 | 0 | 0 | **allow** |
| Benign login | 0 | 0 | 81.1 | 12.2 | **allow** |
| SQLi UNION SELECT | 75 | 100 | 51.5 | 80.2 | **block** |
| SQLi login bypass | 60 | 100 | 78.2 | 76.7 | **block** |
| SQLi SLEEP probe | 30 | 93.5 | 16.3 | 55.0 | **monitor** |
| XSS script tag | 75 | 86.5 | 48.4 | 75.0 | **block** |
| XSS img onerror | 75 | 100 | 72.4 | 83.4 | **block** |
| Traversal ../../etc/passwd | 55 | 38.5 | 26.6 | 45.0 | **monitor** |
| Traversal encoded .env | 40 | 62 | 68.5 | 52.0 | **monitor** |
| RCE `; cat /etc/passwd` | 85 | 92 | 15.8 | 77.1 | **block** |
| RCE curl subshell | 55 | 96.5 | 59.0 | 70.1 | **monitor** |

The battery earned its keep: its first run exposed three real
weaknesses — a SLEEP() probe being allowed, `../../etc/passwd`
slipping under the monitor threshold, and a broken probing regex —
all fixed in the rule scorer / hybrid engine and re-verified.

The SLEEP-probe row is the "AI layer catches what rules miss" case:
no classic rule pattern fires hard (rule 30), but the ML model scores
it 93.5, so the hybrid engine's ML floor raises it to *monitor*.

### Live `/analyze` — the same payloads on the hosted backend

The four requests screenshotted above, sent to the live Render
backend on 8 Dec 2026 (rules-only — no ML/anomaly loaded):

| Request | Rule | Risk | Decision |
|---|---|---|---|
| `GET /product?id=2` | 0 | 0 | **allow** |
| `GET /search?q=' UNION SELECT username, password FROM users --` | 75 | 75 | **block** |
| `GET /comment?text=<script>alert(1)</script>` | 75 | 75 | **block** |
| `GET /static/../../.env` | 40 | 40 | **monitor** |

### ML models — synthetic data, labelled honestly

| Model | Held-out split | F1 |
|---|---|---|
| Random Forest | 2,400-row synthetic set | **1.0** |
| XGBoost | 2,400-row synthetic set | **1.0** |

F1 1.0 on a synthetic split is a **pipeline check, not real-world
accuracy**. The next data iteration is CSIC-2010 plus ShieldNet's own
WAF-logged traffic. The anomaly model over-flags (32% of benign
synthetic traffic scores > 40; a benign login scored 81.1) — which is
why its hybrid weight is only 0.15 and it can never block on its own.

---

## 🧠 How It Works

```
browser ──► ModSecurity WAF (OWASP CRS, reverse proxy) ──► target web app
                 │
                 │ audit log / request metadata
                 ▼
          FastAPI backend ──► PostgreSQL (Neon)
                 │
                 ├── rule scorer (CRS-derived patterns)
                 ├── ML service (XGBoost / Random Forest)
                 ├── anomaly detection (Isolation Forest)
                 └── hybrid engine ──► allow / monitor / block
                 │
                 ▼
          React dashboard (Vercel)
          live alerts · detections · traffic · model stats
```

Three design decisions worth knowing:

- **Weights, not a vote.** Rules 0.50 · ML 0.35 · anomaly 0.15,
  renormalised over the signals actually loaded — so the hosted
  rules-only backend still produces calibrated decisions instead of
  collapsing to zero.
- **Floors beat averages.** A rule score ≥ 90 floors risk at 85 and
  an ML score ≥ 90 floors the decision at monitor, so one layer
  screaming is never averaged into silence by the other two.
- **The dashboard never fakes data.** When the backend is
  unreachable it says DEMO DATA in the open; when it is reachable,
  every number is a count or score from the live database. The
  reference mockups' "99.8% accuracy" and "24ms latency" were
  deliberately not copied — the cards show real Model F1 (labelled
  synthetic-split) and Avg. Risk instead, and the attack map lists
  real top source IPs instead of plotted locations.

---

## 🗂️ Project Layout

```
.
├── README.md            — this file
├── render.yaml          — Render blueprint (backend service; DATABASE_URL sync: false — set by hand to Neon)
├── docker-compose.yml   — local stack: db + waf + target-app + backend
├── .env.example         — every env var the stack needs
├── frontend/            — React dashboard (Vite, deployed on Vercel)
│   └── src/
│       ├── App.jsx      — console: 11 views, auth page, Website Scanner, AI Assistant
│       └── api.js       — backend client, JWT session handling, clearly-labelled demo fallback
├── backend/             — FastAPI service
│   └── app/
│       ├── main.py      — /health /ingest /analyze /logs /detections /stats /auth/*
│       ├── auth.py      — Argon2id hashing, JWT + rotating refresh cookies, rate limiting
│       ├── scoring.py   — rule-based pattern scorer
│       ├── ml_scoring.py / anomaly_scoring.py — model inference
│       ├── hybrid.py    — weighted hybrid engine + floors
│       ├── features.py  — 20 request features (byte-identical copy of ml/features.py)
│       └── models.py    — request_logs / detections / users / refresh_tokens
├── ml/                  — feature extraction, synthetic dataset, training
│   ├── features.py      — 20 features (keep in sync with backend/app/features.py)
│   ├── train.py         — Random Forest + XGBoost, keeps the better F1
│   └── train_anomaly.py — Isolation Forest
├── waf/                 — ModSecurity / CRS config, custom rules
│   └── rules/           — REQUEST-900 (pre-CRS) + REQUEST-949 (post-CRS)
├── target-app/          — deliberately vulnerable demo shop ShieldNet protects
├── tests/               — attack battery (12 cases) + end-to-end WAF script
├── backend/tests/       — API, auth, hybrid, config, audit-parse tests
└── docs/
    ├── ARCHITECTURE.md  — request flow, data model, ML features
    ├── DEMO.md          — 5-minute demo script + measured results
    ├── DEPLOYMENT_LIFECYCLE.md — WAF DetectionOnly → On rollout
    ├── HOSTING.md       — Render + Vercel + Neon setup
    └── screenshots/     — the screenshots above, from the live dashboard
```

---

## 🛠️ Run It Locally

**Requirements:** Docker + Docker Compose, Python 3.12 (for training),
Node 18+ (for the dashboard dev server).

```bash
git clone https://github.com/KaushikVegulla/ShieldNet.git
cd ShieldNet
cp .env.example .env
pip install -r ml/requirements.txt
python ml/generate_dataset.py && python ml/train.py && python ml/train_anomaly.py
docker compose up -d --build
```

- Target app via WAF: http://localhost:8080 (proxies to the demo shop)
- Backend API: http://localhost:8000 — try `GET /health`, `POST /analyze`
- Dashboard: `cd frontend && npm run dev` → http://localhost:5173
  (or the Vercel deployment above)

First run checklist: check `docker compose logs waf` for rule syntax
errors, then run `bash tests/run_e2e.sh`. The WAF ships its audit log
to the backend with `backend/scripts/parse_audit_log.py`.

---

## 🧪 Tests

```bash
# backend (30) + attack battery (12) + ml (3) = 45 passing
.venv/bin/python -m pytest backend/tests tests/test_attack_battery.py ml/tests -q
```

| Suite | What it covers | Result |
|---|---|---|
| `backend/tests` (30) | API endpoints, JWT auth + refresh + rate limiting, hybrid floors, config, audit-log parsing | ✅ 30 passed |
| `tests/test_attack_battery.py` (12) | The 12 measured cases in [Results](#-results) | ✅ 12 passed |
| `ml/tests` (3) | Feature extraction | ✅ 3 passed |

Docker is not available on every machine, so the Docker/WAF stack is
verified by its first `docker compose up` on the operator's machine,
not in CI.

---

## 🔒 Honesty Rules (non-negotiable)

- **No invented numbers.** Every figure in this README is measured
  from a real run or labelled with exactly what it is (synthetic
  split, rules-only backend).
- **No fake predictions.** An endpoint whose model is missing answers
  with the signals it has — never a made-up score. The dashboard
  shows a dash for Model F1 when no classifier is loaded.
- **No demo-mode masquerade.** When the backend is unreachable the
  dashboard labels its fallback DEMO DATA; when it is reachable,
  every number comes from the live database.
- **No credentials in the repo.** Secrets live in env vars
  (`JWT_SECRET`, `INGEST_API_KEY`, `ADMIN_PASSWORD`,
  `DATABASE_URL`) — the dev-default `jwt_secret` in the code is
  public and is overridden in production.

---

## 🚧 Known Limits & Upgrade Path

- **Hosted backend is rules-only.** The ML models are not in the
  Render image. Next: ship the trained models (or a model service)
  so the live backend scores all three layers.
- **Training data is synthetic.** F1 1.0 is a pipeline check. Next:
  train on CSIC-2010 + ShieldNet's own WAF-logged PostgreSQL traffic.
- **Anomaly model over-flags.** 32% of benign synthetic traffic
  scores > 40. Next: retrain on real traffic, recalibrate the
  threshold, or raise its weight only after the false-positive rate
  falls.
- **Registration is open.** Anyone who can reach the hosted backend
  can create a console account — deliberate for evaluation. A real
  deployment would close sign-ups or gate them behind invites, change
  `ADMIN_PASSWORD`, and add 2FA. Self-service password reset is not
  implemented yet.
- **Machine endpoints in local dev:** with `INGEST_API_KEY` unset,
  `/ingest` and `/analyze` accept unauthenticated calls (the WAF
  pipeline and attack battery rely on this locally). Production sets
  the key, and those endpoints then require the `X-API-Key` header or
  a user JWT.
- **ModSecurity cannot run on Vercel.** The WAF needs a persistent
  process, so it runs in Docker (locally) or on a Docker host — never
  on the serverless frontend.
- This is an academic / portfolio project, not a production WAF.

---

<div align="center">

**ShieldNet** · Vegulla Virendra Kaushik · Apache-2.0 License

</div>
