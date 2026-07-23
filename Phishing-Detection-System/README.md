# PhishGuard — AI-Powered Phishing Detection System

A full-stack web application that analyzes URLs and predicts whether they are
**legitimate** or **phishing**, using a machine learning model trained on
lexical/structural URL features, combined with live WHOIS and SSL checks for
extra context.

Built as a final-year cybersecurity / B.Tech portfolio project.

---

## Features

- 🔍 **Real-time URL scanning** — paste a URL, get an instant risk assessment
- 🤖 **Machine Learning core** — RandomForestClassifier trained on 22 lexical
  features (URL length, entropy, subdomain count, IP-based hosts, suspicious
  keywords, etc.)
- 📊 **Risk scoring (0–100)** with Safe / Suspicious / High Risk buckets,
  shown via an animated circular gauge and progress bars
- 🧭 **Dashboard** — live stats (total scans, safe vs phishing, model accuracy),
  recent scans table, and a Chart.js breakdown donut
- 📄 **Detailed result page** — prediction, risk score, detected features,
  human-readable reasons the URL was flagged, suggested precautions, WHOIS
  domain age/expiry, and SSL certificate status
- 🕘 **History module** — every scan stored in SQLite, with search, delete,
  and CSV export
- 🔌 **REST API** — `/api/scan` and `/api/batch_scan` JSON endpoints for
  programmatic / batch scanning
- 🛡️ **Vulnerability assessment** — live check of the site's actual TLS
  configuration and HTTP security headers (HSTS, CSP, X-Frame-Options,
  cookie flags, server fingerprinting, redirect chains), with a 0–100
  hardening score. Runs independently of the ML prediction, so it explains
  *why* a Safe URL is well-configured, or *what specifically* is missing on
  a risky one.
- 🦠 **Real threat-intelligence lookups** — optional integration with
  VirusTotal and Google Safe Browsing, showing genuine per-vendor
  malware/phishing verdicts when a URL has an existing record. This project
  never invents a "virus name" from URL text alone — see the note below.
- 🌗 **Dark/light mode**, responsive Bootstrap 5 UI, animated cards
- 🔒 **Security-first backend** — parameterized SQL (no SQL injection),
  Jinja2 autoescaping (no XSS), strict URL validation, graceful error handling

---

## Tech Stack

| Layer      | Technology                                   |
|------------|-----------------------------------------------|
| Backend    | Python, Flask                                 |
| ML         | Scikit-learn, Pandas, NumPy, Joblib           |
| Frontend   | HTML5, CSS3, Bootstrap 5, Chart.js, JavaScript|
| Database   | SQLite                                        |
| Context    | `python-whois` (domain age), `ssl`/`socket` (cert check), `tldextract` |

---

## Project Structure

```
Phishing-Detection-System/
│
├── app.py                     # Flask application & routes
├── requirements.txt
├── README.md
│
├── model/
│   ├── phishing_model.pkl     # Trained RandomForest model
│   ├── train_model.py         # Dataset generation + training + evaluation
│   ├── dataset.csv            # Generated labeled dataset (url, label)
│   └── metrics.json           # Saved accuracy/precision/recall/F1
│
├── utils/
│   ├── feature_extractor.py       # 22 lexical/structural URL features
│   ├── domain_checker.py          # WHOIS + SSL live lookups
│   ├── vulnerability_scanner.py   # Live TLS + HTTP security header assessment
│   ├── threat_intel.py            # Real vendor verdicts (VirusTotal / Google Safe Browsing)
│   └── url_analyzer.py            # Orchestrates prediction + risk score + reasons
│
├── database/
│   └── database.db            # SQLite scan history (auto-created)
│
├── templates/
│   ├── base.html
│   ├── index.html             # Dashboard
│   ├── result.html            # Scan result detail page
│   ├── history.html           # History + search + export
│   └── 404.html
│
└── static/
    ├── css/style.css
    └── js/main.js
```

---

## Installation

```bash
# 1. Clone / unzip the project, then enter the folder
cd Phishing-Detection-System

# 2. (Recommended) create a virtual environment
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt
```

## How to Run

```bash
# 1. Train the model (generates dataset.csv + phishing_model.pkl + metrics.json)
python model/train_model.py

# 2. Start the Flask app
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

> The SQLite database is created automatically on first run (`database/database.db`).

---

## Threat Intelligence Setup (optional)

**Why this needs a real API, and why it's optional:** a URL's text alone
cannot tell you "which virus" is behind it — that requires checking the URL
against real antivirus/security vendor engines. `utils/threat_intel.py`
does this honestly: if no key is configured, it clearly reports
`not_configured` on the result page instead of guessing. No malware family,
vendor name, or verdict is ever fabricated.

**VirusTotal** (real per-vendor detections, e.g. "Kaspersky: phishing"):
1. Create a free account: https://www.virustotal.com/gui/join-us
2. Copy your API key from your profile → API Key
3. `export VT_API_KEY="your-key-here"` (macOS/Linux) or `setx VT_API_KEY "your-key-here"` (Windows)
4. Free tier: ~4 requests/min, 500/day. This project only *reads* existing
   VirusTotal records for a URL — it does not submit your target URL for
   active scanning, so it never wastes quota "creating" a new scan.

**Google Safe Browsing** (real threat categories: MALWARE, SOCIAL_ENGINEERING, etc.):
1. Follow the setup guide: https://developers.google.com/safe-browsing/v4/get-started
2. `export GSB_API_KEY="your-key-here"`

Restart `python app.py` after setting either variable. Both are fully
independent — set one, both, or neither.

## Vulnerability Assessment

Unlike the threat-intel lookups, the vulnerability assessment (TLS protocol,
certificate expiry, HSTS/CSP/X-Frame-Options headers, cookie flags, server
banner, redirect chains) needs **no API key** — it live-checks the target
site directly and reports a 0–100 hardening score plus a findings list with
severities (`info` / `low` / `medium` / `high`). It runs on every scan
automatically and answers a different question than the ML prediction:
not "does this URL *look* like phishing" but "how well is this actual site
configured, security-wise" — useful context either way.

## REST API

**Single URL scan**
```bash
curl -X POST http://127.0.0.1:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url": "http://example-secure-login.tk/verify"}'
```

**Batch scan**
```bash
curl -X POST http://127.0.0.1:5000/api/batch_scan \
  -H "Content-Type: application/json" \
  -d '{"urls": ["https://github.com", "http://192.168.1.1/login.php"]}'
```

---

## Dataset Information

Real, verified phishing datasets (e.g. PhishTank, OpenPhish) generally require
a live network fetch to a third-party host at build/train time. To keep this
project fully self-contained and reproducible offline, `model/train_model.py`
**synthetically generates** a labeled dataset (`model/dataset.csv`) of
"legitimate-style" and "phishing-style" URLs, built from patterns that mirror
well-documented real-world phishing indicators — IP-literal hosts, brand
lookalikes (`paypa1`, `g00gle`), URL shorteners, excessive subdomains,
suspicious keywords, and high-entropy/long hostnames.

Because the two synthetic classes are cleanly separable by construction, the
reported validation metrics (see below) are near-perfect — this demonstrates
the pipeline works correctly, but **is not a claim about real-world
performance**. For production use, swap `build_synthetic_dataset()` in
`train_model.py` for a loader that reads a real labeled dataset (e.g. a
PhishTank export combined with a Tranco/Alexa top-sites list) into the same
`url,label` CSV format, then re-run training — the rest of the pipeline
(feature extraction, model, Flask app) needs no changes.

**Latest training run:**
See `model/metrics.json` for Accuracy / Precision / Recall / F1, and the
console output of `train_model.py` for the full confusion matrix and
per-feature importances.

---

## Security Notes

- All database queries use parameterized placeholders (`?`) — no string-built SQL.
- All template output is auto-escaped by Jinja2 — no raw HTML/JS injection from user input.
- URLs are validated against a structural regex before being processed.
- Errors (invalid URL, missing model, analysis failure) are caught and shown
  as flash messages rather than crashing the request.

---

## Future Improvements

- Swap the synthetic dataset for a real, continuously-updated phishing feed
- Add user authentication and a per-user history/admin dashboard
- Add browser-extension and email-attachment scanning modes
- Add QR-code phishing (quishing) detection
- Add scheduled re-training and model versioning
- Add PDF report export (in addition to the current print-to-PDF result view)

---

## Deployment

**Render / Railway**
1. Push this repo to GitHub.
2. Create a new Web Service, connect the repo.
3. Build command: `pip install -r requirements.txt && python model/train_model.py`
4. Start command: `gunicorn app:app` (add `gunicorn` to requirements.txt for production)

**PythonAnywhere**
1. Upload the project via the Files tab (or `git clone` from a console).
2. Create a virtualenv and `pip install -r requirements.txt`.
3. Run `python model/train_model.py` once from a Bash console to generate the model.
4. Configure a new Flask web app pointing at `app.py`, set the working directory
   to the project root, and reload.

---

## Author

Built as an educational cybersecurity portfolio project demonstrating applied
machine learning, secure web development practices, and full-stack Flask
architecture.
