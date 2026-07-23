"""
app.py
------
Main Flask application for the Phishing Detection System.

Routes
------
GET  /                 -> dashboard (stats + scan form + recent scans)
POST /scan              -> run a scan, save to DB, redirect to /result/<id>
GET  /result/<id>       -> detailed result page for a single scan
GET  /history           -> full scan history with search
POST /history/delete/<id> -> delete a single history record
GET  /history/export    -> download all history as CSV
POST /api/scan          -> JSON REST API: {"url": "..."} -> JSON result
POST /api/batch_scan     -> JSON REST API: {"urls": [...]} -> JSON list

Security notes
--------------
- All SQL uses parameterized queries (sqlite3 placeholders) -> no SQL injection.
- All user-supplied strings are escaped by Jinja2 autoescaping in templates -> no XSS.
- URL format is validated in utils.url_analyzer.is_valid_url before any processing.
- Invalid input never crashes the app: it is caught and shown as a flash message.
"""

import os
import csv
import io
import sqlite3
from datetime import datetime

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, g, jsonify, Response, abort
)

from utils.url_analyzer import analyze_url, InvalidURLError

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database", "database.db")
METRICS_PATH = os.path.join(BASE_DIR, "model", "metrics.json")

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-key-change-in-production")


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def get_db():
    """Open (or reuse) a per-request SQLite connection."""
    if "db" not in g:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            prediction TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_bucket TEXT NOT NULL,
            scanned_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def load_metrics():
    import json
    if os.path.exists(METRICS_PATH):
        with open(METRICS_PATH) as f:
            return json.load(f)
    return {"accuracy": None, "precision": None, "recall": None, "f1_score": None}


def save_scan(result: dict) -> int:
    db = get_db()
    cur = db.execute(
        "INSERT INTO scans (url, prediction, risk_score, risk_bucket, scanned_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            result["url"],
            result["prediction"],
            result["risk_score"],
            result["risk_bucket"],
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ),
    )
    db.commit()
    return cur.lastrowid


def get_stats() -> dict:
    db = get_db()
    total = db.execute("SELECT COUNT(*) AS c FROM scans").fetchone()["c"]
    safe = db.execute(
        "SELECT COUNT(*) AS c FROM scans WHERE prediction = 'Legitimate'"
    ).fetchone()["c"]
    phishing = db.execute(
        "SELECT COUNT(*) AS c FROM scans WHERE prediction = 'Phishing'"
    ).fetchone()["c"]
    return {"total": total, "safe": safe, "phishing": phishing}


# ---------------------------------------------------------------------------
# Routes - pages
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    db = get_db()
    recent = db.execute(
        "SELECT * FROM scans ORDER BY id DESC LIMIT 8"
    ).fetchall()
    stats = get_stats()
    metrics = load_metrics()
    return render_template("index.html", recent=recent, stats=stats, metrics=metrics)


@app.route("/scan", methods=["POST"])
def scan():
    url = request.form.get("url", "").strip()

    if not url:
        flash("Please enter a URL to scan.", "warning")
        return redirect(url_for("index"))

    try:
        result = analyze_url(url)
    except InvalidURLError:
        flash(f"'{url}' does not look like a valid URL. Please check the format.", "danger")
        return redirect(url_for("index"))
    except FileNotFoundError:
        flash("Model not found. Please run model/train_model.py first.", "danger")
        return redirect(url_for("index"))
    except Exception:
        flash("Something went wrong while analyzing this URL. Please try again.", "danger")
        return redirect(url_for("index"))

    scan_id = save_scan(result)
    return redirect(url_for("result", scan_id=scan_id))


@app.route("/result/<int:scan_id>")
def result(scan_id):
    db = get_db()
    row = db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if row is None:
        abort(404)

    # Re-run full analysis (features/reasons/whois/ssl) for display.
    # The DB only stores the compact summary used for history/stats.
    try:
        result_data = analyze_url(row["url"])
    except Exception:
        result_data = {
            "url": row["url"],
            "prediction": row["prediction"],
            "risk_score": row["risk_score"],
            "risk_bucket": row["risk_bucket"],
            "features": {},
            "reasons": ["Could not re-analyze this URL (it may no longer be reachable)."],
            "precautions": [],
            "whois": {"status": "unavailable"},
            "ssl": {"status": "unavailable"},
            "vulnerability": {"hardening_score": None, "findings": []},
            "threat_intel": {
                "virustotal": {"configured": False, "status": "not_configured", "detections": []},
                "safe_browsing": {"configured": False, "status": "not_configured", "threats": []},
            },
        }

    return render_template("result.html", r=result_data, scanned_at=row["scanned_at"])


@app.route("/history")
def history():
    db = get_db()
    q = request.args.get("q", "").strip()

    if q:
        rows = db.execute(
            "SELECT * FROM scans WHERE url LIKE ? ORDER BY id DESC",
            (f"%{q}%",),
        ).fetchall()
    else:
        rows = db.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()

    return render_template("history.html", rows=rows, q=q)


@app.route("/history/delete/<int:scan_id>", methods=["POST"])
def delete_history(scan_id):
    db = get_db()
    db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    db.commit()
    flash("Scan record deleted.", "success")
    return redirect(url_for("history"))


@app.route("/history/export")
def export_history():
    db = get_db()
    rows = db.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "URL", "Prediction", "Risk Score", "Risk Bucket", "Scanned At"])
    for row in rows:
        writer.writerow([row["id"], row["url"], row["prediction"], row["risk_score"],
                          row["risk_bucket"], row["scanned_at"]])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=scan_history.csv"},
    )


# ---------------------------------------------------------------------------
# Routes - REST API
# ---------------------------------------------------------------------------

@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()

    if not url:
        return jsonify({"error": "Missing 'url' field."}), 400

    try:
        result_data = analyze_url(url)
    except InvalidURLError as e:
        return jsonify({"error": str(e)}), 400
    except FileNotFoundError as e:
        return jsonify({"error": str(e)}), 500

    save_scan(result_data)

    # Strip large nested info for a lean API response.
    response = {
        "url": result_data["url"],
        "prediction": result_data["prediction"],
        "risk_score": result_data["risk_score"],
        "risk_bucket": result_data["risk_bucket"],
        "reasons": result_data["reasons"],
    }
    return jsonify(response), 200


@app.route("/api/batch_scan", methods=["POST"])
def api_batch_scan():
    data = request.get_json(silent=True) or {}
    urls = data.get("urls") or []

    if not isinstance(urls, list) or not urls:
        return jsonify({"error": "Provide 'urls' as a non-empty list."}), 400

    results = []
    for url in urls[:100]:  # simple safety cap per request
        url = str(url).strip()
        try:
            result_data = analyze_url(url)
            save_scan(result_data)
            results.append({
                "url": result_data["url"],
                "prediction": result_data["prediction"],
                "risk_score": result_data["risk_score"],
                "risk_bucket": result_data["risk_bucket"],
            })
        except InvalidURLError:
            results.append({"url": url, "error": "invalid URL"})
        except Exception:
            results.append({"url": url, "error": "analysis failed"})

    return jsonify({"results": results}), 200


@app.errorhandler(404)
def not_found(e):
    if os.path.exists(os.path.join(BASE_DIR, "templates", "404.html")):
        return render_template("404.html"), 404
    return "Not Found", 404


# Ensure the DB/table exist whether the app is started via
# `python app.py`, `flask run`, or a WSGI server like gunicorn.
init_db()

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
