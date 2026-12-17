import os
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

from flask import Flask, abort, flash, redirect, render_template, request, session, url_for

from analyzer import analyze_url
from content import EXAMPLES, QUESTIONS

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    DATABASE=Path(__file__).with_name("phishguard.db"),
    MAX_CONTENT_LENGTH=16 * 1024,
    SESSION_COOKIE_SAMESITE="Lax",
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    submitted_url TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    score INTEGER NOT NULL,
    checked_at TEXT NOT NULL,
    findings TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS quiz_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_name TEXT,
    score INTEGER NOT NULL,
    total INTEGER NOT NULL,
    completed_at TEXT NOT NULL
);
"""


def query(sql, params=()):
    """Run one statement, commit, close the connection and return any rows."""
    with closing(sqlite3.connect(app.config["DATABASE"])) as conn, conn:
        return conn.execute(sql, params).fetchall()


def init_db():
    with closing(sqlite3.connect(app.config["DATABASE"])) as conn:
        conn.executescript(SCHEMA)


def timestamp():
    return datetime.now().strftime("%d %b %Y, %I:%M %p")


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not secrets.compare_digest(sent.encode(), session.get("csrf_token", "").encode()) or not sent:
            abort(400, "Your form expired. Go back, refresh the page and try again.")


@app.after_request
def security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.route("/")
def index():
    return render_template(
        "index.html",
        total_scans=query("SELECT COUNT(*) FROM scans")[0][0],
        total_quizzes=query("SELECT COUNT(*) FROM quiz_results")[0][0],
        latest=query("SELECT submitted_url, risk_level, checked_at FROM scans ORDER BY id DESC LIMIT 5"),
    )


@app.post("/analyze")
def analyze():
    try:
        result = analyze_url(request.form.get("url", ""))
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("index"))

    findings = " | ".join(f"{f['title']}: {f['detail']}" for f in result["findings"])
    query(
        "INSERT INTO scans (submitted_url, risk_level, score, checked_at, findings) VALUES (?, ?, ?, ?, ?)",
        (result["submitted"], result["level"], result["score"], timestamp(), findings),
    )
    return render_template("result.html", result=result)


@app.route("/learn")
def learn():
    return render_template("learn.html", examples=EXAMPLES)


def grade_quiz(form):
    feedback = []
    for i, q in enumerate(QUESTIONS):
        selected = form.get(f"q{i}", -1, type=int)
        answered = 0 <= selected < len(q["options"])
        feedback.append({
            "question": q["q"],
            "correct": selected == q["answer"],
            "chosen": q["options"][selected] if answered else "Not answered",
            "answer": q["options"][q["answer"]],
            "explanation": q["why"],
        })
    score = sum(item["correct"] for item in feedback)
    return {"score": score, "total": len(QUESTIONS), "feedback": feedback}


@app.route("/quiz", methods=["GET", "POST"])
def quiz():
    result = None
    if request.method == "POST":
        result = grade_quiz(request.form)
        name = request.form.get("name", "").strip()[:40] or "Guest"
        query(
            "INSERT INTO quiz_results (user_name, score, total, completed_at) VALUES (?, ?, ?, ?)",
            (name, result["score"], result["total"], timestamp()),
        )
    return render_template("quiz.html", questions=QUESTIONS, result=result)


@app.route("/history")
def history():
    return render_template(
        "history.html",
        scans=query("SELECT submitted_url, risk_level, score, checked_at FROM scans ORDER BY id DESC LIMIT 30"),
        quizzes=query("SELECT user_name, score, total, completed_at FROM quiz_results ORDER BY id DESC LIMIT 15"),
    )


@app.route("/about")
def about():
    return render_template("about.html")


init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
