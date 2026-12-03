import io
import os
import re
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (Flask, flash, jsonify, redirect, render_template, request,
                   send_file, session, url_for)
from gtts import gTTS
from werkzeug.security import check_password_hash, generate_password_hash

from checker import analyze

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key")
DB = "farmers.db"


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            phone TEXT UNIQUE NOT NULL, village TEXT, password TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS checks(
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER,
            url TEXT, level TEXT, score INTEGER, created TEXT);
        """)


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if "uid" not in session:
            return redirect(url_for("login"))
        return f(*a, **kw)
    return wrapper


@app.route("/")
def home():
    return redirect(url_for("dashboard" if "uid" in session else "login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form["name"].strip()
        phone = request.form["phone"].strip()
        village = request.form.get("village", "").strip()
        pw = request.form["password"]
        if not name or not re.fullmatch(r"[6-9]\d{9}", phone):
            flash("పేరు మరియు సరైన 10 అంకెల ఫోన్ నంబర్ ఇవ్వండి")
        elif len(pw) < 6:
            flash("పాస్‌వర్డ్ కనీసం 6 అక్షరాలు ఉండాలి")
        else:
            try:
                with db() as con:
                    con.execute("INSERT INTO users(name,phone,village,password) VALUES(?,?,?,?)",
                                (name, phone, village, generate_password_hash(pw)))
                flash("ఖాతా సిద్ధమైంది. ఇప్పుడు లాగిన్ అవ్వండి", "ok")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("ఈ ఫోన్ నంబర్‌తో ఇప్పటికే ఖాతా ఉంది")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        phone = request.form["phone"].strip()
        with db() as con:
            u = con.execute("SELECT * FROM users WHERE phone=?", (phone,)).fetchone()
        if u and check_password_hash(u["password"], request.form["password"]):
            session["uid"], session["name"] = u["id"], u["name"]
            return redirect(url_for("dashboard"))
        flash("ఫోన్ నంబర్ లేదా పాస్‌వర్డ్ తప్పు")
    return render_template("login.html")

@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        phone = request.form["phone"].strip()
        village = request.form["village"].strip().lower()
        pw = request.form["password"]
        with db() as con:
            u = con.execute("SELECT * FROM users WHERE phone=?", (phone,)).fetchone()
            if not u or not (u["village"] or "").strip():
                flash("ఈ వివరాలతో ఖాతా దొరకలేదు")
            elif u["village"].strip().lower() != village:
                flash("ఫోన్ నంబర్ లేదా గ్రామం పేరు సరిపోలలేదు")
            elif len(pw) < 6:
                flash("కొత్త పాస్‌వర్డ్ కనీసం 6 అక్షరాలు ఉండాలి")
            else:
                con.execute("UPDATE users SET password=? WHERE id=?",
                            (generate_password_hash(pw), u["id"]))
                flash("పాస్‌వర్డ్ మార్చబడింది. ఇప్పుడు లాగిన్ అవ్వండి", "ok")
                return redirect(url_for("login"))
    return render_template("forgot.html")






@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    with db() as con:
        history = con.execute(
            "SELECT url, level, created FROM checks WHERE user_id=? ORDER BY id DESC LIMIT 5",
            (session["uid"],)).fetchall()
    return render_template("dashboard.html", history=history)


@app.route("/check", methods=["POST"])
@login_required
def check():
    url = (request.get_json(silent=True) or {}).get("url", "").strip()
    if not url:
        return jsonify(error="లింక్ ఇవ్వండి"), 400
    result = analyze(url)
    with db() as con:
        con.execute("INSERT INTO checks(user_id,url,level,score,created) VALUES(?,?,?,?,?)",
                    (session["uid"], url[:500], result["level"], result["score"],
                     datetime.now().strftime("%d-%m-%Y %H:%M")))
    return jsonify(result)


@app.route("/tts")
@login_required
def tts():
    text = request.args.get("text", "")[:600]
    if not text:
        return "", 400
    try:
        buf = io.BytesIO()
        gTTS(text=text, lang="te").write_to_fp(buf)
        buf.seek(0)
        return send_file(buf, mimetype="audio/mpeg")
    except Exception:
        return "", 500


init_db()
if __name__ == "__main__":
    app.run(debug=True)
