import base64
import io
import json
import os
import sqlite3
from functools import wraps
import matplotlib
import matplotlib.pyplot as plt
from flask import Flask, jsonify, redirect, render_template_string, request, session, url_for
import security_utils

matplotlib.use("Agg")

with open("config.json", "r", encoding="utf-8") as config_bestand:
    CONFIG = json.load(config_bestand)

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or os.urandom(24)
DB_FILE = CONFIG["server"]["db_file"]


def get_db_connection():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def setup_database():
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS agent_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id TEXT NOT NULL,
        systeem TEXT,
        release TEXT,
        versie TEXT,
        machine TEXT,
        processor TEXT,
        ram INTEGER,
        cpu_stats REAL,
        cpu_tijd REAL,
        geheugen REAL,
        uptime INTEGER,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL
    );
    """)

    cursor.execute("SELECT * FROM users WHERE username = ?", ("admin",))
    if not cursor.fetchone():
        hashed_pw = security_utils.hash_password("welkom")
        cursor.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            ("admin", hashed_pw),
        )

    conn.commit()
    conn.close()


def genereer_grafieken(logs):
    chronologisch = list(reversed(logs))
    tijdstippen = [log["created_at"][-8:] for log in chronologisch]
    cpu_waarden = [log["cpu_stats"] for log in chronologisch]
    geheugen_waarden = [log["geheugen"] for log in chronologisch]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 3.8))
    fig.patch.set_facecolor("white")

    ax1.plot(tijdstippen, cpu_waarden, marker="o", color="#0056b3", linewidth=2)
    ax1.set_title("CPU Gebruik (%)")
    ax1.set_ylim(0, 100)
    ax1.grid(True, linestyle="--", alpha=0.5)
    ax1.tick_params(axis="x", rotation=45)

    ax2.plot(tijdstippen, geheugen_waarden, marker="s", color="#28a745", linewidth=2)
    ax2.set_title("Geheugen Gebruik (%)")
    ax2.set_ylim(0, 100)
    ax2.grid(True, linestyle="--", alpha=0.5)
    ax2.tick_params(axis="x", rotation=45)

    plt.tight_layout()

    buffer = io.BytesIO()
    plt.savefig(buffer, format="png")
    buffer.seek(0)
    afbeelding_base64 = base64.b64encode(buffer.getvalue()).decode("utf-8")
    plt.close(fig)

    return afbeelding_base64


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated_function


LOGIN_HTML = """
<!DOCTYPE html>
<html lang="nl">
<head>
    <meta charset="UTF-8">
    <title>Inloggen - Monitoring Dashboard</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background-color: #f4f6f9;
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
            margin: 0;
        }
        .login-box {
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            width: 320px;
        }
        h2 { margin-top: 0; color: #0056b3; text-align: center; }
        input {
            width: 100%;
            padding: 10px;
            margin: 10px 0;
            border: 1px solid #ccc;
            border-radius: 4px;
            box-sizing: border-box;
        }
        button {
            width: 100%;
            padding: 10px;
            background-color: #0056b3;
            color: white;
            border: none;
            border-radius: 4px;
            cursor: pointer;
            font-size: 16px;
        }
        button:hover { background-color: #004494; }
        .error { color: red; font-size: 14px; text-align: center; }
    </style>
</head>
<body>
    <div class="login-box">
        <h2>Monitoring Login</h2>
        {% if error %}<p class="error">{{ error }}</p>{% endif %}
        <form method="POST">
            <input type="text" name="username" placeholder="Gebruikersnaam" required>
            <input type="password" name="password" placeholder="Wachtwoord" required>
            <button type="submit">Inloggen</button>
        </form>
    </div>
</body>
</html>
"""


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        conn.close()

        if user and security_utils.verify_password(user["password_hash"], password):
            session["user"] = user["username"]
            return redirect(url_for("dashboard"))
        else:
            error = "Ongeldige gebruikersnaam of wachtwoord!"

    return render_template_string(LOGIN_HTML, error=error)


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))


@app.route("/metingen", methods=["POST"])
def receive_log():
    received_signature = request.headers.get("X-Signature")
    data = request.form.to_dict()

    if not data or "agent_id" not in data:
        return jsonify({"status": "error", "message": "Ongeldige data"}), 400

    if not security_utils.verify_signature(data, received_signature):
        return jsonify({"status": "unauthorized", "message": "Ongeldige digitale handtekening"}), 401

    conn = get_db_connection()
    cursor = conn.cursor()
    sql = """
    INSERT INTO agent_logs
    (agent_id, systeem, release, versie, machine, processor, ram, cpu_stats, cpu_tijd, geheugen, uptime)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    cursor.execute(
        sql,
        (
            data.get("agent_id"),
            data.get("systeem"),
            data.get("release"),
            data.get("versie"),
            data.get("machine"),
            data.get("processor"),
            data.get("ram"),
            data.get("cpu_stats"),
            data.get("cpu_tijd"),
            data.get("geheugen"),
            data.get("uptime"),
        ),
    )
    conn.commit()
    conn.close()

    return jsonify({"status": "success", "message": "Geverifieerde meting opgeslagen"}), 201


DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="nl">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="refresh" content="10">
    <title>Beveiligd Monitoring Dashboard</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; background-color: #f4f6f9; }
        .header { display: flex; justify-content: space-between; align-items: center; }
        .logout-btn { background: #dc3545; color: white; padding: 8px 15px; text-decoration: none; border-radius: 4px; }
        .agent-container {
            background: white;
            padding: 20px;
            margin-top: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 5px rgba(0,0,0,0.1);
        }
        h2 { margin-top: 0; color: #0056b3; }
        .grafiek-box { text-align: center; margin-bottom: 20px; }
        .grafiek-box img { max-width: 100%; height: auto; border: 1px solid #eee; border-radius: 4px; }
        table { width: 100%; border-collapse: collapse; margin-top: 10px; }
        th, td { border: 1px solid #ddd; padding: 8px 12px; text-align: left; font-size: 14px; }
        th { background-color: #0056b3; color: white; }
        tr:nth-child(even) { background-color: #f9f9f9; }
    </style>
</head>
<body>
    <div class="header">
        <h1>System Monitoring Dashboard (Ingelogd als: {{ user }})</h1>
        <a href="/logout" class="logout-btn">Uitloggen</a>
    </div>

    {% for agent_id, data in agents.items() %}
    <div class="agent-container">
        <h2>Agent Node: {{ agent_id }} (OS: {{ data['logs'][0]['systeem'] if data['logs'] else 'Unknown' }})</h2>

        <div class="grafiek-box">
            <img src="data:image/png;base64,{{ data['grafiek'] }}" alt="Live grafieken voor {{ agent_id }}">
        </div>

        <table>
            <thead>
                <tr>
                    <th>Tijdstip (UTC)</th>
                    <th>CPU (%)</th>
                    <th>Geheugen (%)</th>
                    <th>CPU Tijd (s)</th>
                    <th>Uptime (s)</th>
                    <th>Release</th>
                    <th>Machine</th>
                    <th>RAM (Bytes)</th>
                </tr>
            </thead>
            <tbody>
                {% for log in data['logs'] %}
                <tr>
                    <td>{{ log['created_at'] }}</td>
                    <td>{{ log['cpu_stats'] }}%</td>
                    <td>{{ log['geheugen'] }}%</td>
                    <td>{{ log['cpu_tijd'] }}s</td>
                    <td>{{ log['uptime'] }}s</td>
                    <td>{{ log['release'] }}</td>
                    <td>{{ log['machine'] }}</td>
                    <td>{{ log['ram'] }}</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>
    {% else %}
    <p>Nog geen agent gegevens beschikbaar in de database.</p>
    {% endfor %}
</body>
</html>
"""


@app.route("/")
@login_required
def dashboard():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM agent_logs ORDER BY created_at DESC LIMIT 150")
    all_logs = cursor.fetchall()
    conn.close()

    gegroepeerd = {}
    for log in all_logs:
        agent_id = log["agent_id"]
        if agent_id not in gegroepeerd:
            gegroepeerd[agent_id] = []
        if len(gegroepeerd[agent_id]) < 15:
            gegroepeerd[agent_id].append(dict(log))

    agents = {}
    for agent_id, logs in gegroepeerd.items():
        agents[agent_id] = {
            "logs": logs,
            "grafiek": genereer_grafieken(logs),
        }

    return render_template_string(DASHBOARD_HTML, agents=agents, user=session["user"])


if __name__ == "__main__":
    setup_database()
    app.run(
        host=CONFIG["server"]["host"],
        port=CONFIG["server"]["port"],
        debug=False,
    )

