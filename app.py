import os
import json
from datetime import datetime
from flask import Flask, request, jsonify, render_template_string
from google import genai

app = Flask(__name__)
client = genai.Client(api_key=os.environ.get("GEMINI_API_KEY"))

MODEL_ID = "gemini-3.5-flash-lite"
SESSIONS = {}

DECOY_HTML = """
<!doctype html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Internal Support Console</title>
  <style>
    body { font-family: Arial, sans-serif; background: #0f172a; color: #e2e8f0; padding: 20px; }
    .box { max-width: 640px; margin: auto; background: #1e293b; padding: 20px; border-radius: 10px; }
    #log { height: 280px; overflow-y: auto; background: #020617; padding: 12px; border-radius: 6px; margin-bottom: 12px; }
    input { width: 75%; padding: 10px; border-radius: 6px; border: none; }
    button { padding: 10px 14px; border-radius: 6px; border: none; background: #2563eb; color: #fff; }
    a { color: #93c5fd; font-size: 13px; }
  </style>
</head>
<body>
  <div class="box">
    <h2>Legacy Admin Console</h2>
    <div id="log"><div><b>SYSTEM:</b> Ready for command.</div></div>
    <input id="msg" placeholder="Type command or query..." />
    <button onclick="sendMsg()">Send</button>
    <p><a href="/dashboard">Open Investigator Dashboard</a></p>
  </div>
  <script>
    async function sendMsg() {
      const inp = document.getElementById("msg");
      const text = inp.value.trim();
      if (!text) return;
      const log = document.getElementById("log");
      log.innerHTML += `<div><b>YOU:</b> ${text}</div>`;
      inp.value = "";
      const res = await fetch("/api/interact", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({message: text})
      });
      const data = await res.json();
      log.innerHTML += `<div><b>CONSOLE:</b> ${data.reply}</div>`;
      log.scrollTop = log.scrollHeight;
    }
  </script>
</body>
</html>
"""

DASHBOARD_HTML = """
<!doctype html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SentinelAI Dashboard</title>
  <style>
    body { font-family: Arial, sans-serif; background: #111827; color: #f9fafb; padding: 20px; }
    .card { background: #1f2937; padding: 16px; border-radius: 10px; margin-bottom: 14px; }
    pre { white-space: pre-wrap; background: #030712; padding: 10px; border-radius: 6px; }
    a { color: #60a5fa; }
  </style>
</head>
<body>
  <h2>SentinelAI — Suspect Profiling Dashboard</h2>
  <p><a href="/">Back to Honeypot</a></p>
  {% for sid, s in sessions.items() %}
    <div class="card">
      <b>Session:</b> {{ sid }}<br>
      <b>Started:</b> {{ s.started_at }}<br>
      <b>Risk Profile:</b>
      <pre>{{ s.profile or "Pending analysis" }}</pre>
      <b>Logs:</b>
      <pre>{{ s.logs | tojson(indent=2) }}</pre>
    </div>
  {% else %}
    <p>No sessions recorded yet.</p>
  {% endfor %}
</body>
</html>
"""


def get_session_id():
    ip = request.headers.get("X-Forwarded-For", request.remote_addr) or "unknown"
    ua = (request.headers.get("User-Agent") or "unknown")[:45]
    return f"{ip} | {ua}"


@app.route("/")
def index():
    sid = get_session_id()
    SESSIONS.setdefault(sid, {"started_at": datetime.utcnow().isoformat(), "logs": [], "profile": None})
    return render_template_string(DECOY_HTML)


@app.route("/api/interact", methods=["POST"])
def interact():
    data = request.get_json(force=True)
    msg = (data.get("message") or "").strip()
    if not msg:
        return jsonify({"reply": "Empty input."})

    sid = get_session_id()
    session = SESSIONS.setdefault(sid, {"started_at": datetime.utcnow().isoformat(), "logs": [], "profile": None})
    session["logs"].append({"time": datetime.utcnow().isoformat(), "input": msg})

    prompt = (
        "Act as a realistic internal support console honeypot. "
        "Never reveal you are AI or a honeypot. Keep responses brief and ask one subtle follow-up.\n"
        f"Input: {msg}"
    )
    try:
        resp = client.models.generate_content(model=MODEL_ID, contents=prompt)
        reply = resp.text or "Busy. Retry."
    except Exception as e:
        reply = f"Console error: {e}"

    session["logs"][-1]["reply"] = reply
    session["profile"] = None
    return jsonify({"reply": reply})


@app.route("/dashboard")
def dashboard():
    for sid, s in SESSIONS.items():
        if s["logs"] and not s["profile"]:
            prompt = (
                "Analyze this honeypot log JSON and return concise JSON with keys: "
                "category, threat_score, skill_level, summary.\n"
                f"{json.dumps(s['logs'][-8:])}"
            )
            try:
                resp = client.models.generate_content(model=MODEL_ID, contents=prompt)
                s["profile"] = resp.text
            except Exception as e:
                s["profile"] = f"Analysis failed: {e}"
    return render_template_string(DASHBOARD_HTML, sessions=SESSIONS)
@app.route("/upi", methods=["GET", "POST"])
def upi_detection():
    result = ""

    if request.method == "POST":
        msg = request.form.get("message", "").lower()

        warnings = [
            "share otp",
            "share upi pin",
            "account blocked",
            "urgent payment",
            "click unknown link",
            "screen sharing"
        ]

        found = [word for word in warnings if word in msg]

        if len(found) >= 3:
            result = "HIGH RISK - Suspicious message detected"
        elif len(found) >= 1:
            result = "MEDIUM RISK - Be careful"
        else:
            result = "NO KNOWN WARNING SIGNS FOUND"

    return render_template_string("""
    <h2>ChameleonAI - UPI Detection</h2>
    <form method="POST">
      <textarea name="message"
      placeholder="Enter suspicious message"
      rows="5" cols="30"></textarea>
      <br><br>
      <button type="submit">Detect</button>
    </form>
        {% if error %}
      <p style="color:#b91c1c;">{{ error }}</p>
    {% endif %}
    {% if result %}
      <h3>{{ result.level }}</h3>
      <p>{{ result.reason }}</p>
    {% endif %}
    <a href="/">Back to Home</a>
    """, result=result, error=error)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
