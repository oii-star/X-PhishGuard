# gateway.py
# the security gateway: kali sends {url, html} to /intercept,
# we analyze it, save it in the log (sqlite), and show the result on the user page
# version 3: new database (xphishguard.db), policy from the SOC, evidence, warm-up
import json
import time
from flask import Flask, request, jsonify, render_template_string

from explainer import analyze
import database

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 3 * 1024 * 1024   # refuse requests bigger than 3 MB


def defang(url):
    # make the link unclickable: http -> hxxp and . -> [.]
    return url.replace("http", "hxxp").replace(".", "[.]")


def warm_up():
    # the first shap call is slow (2.3 s in part 6), so we do it now before any real request
    start = time.time()
    test_page = "<html><title>t</title><form><input type='password'></form></html>"
    analyze("http://warmup.example/login", test_page)
    analyze("http://warmup.example/login", "")      # url-only model too
    print("warm-up done in", round((time.time() - start) * 1000), "ms")


@app.route("/intercept", methods=["POST"])
def intercept():
    data = request.get_json(silent=True)
    if not data or "url" not in data:
        return jsonify({"error": "send JSON with url and html"}), 400

    url = str(data["url"])[:2000]
    html = str(data.get("html", ""))

    # the SOC analyst chooses the policy, we read it on every request
    policy = database.get_policy()
    result = analyze(url, html, policy)
    database.save_event(request.remote_addr, url, result)

    print(request.remote_addr, "->", result["mode"], result["risk"], result["action"],
          result["probability"], "policy:", policy)
    return jsonify(result)


PAGE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta http-equiv="refresh" content="2">
  <title>X-PhishGuard</title>
  <style>
    body { font-family: Arial, sans-serif; background: #f2f2f2; margin: 30px; }
    .card { padding: 25px; border-radius: 10px; color: white; }
    .Low { background: #2e7d32; }
    .Medium { background: #ef8f00; }
    .High { background: #c62828; }
    .none { background: #777; }
    .url { font-family: monospace; background: rgba(0,0,0,0.25); padding: 6px; word-break: break-all; }
    .box { background: rgba(255,255,255,0.15); border-radius: 8px; padding: 10px 15px; margin-top: 12px; }
    h3 { margin: 4px 0; }
    table { border-collapse: collapse; width: 100%; margin-top: 25px; background: white; }
    td, th { border: 1px solid #ccc; padding: 6px; font-size: 14px; }
    .small { color: #555; font-size: 13px; }
  </style>
</head>
<body>
  <h2>X-PhishGuard - User Portal</h2>
  <p class="small">this page refreshes every 2 seconds</p>

  {% if last %}
    <div class="card {{ last['risk'] }}">
      {% if last['action'] == 'Block' %}
        <h1>BLOCKED - this page looks like phishing</h1>
      {% elif last['action'] == 'Warn' %}
        <h1>WARNING - be careful with this page</h1>
      {% else %}
        <h1>ALLOWED - this page looks safe</h1>
      {% endif %}
      <p class="url">{{ defang(last['url']) }}</p>
      <p>risk: <b>{{ last['risk'] }}</b> &nbsp; | &nbsp; phishing probability: <b>{{ last['probability'] }}</b>
         &nbsp; | &nbsp; checked: {{ last['mode'] }} &nbsp; | &nbsp; policy: {{ last['policy'] }}</p>

      <div class="box">
        <h3>What we found</h3>
        {% if evidence %}
          <ul>
            {% for e in evidence %}<li>{{ e }}</li>{% endfor %}
          </ul>
        {% else %}
          <p>nothing suspicious was found in the page itself</p>
        {% endif %}
      </div>

      <div class="box">
        <h3>Why the AI decided</h3>
        <ul>
          {% for r in reasons %}
            <li>{{ r['text'] }} {% if r['impact'] > 0 %}(raises risk){% else %}(lowers risk){% endif %}</li>
          {% endfor %}
        </ul>
      </div>
    </div>
  {% else %}
    <div class="card none"><h1>no traffic yet</h1></div>
  {% endif %}

  <table>
    <tr><th>time</th><th>url (defanged)</th><th>risk</th><th>action</th></tr>
    {% for row in rows %}
      <tr>
        <td>{{ row['time'] }}</td>
        <td class="small">{{ defang(row['url']) }}</td>
        <td>{{ row['risk'] }}</td>
        <td>{{ row['action'] }}</td>
      </tr>
    {% endfor %}
  </table>
</body>
</html>
"""


@app.route("/")
def portal():
    rows = database.last_events(10)

    last = None
    reasons = []
    evidence = []
    if rows:
        last = rows[0]
        reasons = json.loads(last["reasons"])[:3]
        evidence = json.loads(last["evidence"])[:4]

    return render_template_string(PAGE, last=last, reasons=reasons, evidence=evidence,
                                  rows=rows, defang=defang)


if __name__ == "__main__":
    database.init_db()
    warm_up()
    print("policy now:", database.get_policy())
    # 0.0.0.0 = listen on all network cards so kali and windows can reach us
    app.run(host="0.0.0.0", port=5000)
