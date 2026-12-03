import json
import os
import re
from pathlib import Path

import flask
from flask import Flask, make_response, render_template_string, request, send_from_directory

from pipeline import RUNS_DIR, run_audit
from url_guard import check_url

app = Flask(__name__)


@app.before_request
def _check_host_and_origin():
    try:
        host = request.host
    except Exception:
        host = ""
    if host not in ("127.0.0.1:5055", "localhost:5055"):
        return flask.abort(403)
    try:
        method = request.method
        has_origin = "Origin" in request.headers
        origin = request.headers.get("Origin", "")
    except Exception:
        return None
    if method == "POST" and has_origin:
        if origin not in ("http://127.0.0.1:5055", "http://localhost:5055"):
            return flask.abort(403)
    return None


CSS = """
body { font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: #f4f6f8; color: #1a1a1a; margin: 0; padding: 16px; line-height: 1.5; }
.container { max-width: 1100px; margin: 0 auto; }
.card { background: #ffffff; border-radius: 12px; box-shadow: 0 2px 10px rgba(0,0,0,0.12); padding: 18px; margin: 16px 0; }
h1 { font-size: 34px; }
h2 { font-size: 24px; }
.verdict { font-size: 36px; font-weight: 700; }
input[type="text"] { width: 100%; padding: 10px; border: 1px solid #555555; border-radius: 8px; box-sizing: border-box; margin: 8px 0; }
button { background: #0b5ed7; color: #ffffff; border: 0; border-radius: 8px; padding: 10px 18px; cursor: pointer; font-size: 16px; }
button:disabled { background: #6c757d; cursor: not-allowed; }
.error { color: #b00020; font-weight: 700; }
.summary-bar { display: flex; flex-wrap: wrap; gap: 16px; }
.summary-bar div { background: #eef2f7; border-radius: 8px; padding: 10px; }
.badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-weight: 700; color: #ffffff; }
.badge-SUPER_HIGH { background-color: red; color: #ffffff; }
.badge-MEDIUM { background-color: orange; color: #1a1a1a; }
.badge-LOW { background-color: gray; color: #ffffff; }
.badge-broken { background-color: red; color: #ffffff; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; }
.shot-img { max-height: 420px; width: 100%; object-fit: contain; background: #dddddd; }
pre { background: #111111; color: #ffffff; padding: 14px; border-radius: 8px; overflow: auto; }
details { margin: 10px 0; }
footer { margin: 24px 0; color: #333333; }
@media (max-width: 600px) { h1 { font-size: 26px; } .verdict { font-size: 28px; } }
"""

START_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Website QA Auditor Lite</title>
<style>""" + CSS + """</style>
</head>
<body>
<div class="container">
<h1>Website QA Auditor Lite</h1>
<p>Code measures. Muse Ember judges and summarizes. Ember never invents findings.</p>
{% if error %}<p class="error">{{ error }}</p>{% endif %}
<div class="card">
<form method="post" action="/audit" id="audit-form">
<label for="url">Website URL</label>
<input type="text" id="url" name="url" placeholder="https://example.com" required>
<button type="submit" id="run-btn">Run audit</button>
</form>
<div id="status" style="display:none;">Auditing... measuring, taking 6 screenshots, asking Ember <span id="seconds">0</span> seconds</div>
</div>
<div class="card">
<p>Built-in flawed demo page: http://127.0.0.1:5055/demo-broken/</p>
<form method="post" action="/audit">
<input type="hidden" name="url" value="http://127.0.0.1:5055/demo-broken/">
<button type="submit">Audit demo page</button>
</form>
<p><a href="http://127.0.0.1:5055/demo-broken/">http://127.0.0.1:5055/demo-broken/</a></p>
</div>
</div>
<script>
document.getElementById("audit-form").addEventListener("submit", function() {
  var btn = document.getElementById("run-btn");
  btn.disabled = true;
  var status = document.getElementById("status");
  status.style.display = "block";
  var start = Date.now();
  var el = document.getElementById("seconds");
  setInterval(function() { el.textContent = Math.floor((Date.now() - start) / 1000); }, 1000);
});
</script>
</body>
</html>"""

REPORT_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Website QA Auditor Lite</title>
<style>""" + CSS + """</style>
</head>
<body>
<div class="container">
<h1>Website QA Auditor Lite</h1>
<p><a href="/">New audit</a></p>
<h2>{{ url }}</h2>
<div class="card summary-bar">
<div>Total seconds: {{ "%.2f"|format(elapsed_seconds) }}</div>
<div>Ember cost: ${{ "%.4f"|format(ember_cost_usd) }}</div>
<div>Ember calls: {{ ember_calls }}</div>
<div>Model: {{ model }}</div>
<div>Measure: {{ "%.2f"|format(step_measure) }} seconds</div>
<div>Vision: {{ "%.2f"|format(step_vision) }} seconds</div>
<div>Report: {{ "%.2f"|format(step_report) }} seconds</div>
</div>
<div class="lang-switch">
<button type="button" id="btn-en" onclick="showLang('en')">English</button>
<button type="button" id="btn-es" onclick="showLang('es')">Espanol</button>
</div>
<div id="report-en">
<h2 class="verdict">{{ reports.en.verdict }}</h2>
<div class="card">
<h3>Repair or rebuild</h3>
<p>Recommendation: {{ facts.recommendation }}</p>
<p>Repair total: ${{ "%.2f"|format(facts.repair_total_low_usd) }} - ${{ "%.2f"|format(facts.repair_total_high_usd) }}</p>
<p>Rebuild: ${{ "%.2f"|format(facts.rebuild_low_usd) }} - ${{ "%.2f"|format(facts.rebuild_high_usd) }}</p>
<p>{{ reports.en.repair_or_rebuild }}</p>
</div>
{% for finding in reports.en.findings %}
<div class="card">
<span class="badge badge-{{ finding.severity }}">{{ finding.severity }}</span>
<h3>{{ finding.title }}</h3>
<p>{{ finding.plain }}</p>
<p><strong>How to fix:</strong> {{ finding.fix_simple }}</p>
<p>Rough cost to fix: ${{ "%.2f"|format(finding.cost_low_usd) }} - ${{ "%.2f"|format(finding.cost_high_usd) }}</p>
<details><summary>Technical detail</summary><p>{{ finding.fix_technical }}</p><p>{{ finding.fact }}</p></details>
</div>
{% endfor %}
<h3>Fix this first</h3>
<p>{{ reports.en.first_fix }}</p>
<h3>What is fine</h3>
<ul>{% for item in reports.en.whats_fine %}<li>{{ item }}</li>{% endfor %}</ul>
</div>
<div id="report-es" style="display:none;">
<h2 class="verdict">{{ reports.es.verdict }}</h2>
<div class="card">
<h3>Repair or rebuild</h3>
<p>Recommendation: {{ facts.recommendation }}</p>
<p>Repair total: ${{ "%.2f"|format(facts.repair_total_low_usd) }} - ${{ "%.2f"|format(facts.repair_total_high_usd) }}</p>
<p>Rebuild: ${{ "%.2f"|format(facts.rebuild_low_usd) }} - ${{ "%.2f"|format(facts.rebuild_high_usd) }}</p>
<p>{{ reports.es.repair_or_rebuild }}</p>
</div>
{% for finding in reports.es.findings %}
<div class="card">
<span class="badge badge-{{ finding.severity }}">{{ finding.severity }}</span>
<h3>{{ finding.title }}</h3>
<p>{{ finding.plain }}</p>
<p><strong>How to fix:</strong> {{ finding.fix_simple }}</p>
<p>Rough cost to fix: ${{ "%.2f"|format(finding.cost_low_usd) }} - ${{ "%.2f"|format(finding.cost_high_usd) }}</p>
<details><summary>Technical detail</summary><p>{{ finding.fix_technical }}</p><p>{{ finding.fact }}</p></details>
</div>
{% endfor %}
<h3>Fix this first</h3>
<p>{{ reports.es.first_fix }}</p>
<h3>What is fine</h3>
<ul>{% for item in reports.es.whats_fine %}<li>{{ item }}</li>{% endfor %}</ul>
</div>
<h2>What Ember saw at 6 screen sizes</h2>
<div class="grid">
{% for item in facts.visual %}
<div class="card">
<img class="shot-img" src="/shots/{{ audit_id }}/{{ item.name }}.png" alt="{{ item.name }}" style="max-height:420px">
<h3>{{ item.name }}</h3>
<p>{{ item.quality_score }}/10</p>
{% if item.looks_broken %}<span class="badge badge-broken">looks broken</span>{% endif %}
<p>{{ item.first_impression }}</p>
<ul>{% for issue in item.issues %}<li>{{ issue.what }} - {{ issue.where }} ({{ issue.severity }})</li>{% endfor %}</ul>
</div>
{% endfor %}
</div>
{% if facts.not_checked %}
<h2>Not checked</h2>
<ul>{% for entry in facts.not_checked %}<li>{{ entry.check }}: {{ entry.reason }}</li>{% endfor %}</ul>
{% endif %}
<details><summary>Measured facts (raw JSON from code)</summary><pre>{{ facts_json }}</pre><p><a href="/facts/{{ audit_id }}">Measured facts JSON</a></p></details>
<footer><p>Cost ranges are rough estimates set in findings.py. Every number on this page was measured or assigned by code.</p></footer>
</div>
<script>
function showLang(lang) {
  document.getElementById("report-en").style.display = lang === "en" ? "block" : "none";
  document.getElementById("report-es").style.display = lang === "es" ? "block" : "none";
}
</script>
</body>
</html>"""


def _safe_float(value):
    try:
        return float(value)
    except Exception:
        return 0.0


def _safe_int(value):
    try:
        return int(value)
    except Exception:
        return 0


def _build_context(result):
    try:
        if not isinstance(result, dict):
            result = {}
        facts = result.get("facts")
        if not isinstance(facts, dict):
            facts = {}
        reports = result.get("reports")
        if not isinstance(reports, dict):
            reports = {}
        en = reports.get("en")
        if not isinstance(en, dict):
            en = {}
        es = reports.get("es")
        if not isinstance(es, dict):
            es = {}
        step = result.get("step_seconds")
        if not isinstance(step, dict):
            step = {}
        facts.setdefault("visual", [])
        if not isinstance(facts.get("visual"), list):
            facts["visual"] = []
        for visual_item in facts["visual"]:
            if isinstance(visual_item, dict):
                if not isinstance(visual_item.get("issues"), list):
                    visual_item["issues"] = []
        facts.setdefault("not_checked", [])
        if not isinstance(facts.get("not_checked"), list):
            facts["not_checked"] = []
        for key in ("repair_total_low_usd", "repair_total_high_usd", "rebuild_low_usd", "rebuild_high_usd"):
            facts[key] = _safe_float(facts.get(key, 0.0))
        for report in (en, es):
            if not isinstance(report.get("findings"), list):
                report["findings"] = []
            for finding in report["findings"]:
                if isinstance(finding, dict):
                    finding["cost_low_usd"] = _safe_float(finding.get("cost_low_usd", 0.0))
                    finding["cost_high_usd"] = _safe_float(finding.get("cost_high_usd", 0.0))
            if not isinstance(report.get("whats_fine"), list):
                report["whats_fine"] = []
        reports["en"] = en
        reports["es"] = es
        result["facts"] = facts
        result["reports"] = reports
        try:
            facts_json = json.dumps(facts, indent=2, ensure_ascii=True)
        except Exception:
            facts_json = "{}"
        context = {
            "result": result,
            "audit_id": str(result.get("audit_id", "")),
            "url": str(result.get("url", "")),
            "elapsed_seconds": _safe_float(result.get("elapsed_seconds", 0.0)),
            "ember_cost_usd": _safe_float(result.get("ember_cost_usd", 0.0)),
            "ember_calls": _safe_int(result.get("ember_calls", 0)),
            "model": str(result.get("model", "")),
            "step_measure": _safe_float(step.get("measure", 0.0)),
            "step_vision": _safe_float(step.get("vision", 0.0)),
            "step_report": _safe_float(step.get("report", 0.0)),
            "facts": facts,
            "facts_json": facts_json,
            "reports": reports,
        }
        return context
    except Exception:
        empty_facts = {"visual": [], "not_checked": [], "recommendation": "", "repair_total_low_usd": 0.0, "repair_total_high_usd": 0.0, "rebuild_low_usd": 0.0, "rebuild_high_usd": 0.0}
        empty_report = {"verdict": "", "findings": [], "whats_fine": [], "first_fix": "", "repair_or_rebuild": ""}
        return {"result": {}, "audit_id": "", "url": "", "elapsed_seconds": 0.0, "ember_cost_usd": 0.0, "ember_calls": 0, "model": "", "step_measure": 0.0, "step_vision": 0.0, "step_report": 0.0, "facts": empty_facts, "facts_json": "{}", "reports": {"en": empty_report, "es": empty_report}}


@app.route("/")
def index():
    try:
        return render_template_string(START_TEMPLATE, error="")
    except Exception:
        return make_response("Website QA Auditor Lite", 500)


@app.route("/audit", methods=["POST"])
def audit():
    try:
        url = request.form.get("url", "")
        if url is None:
            url = ""
        url = str(url).strip()
        if not url or len(url) > 2000:
            return render_template_string(START_TEMPLATE, error="Please enter a URL with at most 2000 characters.")
        allowed, reason = check_url(url)
        if not allowed:
            return render_template_string(START_TEMPLATE, error="This address cannot be audited: " + str(reason))
        result = run_audit(url)
        context = _build_context(result)
        return render_template_string(REPORT_TEMPLATE, **context)
    except Exception:
        try:
            return render_template_string(START_TEMPLATE, error="Audit failed. Please try again.")
        except Exception:
            return make_response("Website QA Auditor Lite", 500)


@app.route("/shots/<audit_id>/<filename>")
def shot(audit_id, filename):
    try:
        pattern = r"^[A-Za-z0-9_.-]+$"
        if not re.match(pattern, str(audit_id)) or not re.match(pattern, str(filename)):
            return make_response("Not found", 404)
        base = os.path.join(str(RUNS_DIR), str(audit_id))
        return send_from_directory(base, filename)
    except Exception:
        return make_response("Not found", 404)


@app.route("/facts/<audit_id>")
def facts(audit_id):
    try:
        pattern = r"^[A-Za-z0-9_.-]+$"
        if not re.match(pattern, str(audit_id)):
            return make_response("Not found", 404)
        base = os.path.join(str(RUNS_DIR), str(audit_id))
        path = os.path.join(base, "measured_facts.json")
        if not os.path.isfile(path):
            return make_response("Not found", 404)
        return send_from_directory(base, "measured_facts.json")
    except Exception:
        return make_response("Not found", 404)


@app.route("/demo-broken/")
@app.route("/demo-broken/<path:name>")
def demo_broken(name="index.html"):
    try:
        if not name:
            name = "index.html"
        demo_dir = Path(__file__).resolve().parent / "demo_sites" / "broken"
        target = demo_dir / name
        if not target.is_file():
            return make_response("Not found", 404)
        return send_from_directory(str(demo_dir), name)
    except Exception:
        return make_response("Not found", 404)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5055, debug=False, threaded=True)
