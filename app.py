import logging
import threading
from flask import Flask, jsonify, request, render_template

import wazuh
import ollama
import correlator

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger(__name__)

app = Flask(__name__)

# In-memory triage cache so we don't re-call Ollama for the same alert
_triage_cache: dict[str, dict] = {}
_triage_lock = threading.Lock()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/alerts")
def api_alerts():
    try:
        query = request.args.get("q")
        rule_id = request.args.get("rule_id")
        agent_id = request.args.get("agent_id")
        limit = int(request.args.get("limit", 50))
        alerts = wazuh.get_alerts(limit=limit, query=query, rule_id=rule_id, agent_id=agent_id)
        return jsonify({"status": "ok", "alerts": alerts, "count": len(alerts)})
    except Exception as exc:
        logger.exception("Failed to fetch alerts")
        return jsonify({"status": "error", "message": str(exc)}), 500


@app.route("/api/alerts/triage/<alert_id>")
def api_triage(alert_id: str):
    with _triage_lock:
        if alert_id in _triage_cache:
            return jsonify({"status": "ok", "triage": _triage_cache[alert_id], "cached": True})

    try:
        alerts = wazuh.get_alerts(limit=100)
        alert = next((a for a in alerts if str(a.get("id")) == alert_id), None)
        if not alert:
            return jsonify({"status": "error", "message": "Alert not found"}), 404

        result = ollama.triage_alert(alert)
        with _triage_lock:
            _triage_cache[alert_id] = result
        return jsonify({"status": "ok", "triage": result, "cached": False})
    except Exception as exc:
        logger.exception("Triage failed for alert %s", alert_id)
        return jsonify({"status": "error", "message": str(exc)}), 500


@app.route("/api/query", methods=["POST"])
def api_query():
    body = request.get_json(silent=True) or {}
    question = body.get("question", "").strip()
    if not question:
        return jsonify({"status": "error", "message": "question is required"}), 400
    try:
        alerts = wazuh.get_alerts(limit=50)
        answer = ollama.natural_language_query(question, alerts)
        return jsonify({"status": "ok", "answer": answer})
    except Exception as exc:
        logger.exception("NL query failed")
        return jsonify({"status": "error", "message": str(exc)}), 500


@app.route("/api/incidents")
def api_incidents():
    try:
        alerts = wazuh.get_alerts(limit=100)
        incidents = correlator.get_incidents(alerts)
        # strip embedded alerts from response to keep payload small
        slim = []
        for inc in incidents:
            s = {k: v for k, v in inc.items() if k != "alerts"}
            s["alert_ids"] = [a.get("id") for a in inc.get("alerts", [])]
            slim.append(s)
        return jsonify({"status": "ok", "incidents": slim, "count": len(slim)})
    except Exception as exc:
        logger.exception("Failed to fetch incidents")
        return jsonify({"status": "error", "message": str(exc)}), 500


@app.route("/api/risk")
def api_risk():
    try:
        alerts = wazuh.get_alerts(limit=50)
        score = ollama.calculate_risk_score(alerts)
        return jsonify({"status": "ok", "risk": score})
    except Exception as exc:
        logger.exception("Risk score failed")
        return jsonify({"status": "error", "message": str(exc)}), 500


@app.route("/api/agents")
def api_agents():
    try:
        agents = wazuh.get_agents()
        return jsonify({"status": "ok", "agents": agents, "count": len(agents)})
    except Exception as exc:
        logger.exception("Failed to fetch agents")
        return jsonify({"status": "error", "message": str(exc)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True, threaded=True)
