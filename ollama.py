import json
import logging
import requests

OLLAMA_BASE = "http://localhost:11434"
MODEL = "llama3.2"

logger = logging.getLogger(__name__)


def _chat(prompt: str, system: str = None, force_json: bool = False) -> str:
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    body = {"model": MODEL, "messages": messages, "stream": False}
    if force_json:
        body["format"] = "json"
    try:
        resp = requests.post(
            f"{OLLAMA_BASE}/api/chat",
            json=body,
            timeout=120,
        )
        resp.raise_for_status()
        return resp.json()["message"]["content"]
    except Exception as exc:
        logger.error("Ollama chat failed: %s", exc)
        raise


def _extract_json(text: str) -> dict:
    # First attempt: direct parse (format=json usually gives clean output)
    try:
        return json.loads(text.strip())
    except json.JSONDecodeError:
        pass
    # Second attempt: grab the outermost {...} block via regex
    import re
    match = re.search(r'\{.*\}', text, re.DOTALL)
    if match:
        return json.loads(match.group())
    raise ValueError("No JSON object found in LLM response")


def triage_alert(alert: dict) -> dict:
    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    data = alert.get("data", {})
    full_log = alert.get("full_log", "")
    src_ip = data.get("srcip") or data.get("src_ip", "N/A")

    system = (
        "You must respond with only valid JSON, no other text, no markdown, no explanation. "
        "You are a cybersecurity analyst. Analyze the alert and fill every JSON field with real analysis."
    )
    prompt = f"""Analyze this security alert and return this exact JSON structure with real values:

{{"summary":"<one sentence what happened>","attack_chain":["<step 1>","<step 2>"],"mitre":{{"technique":"<name or Unknown>","technique_id":"<T#### or N/A>","tactic":"<tactic or Unknown>"}},"confidence":{{"score":<0-100>,"reasoning":"<why>"}},"ai_severity":"<Critical|High|Medium|Low>","severity_reasoning":"<why>","business_impact":"<plain English impact>","if_ignored":"<consequence>","recommended_actions":["<step 1>","<step 2>","<step 3>"]}}

Alert:
Rule: {rule.get('description', 'N/A')}
Level: {rule.get('level', 'N/A')}/15
Agent: {agent.get('name', 'N/A')}
Source IP: {src_ip}
Timestamp: {alert.get('timestamp', 'N/A')}"""

    raw = _chat(prompt, system, force_json=True)
    try:
        result = _extract_json(raw)
    except Exception as exc:
        logger.error("Failed to parse triage JSON: %s\nRaw: %s", exc, raw)
        result = {}

    # Normalise and fill every field with a safe fallback
    result.setdefault("summary", "No summary available.")
    if not isinstance(result.get("attack_chain"), list) or not result["attack_chain"]:
        result["attack_chain"] = ["Event detected — see raw log for details."]
    mitre = result.setdefault("mitre", {})
    mitre.setdefault("technique", "Unknown")
    mitre.setdefault("technique_id", "N/A")
    mitre.setdefault("tactic", "Unknown")
    conf = result.setdefault("confidence", {})
    try:
        conf["score"] = max(0, min(100, int(conf.get("score", 50))))
    except (TypeError, ValueError):
        conf["score"] = 50
    conf.setdefault("reasoning", "Confidence based on available log context.")
    if result.get("ai_severity") not in ("Critical", "High", "Medium", "Low"):
        result["ai_severity"] = "Medium"
    result.setdefault("severity_reasoning", "Severity assigned based on rule level.")
    result.setdefault("business_impact", "Potential security risk to the organisation.")
    result.setdefault("if_ignored", "The threat may escalate or go undetected.")
    if not isinstance(result.get("recommended_actions"), list) or not result["recommended_actions"]:
        result["recommended_actions"] = ["Review the alert and investigate the source."]

    # Attach technical context (built from the alert, not the LLM)
    result["technical"] = {
        "rule_id":       str(rule.get("id", "N/A")),
        "rule_level":    str(rule.get("level", "N/A")),
        "rule_desc":     rule.get("description", "N/A"),
        "rule_groups":   rule.get("groups", []),
        "agent_name":    agent.get("name", "N/A"),
        "agent_ip":      agent.get("ip", "N/A"),
        "src_ip":        src_ip,
        "alert_id":      str(alert.get("id", "N/A")),
        "timestamp":     alert.get("timestamp", "N/A"),
        "raw_excerpt":   (full_log or json.dumps(data))[:400],
    }

    return result


def natural_language_query(question: str, alerts: list) -> str:
    alerts_summary = []
    for a in alerts[:30]:
        rule = a.get("rule", {})
        agent = a.get("agent", {})
        alerts_summary.append({
            "id": a.get("id"),
            "timestamp": a.get("timestamp"),
            "rule_id": rule.get("id"),
            "rule_desc": rule.get("description"),
            "rule_level": rule.get("level"),
            "agent": agent.get("name"),
            "agent_ip": agent.get("ip"),
            "src_ip": a.get("data", {}).get("srcip"),
        })

    system = (
        "You are a cybersecurity analyst AI. Answer questions about the provided security alerts concisely and accurately. "
        "When listing alerts, be specific about rule names, IPs, and agents. Keep answers under 200 words."
    )
    prompt = f"""Current security alerts (last 30):
{json.dumps(alerts_summary, indent=2)}

User question: {question}

Answer the question based on the alerts above."""

    return _chat(prompt, system)


def calculate_risk_score(alerts: list) -> dict:
    if not alerts:
        return {
            "overall": 0,
            "breakdown": {
                "failed_logins": 0,
                "malware": 0,
                "suspicious_processes": 0,
                "file_integrity": 0,
            },
        }

    alerts_summary = []
    for a in alerts[:50]:
        rule = a.get("rule", {})
        alerts_summary.append({
            "rule_id": rule.get("id"),
            "rule_desc": rule.get("description"),
            "rule_level": rule.get("level"),
            "rule_groups": rule.get("groups", []),
        })

    system = (
        "You are a cybersecurity risk analyst. "
        "Always respond with valid JSON only. No markdown, no code blocks, just raw JSON."
    )
    prompt = f"""Analyze these Wazuh alerts and return a risk score JSON object with exactly these keys:
- overall: integer 0-100 representing overall risk
- breakdown: object with these keys, each an integer 0-100:
  - failed_logins
  - malware
  - suspicious_processes
  - file_integrity

Base scores on alert severity levels (level 1-4 low, 5-8 medium, 9-12 high, 13-15 critical),
alert frequency, and rule groups.

Alerts:
{json.dumps(alerts_summary, indent=2)}

Respond with JSON only."""

    raw = _chat(prompt, system)
    try:
        result = _extract_json(raw)
        result.setdefault("overall", 0)
        bd = result.setdefault("breakdown", {})
        bd.setdefault("failed_logins", 0)
        bd.setdefault("malware", 0)
        bd.setdefault("suspicious_processes", 0)
        bd.setdefault("file_integrity", 0)
        result["overall"] = max(0, min(100, int(result["overall"])))
        for k in bd:
            bd[k] = max(0, min(100, int(bd[k])))
        return result
    except Exception as exc:
        logger.error("Failed to parse risk score JSON: %s\nRaw: %s", exc, raw)
        return {
            "overall": _heuristic_score(alerts),
            "breakdown": _heuristic_breakdown(alerts),
        }


def _heuristic_score(alerts: list) -> int:
    if not alerts:
        return 0
    total = 0
    for a in alerts:
        lvl = int(a.get("rule", {}).get("level", 0))
        total += lvl
    avg = total / len(alerts)
    return min(100, int((avg / 15) * 100))


def _heuristic_breakdown(alerts: list) -> dict:
    groups_map = {
        "failed_logins": ["authentication_failed", "authentication_failures", "syslog"],
        "malware": ["malware", "rootcheck", "virus"],
        "suspicious_processes": ["audit", "process", "syscheck"],
        "file_integrity": ["syscheck", "fim"],
    }
    counts = {k: 0 for k in groups_map}
    for a in alerts:
        groups = a.get("rule", {}).get("groups", [])
        for cat, tags in groups_map.items():
            if any(t in g.lower() for g in groups for t in tags):
                counts[cat] += 1
    total = max(1, len(alerts))
    return {k: min(100, int((v / total) * 200)) for k, v in counts.items()}
