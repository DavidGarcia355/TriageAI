import hashlib
from datetime import datetime, timezone
from dateutil import parser as dateparser


WINDOW_SECONDS = 600  # 10 minute correlation window


def _parse_ts(alert: dict) -> datetime:
    ts = alert.get("timestamp", "")
    try:
        dt = dateparser.parse(ts)
        if dt and dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt or datetime.min.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.min.replace(tzinfo=timezone.utc)


def _get_src_ip(alert: dict) -> str:
    data = alert.get("data", {})
    return (
        data.get("srcip")
        or data.get("src_ip")
        or alert.get("agent", {}).get("ip", "unknown")
    )


def _incident_id(src_ip: str, rule_id: str, window_start: datetime) -> str:
    raw = f"{src_ip}:{rule_id}:{window_start.isoformat()}"
    return hashlib.md5(raw.encode()).hexdigest()[:12]


def _severity_from_level(level) -> str:
    try:
        lvl = int(level)
    except (TypeError, ValueError):
        return "Low"
    if lvl >= 13:
        return "Critical"
    if lvl >= 9:
        return "High"
    if lvl >= 5:
        return "Medium"
    return "Low"


def get_incidents(alerts: list) -> list:
    if not alerts:
        return []

    sorted_alerts = sorted(alerts, key=_parse_ts)

    # bucket: (src_ip, rule_id) -> list of (datetime, alert)
    buckets: dict[tuple, list] = {}
    for alert in sorted_alerts:
        src_ip = _get_src_ip(alert)
        rule_id = str(alert.get("rule", {}).get("id", "0"))
        ts = _parse_ts(alert)
        key = (src_ip, rule_id)
        buckets.setdefault(key, []).append((ts, alert))

    incidents = []
    for (src_ip, rule_id), entries in buckets.items():
        # sliding window grouping
        windows = []
        current_window = []
        for ts, alert in entries:
            if not current_window:
                current_window.append((ts, alert))
            else:
                window_start = current_window[0][0]
                if (ts - window_start).total_seconds() <= WINDOW_SECONDS:
                    current_window.append((ts, alert))
                else:
                    windows.append(current_window)
                    current_window = [(ts, alert)]
        if current_window:
            windows.append(current_window)

        for window in windows:
            if len(window) < 1:
                continue
            window_start = window[0][0]
            window_end = window[-1][0]
            window_alerts = [a for _, a in window]

            rule_desc = window_alerts[0].get("rule", {}).get("description", "Unknown Rule")
            max_level = max(
                int(a.get("rule", {}).get("level", 0)) for a in window_alerts
            )
            severity = _severity_from_level(max_level)
            inc_id = _incident_id(src_ip, rule_id, window_start)

            if len(window_alerts) >= 3:
                title = f"Repeated {rule_desc} from {src_ip}"
            elif max_level >= 9:
                title = f"High Severity: {rule_desc}"
            else:
                title = rule_desc

            incidents.append({
                "incident_id": inc_id,
                "title": title,
                "alert_count": len(window_alerts),
                "source_ip": src_ip,
                "rule_id": rule_id,
                "first_seen": window_start.isoformat(),
                "last_seen": window_end.isoformat(),
                "severity": severity,
                "alerts": window_alerts,
            })

    # sort by severity then last_seen desc
    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    incidents.sort(key=lambda x: (sev_order.get(x["severity"], 4), x["last_seen"]), reverse=False)
    incidents.sort(key=lambda x: x["last_seen"], reverse=True)
    incidents.sort(key=lambda x: sev_order.get(x["severity"], 4))
    return incidents
