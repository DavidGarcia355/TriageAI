import os
import requests
import urllib3
import logging

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WAZUH_BASE  = os.getenv("WAZUH_BASE",  "https://127.0.0.1:55000")
WAZUH_USER  = os.getenv("WAZUH_USER",  "admin")
WAZUH_PASS  = os.getenv("WAZUH_PASS",  "")

INDEXER_BASE = os.getenv("INDEXER_BASE", "https://127.0.0.1:9200")
INDEXER_USER = os.getenv("INDEXER_USER", "admin")
INDEXER_PASS = os.getenv("INDEXER_PASS", "")

logger = logging.getLogger(__name__)

_token_cache = {"token": None}


def get_token() -> str:
    if _token_cache["token"]:
        return _token_cache["token"]
    resp = requests.post(
        f"{WAZUH_BASE}/security/user/authenticate",
        auth=(WAZUH_USER, WAZUH_PASS),
        verify=False,
        timeout=10,
    )
    resp.raise_for_status()
    token = resp.json()["data"]["token"]
    _token_cache["token"] = token
    return token


def _auth_headers() -> dict:
    return {"Authorization": f"Bearer {get_token()}"}


def _get(path: str, params: dict = None) -> dict:
    try:
        resp = requests.get(
            f"{WAZUH_BASE}{path}",
            headers=_auth_headers(),
            params=params or {},
            verify=False,
            timeout=15,
        )
        if resp.status_code == 401:
            _token_cache["token"] = None
            resp = requests.get(
                f"{WAZUH_BASE}{path}",
                headers=_auth_headers(),
                params=params or {},
                verify=False,
                timeout=15,
            )
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:
        logger.error("Wazuh GET %s failed: %s", path, exc)
        raise


def get_alerts(limit: int = 50, query: str = None, time_from: str = None,
               time_to: str = None, rule_id: str = None, agent_id: str = None) -> list:
    must = []

    if query:
        must.append({"query_string": {"query": query}})
    if rule_id:
        must.append({"term": {"rule.id": str(rule_id)}})
    if agent_id:
        must.append({"term": {"agent.id": str(agent_id)}})
    if time_from or time_to:
        rng = {}
        if time_from:
            rng["gte"] = time_from
        if time_to:
            rng["lte"] = time_to
        must.append({"range": {"timestamp": rng}})

    body = {
        "size": limit,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"must": must}} if must else {"match_all": {}},
    }

    try:
        resp = requests.post(
            f"{INDEXER_BASE}/wazuh-alerts-*/_search",
            auth=(INDEXER_USER, INDEXER_PASS),
            json=body,
            verify=False,
            timeout=15,
        )
        resp.raise_for_status()
        hits = resp.json().get("hits", {}).get("hits", [])
        return [h["_source"] for h in hits]
    except Exception as exc:
        logger.error("OpenSearch alerts query failed: %s", exc)
        return []


def get_agents() -> list:
    try:
        data = _get("/agents", {"limit": 500, "sort": "name"})
        return data.get("data", {}).get("affected_items", [])
    except Exception:
        return []


def get_alert_by_id(alert_id: str) -> dict | None:
    body = {
        "size": 1,
        "query": {"ids": {"values": [alert_id]}},
    }
    try:
        resp = requests.post(
            f"{INDEXER_BASE}/wazuh-alerts-*/_search",
            auth=(INDEXER_USER, INDEXER_PASS),
            json=body,
            verify=False,
            timeout=15,
        )
        resp.raise_for_status()
        hits = resp.json().get("hits", {}).get("hits", [])
        return hits[0]["_source"] if hits else None
    except Exception as exc:
        logger.error("OpenSearch get_alert_by_id failed: %s", exc)
        return None
