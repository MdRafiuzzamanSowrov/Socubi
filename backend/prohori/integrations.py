"""Optional live integrations: Wazuh indexer + threat intel providers.

Everything is env-configured and honest when unconfigured:
  WAZUH_INDEXER_URL, WAZUH_INDEXER_USER, WAZUH_INDEXER_PASSWORD
      Wazuh indexer (OpenSearch) API, normally https://127.0.0.1:9200.
      Alerts live here, in the wazuh-alerts-* indices -- NOT in the
      manager API (port 55000), which only manages agents/config.
  WAZUH_URL, WAZUH_USER, WAZUH_PASSWORD
      Legacy manager-API settings. Kept so old setups fail honestly with
      an explanation instead of silently returning zero alerts.
  VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, OTX_API_KEY
No key is ever hard-coded, logged, or returned by status endpoints.
"""
from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.request

from .core import IOC_DB, normalize


def _get(url: str, headers: dict | None = None, timeout: int = 25, insecure: bool = False,
         retries: int = 2):
    ctx = ssl._create_unverified_context() if insecure else None
    last_exc = None
    for _ in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=headers or {})
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return json.loads(resp.read() or b"{}")
        except Exception as exc:  # transient timeouts (seen with OTX) get retried
            last_exc = exc
    raise last_exc


def _post_json(url: str, payload: dict, headers: dict | None = None,
               timeout: int = 15, insecure: bool = False):
    ctx = ssl._create_unverified_context() if insecure else None
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return json.loads(resp.read() or b"{}")


def _indexer_config() -> tuple[str, str, str]:
    return (os.environ.get("WAZUH_INDEXER_URL", "").rstrip("/"),
            os.environ.get("WAZUH_INDEXER_USER", ""),
            os.environ.get("WAZUH_INDEXER_PASSWORD", ""))


def integration_status() -> dict:
    indexer_url, indexer_user, _ = _indexer_config()
    return {
        "wazuh": {
            "configured": bool(indexer_url and indexer_user),
            "indexer_configured": bool(indexer_url and indexer_user),
            "manager_configured": bool(os.environ.get("WAZUH_URL")),
            "alerts_source": "wazuh-indexer wazuh-alerts-* (port 9200)",
        },
        "virustotal": {"configured": bool(os.environ.get("VIRUSTOTAL_API_KEY"))},
        "abuseipdb": {"configured": bool(os.environ.get("ABUSEIPDB_API_KEY"))},
        "otx": {"configured": bool(os.environ.get("OTX_API_KEY"))},
        "note": "Set env vars to enable. Keys are never shown or logged.",
    }


def _normalize_wazuh_alert(item: dict, fallback_id) -> dict:
    rule = item.get("rule") or {}
    data = item.get("data") or {}
    mitre = rule.get("mitre") or {}
    message = rule.get("description") or item.get("full_log") or "wazuh alert"
    event = normalize("wazuh", {
        "id": f"wazuh_{item.get('id', fallback_id)}",
        "ts": item.get("timestamp") or item.get("@timestamp"),
        "host": (item.get("agent") or {}).get("name", "unknown"),
        "user": data.get("srcuser") or data.get("dstuser") or "",
        "src_ip": data.get("srcip") or "",
        "dst_ip": data.get("dstip") or "",
        "message": message,
        "raw_rule": rule,
        "full_log": item.get("full_log", ""),
    })
    # Keep Wazuh's own verdict next to PROHORI's detection, so the two can
    # be compared instead of one silently replacing the other.
    event["wazuh_rule_id"] = rule.get("id", "")
    event["wazuh_level"] = rule.get("level")
    event["wazuh_mitre"] = mitre.get("id", []) if isinstance(mitre, dict) else []
    return event


def wazuh_fetch_alerts(limit: int = 100) -> dict:
    """Fetch recent alerts from the Wazuh indexer and normalize them.

    Alerts are documents in wazuh-alerts-* on the indexer (9200). The
    manager API (55000) has no alerts endpoint, so a manager-only setup
    returns an honest error naming the missing indexer settings.
    """
    base, user, password = _indexer_config()
    if not base or not user:
        if os.environ.get("WAZUH_URL"):
            return {"configured": False, "events": [], "error": (
                "Only the Wazuh manager API (55000) is configured, and it "
                "does not serve alerts. Set WAZUH_INDEXER_URL "
                "(e.g. https://127.0.0.1:9200), WAZUH_INDEXER_USER and "
                "WAZUH_INDEXER_PASSWORD so alerts can be read from "
                "wazuh-alerts-*.")}
        return {"configured": False, "events": [], "error": (
            "WAZUH_INDEXER_URL/WAZUH_INDEXER_USER/WAZUH_INDEXER_PASSWORD not set")}
    try:
        auth = base64.b64encode(f"{user}:{password}".encode()).decode()
        index = os.environ.get("WAZUH_ALERTS_INDEX", "wazuh-alerts-*")
        data = _post_json(
            f"{base}/{index}/_search?ignore_unavailable=true&allow_no_indices=true",
            {"size": max(1, min(int(limit), 1000)),
             "sort": [{"timestamp": {"order": "desc", "unmapped_type": "date"}}],
             "query": {"match_all": {}}},
            {"Authorization": f"Basic {auth}"}, insecure=True)
        hits = (data.get("hits") or {}).get("hits") or []
        events = [_normalize_wazuh_alert(hit.get("_source") or {}, hit.get("_id", i))
                  for i, hit in enumerate(hits)]
        return {"configured": True, "source": "wazuh-indexer",
                "events": events, "fetched": len(events)}
    except Exception as exc:  # honest failure, no fake data
        return {"configured": True, "events": [],
                "error": f"Wazuh indexer fetch failed: {exc}"}


def threat_intel_lookup(indicator: str) -> dict:
    """Local IOC first; optional VT/AbuseIPDB/OTX when keys are configured."""
    result = {"indicator": indicator, "local": IOC_DB.get(indicator), "providers": {}}
    vt = os.environ.get("VIRUSTOTAL_API_KEY")
    if vt:
        try:
            kind = "ip_addresses" if indicator.replace(".", "").isdigit() else "domains"
            data = _get(f"https://www.virustotal.com/api/v3/{kind}/{indicator}",
                        {"x-apikey": vt})
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            result["providers"]["virustotal"] = stats
        except Exception as exc:
            result["providers"]["virustotal"] = {"error": str(exc)}
    abuse = os.environ.get("ABUSEIPDB_API_KEY")
    if abuse and indicator.replace(".", "").isdigit():
        try:
            data = _get(f"https://api.abuseipdb.com/api/v2/check?ipAddress={indicator}",
                        {"Key": abuse, "Accept": "application/json"})
            result["providers"]["abuseipdb"] = data.get("data", {})
        except Exception as exc:
            result["providers"]["abuseipdb"] = {"error": str(exc)}
    otx = os.environ.get("OTX_API_KEY")
    if otx:
        try:
            kind = "IPv4" if indicator.replace(".", "").isdigit() else "domain"
            data = _get(f"https://otx.alienvault.com/api/v1/indicators/{kind}/{indicator}/general",
                        {"X-OTX-API-KEY": otx})
            result["providers"]["otx"] = {"pulse_count": data.get("pulse_info", {}).get("count", 0)}
        except Exception as exc:
            result["providers"]["otx"] = {"error": str(exc)}
    if not result["providers"]:
        result["note"] = "No provider keys configured; local IOC only."
    return result
