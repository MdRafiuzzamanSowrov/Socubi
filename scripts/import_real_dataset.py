"""Import a real attack dataset (OTRF Security-Datasets JSON / EVTX-export JSON)
and evaluate PROHORI detection on it.

Usage:
  python scripts/import_real_dataset.py path/to/dataset.json [--label attack]
Accepts JSON array or NDJSON (winlogbeat-style records).
"""
import argparse, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.prohori.core import detect, normalize


def load(path):
    text = Path(path).read_text(errors="ignore").strip()
    try:
        data = json.loads(text)
        return data if isinstance(data, list) else [data]
    except ValueError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]


def convert(rec):
    win = rec.get("winlog", {}) if isinstance(rec, dict) else {}
    event_data = win.get("event_data", {}) or rec.get("EventData", {})
    return normalize("sysmon", {
        "ts": rec.get("@timestamp") or rec.get("TimeCreated"),
        "host": win.get("computer_name") or rec.get("Computer") or "unknown",
        "user": event_data.get("TargetUserName") or event_data.get("User") or "",
        "src_ip": event_data.get("IpAddress") or event_data.get("SourceIp") or "",
        "process": event_data.get("Image") or event_data.get("NewProcessName") or "",
        "message": event_data.get("CommandLine") or rec.get("message") or json.dumps(event_data)[:300],
        "raw": rec,
    })


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--label", default="attack")
    args = ap.parse_args()
    records = load(args.path)
    events = [convert(r) for r in records]
    alerts = detect(events)
    print(json.dumps({
        "records": len(records), "events": len(events), "alerts": len(alerts),
        "label": args.label,
        "detected": len(alerts) > 0,
        "alert_titles": sorted({a["title"] for a in alerts}),
        "mitre": sorted({a["mitre"] for a in alerts}),
        "max_risk": max([a["risk"] for a in alerts], default=0),
    }, indent=2))


if __name__ == "__main__":
    main()
