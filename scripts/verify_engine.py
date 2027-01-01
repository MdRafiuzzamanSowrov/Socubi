"""One-command engine proof — no server, no screenshots needed.

Run from the project root:
    python scripts/verify_engine.py

Prints a paste-friendly summary proving each real layer:
database (SQLite WAL + row counts + audit chain), RAG (hybrid search,
honest about Ollama), AI review (5 deterministic checks), and the
labeled dataset metrics. Paste the whole output back to Muse.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.prohori.advanced import ai_status, investigate, review_report
from backend.prohori.core import Store, correlate, detect
from backend.prohori.dataset import evaluate_detection
from backend.prohori.demo import demo_events
from backend.prohori.rag import hybrid_search


def main() -> int:
    print("=== PROHORI AI engine proof ===")

    # 1. Real database: use the on-disk DB if present, else seed in memory.
    db_path = ROOT / "data" / "prohori.db"
    if db_path.exists():
        store = Store(db_path)
        print(f"[database] existing {db_path}")
    else:
        store = Store(":memory:")
        events = demo_events()
        store.add_events(events)
        alerts = detect(events)
        store.save_alerts(alerts)
        store.save_incidents(correlate(alerts))
        store.audit("verify", "seed_demo", f"{len(events)} demo events")
        print("[database] no data/prohori.db yet — seeded in-memory demo instead")
    stats = store.stats()
    print(json.dumps(stats, indent=2))

    # 2. Real RAG: hybrid vector + TF-IDF, honest when Ollama is absent.
    rag = hybrid_search(store, "ssh brute force login attack", k=3)
    print(f"[rag] engine={rag['engine']} vectors_indexed={rag['vectors_indexed']}")
    for hit in rag["items"]:
        print(f"  - {hit['doc_id']} via {','.join(hit['methods'])}: {hit['text'][:90]}")

    # 3. Real AI review: investigate top incident, then second-pass review.
    events = store.events() or demo_events()
    alerts = store.alerts() or detect(events)
    incidents = store.incidents() or correlate(alerts)
    report = investigate(incidents[0], alerts, events)
    review = review_report(report)
    print(f"[ai] status={ai_status()['engine']}")
    print(f"[ai] investigation validation={report.get('validation')}")
    print(f"[ai] second-pass review passed={review['passed']} checks={review['checks']}")
    print(f"[ai] reviewer={review['reviewer']}")

    # 4. Real labeled dataset metrics.
    metrics = evaluate_detection()
    print("[dataset] " + json.dumps(metrics))

    ok = stats["audit_chain_valid"] and bool(rag["items"]) and review["passed"]
    print("=== RESULT:", "ALL LAYERS VERIFIED ===" if ok else "CHECK ABOVE ===")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
