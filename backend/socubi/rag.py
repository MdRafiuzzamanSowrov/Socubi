"""Real local RAG: Ollama embeddings (nomic-embed-text) + persistent vector
store in SQLite + hybrid TF-IDF/vector fusion. Falls back to TF-IDF when
Ollama is not running, and says so honestly in every result."""
from __future__ import annotations

import json
import math
import os
import urllib.request

from .advanced import KNOWLEDGE, rag_search

EMBED_MODEL = os.environ.get("OLLAMA_EMBED_MODEL", "nomic-embed-text")


def ollama_base() -> str:
    return os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")


def embed(text: str) -> list[float] | None:
    try:
        req = urllib.request.Request(
            ollama_base() + "/api/embeddings",
            data=json.dumps({"model": EMBED_MODEL, "prompt": text}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            vec = json.loads(resp.read()).get("embedding")
            return vec if vec else None
    except Exception:
        return None


def cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


class VectorStore:
    """Persistent embeddings in the same SQLite database (vectors table)."""

    def __init__(self, store):
        self.store = store
        store.db.execute(
            "CREATE TABLE IF NOT EXISTS vectors(doc_id TEXT PRIMARY KEY, text TEXT, embedding TEXT)")
        store.db.commit()

    def index_knowledge(self) -> dict:
        indexed, skipped = 0, 0
        for doc_id, text in KNOWLEDGE:
            vec = embed(text)
            if vec is None:
                skipped += 1
                continue
            self.store.db.execute(
                "INSERT OR REPLACE INTO vectors VALUES(?,?,?)",
                (doc_id, text, json.dumps(vec)))
            indexed += 1
        self.store.db.commit()
        return {"indexed": indexed, "skipped_no_ollama": skipped, "model": EMBED_MODEL}

    def count(self) -> int:
        return self.store.db.execute("SELECT COUNT(*) c FROM vectors").fetchone()["c"]

    def search(self, query: str, k: int = 3) -> list[dict]:
        qvec = embed(query)
        if qvec is None or self.count() == 0:
            return []
        scored = []
        for row in self.store.db.execute("SELECT * FROM vectors"):
            score = cosine(qvec, json.loads(row["embedding"]))
            scored.append({"doc_id": row["doc_id"], "text": row["text"],
                           "score": round(score, 4), "method": "vector"})
        return sorted(scored, key=lambda d: -d["score"])[:k]


def hybrid_search(store, query: str, k: int = 3) -> dict:
    """Fuse vector + TF-IDF rankings (reciprocal rank fusion)."""
    vs = VectorStore(store)
    vector_hits = vs.search(query, k=5)
    tfidf_hits = rag_search(query, k=5)
    fused: dict[str, dict] = {}
    for rank, hit in enumerate(vector_hits):
        entry = fused.setdefault(hit["doc_id"], {"doc_id": hit["doc_id"], "text": hit["text"],
                                                 "rrf": 0.0, "methods": []})
        entry["rrf"] += 1.0 / (60 + rank)
        entry["methods"].append("vector")
    for rank, hit in enumerate(tfidf_hits):
        entry = fused.setdefault(hit["doc_id"], {"doc_id": hit["doc_id"], "text": hit["text"],
                                                 "rrf": 0.0, "methods": []})
        entry["rrf"] += 1.0 / (60 + rank)
        entry["methods"].append("tfidf")
    items = sorted(fused.values(), key=lambda d: -d["rrf"])[:k]
    return {
        "items": items,
        "engine": "hybrid-vector+tfidf" if vector_hits else "tfidf-only (Ollama embedding unavailable)",
        "vectors_indexed": vs.count(),
        "embed_model": EMBED_MODEL,
    }
