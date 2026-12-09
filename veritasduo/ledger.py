"""
VeritasTria v3.6 — Append-only hash-chained JSONL ledger.

Replaces the v2.0 SQLite ledger file (veritasduo_ledger.db, a stale committed
artifact no code ever read) with a transparent, inspectable format: one JSON
object per line, each record carrying the SHA-256 of the previous record, so
any edit, deletion or reordering breaks the chain and is detected by
verify_chain(). The ledger is opt-in — nothing writes to it unless the
caller passes a path (see main.py --record).
"""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

GENESIS_PREV_HASH = "0" * 64


def _canonical(record: dict) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _chain_hash(prev_hash: str, record: dict) -> str:
    payload = prev_hash + _canonical(record)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def append_record(path: str, record: dict) -> dict:
    """
    Append one record to the JSONL ledger at `path`, chaining it to the
    previous record. Returns the stored record (with timestamp, prev_hash
    and chain_hash added). Creates parent directories as needed.
    """
    p = Path(path)
    if p.parent and str(p.parent) not in ("", "."):
        p.parent.mkdir(parents=True, exist_ok=True)

    prev_hash = GENESIS_PREV_HASH
    if p.exists():
        existing = list_records(str(p))
        if existing:
            prev_hash = existing[-1]["chain_hash"]

    stored = dict(record)
    stored["timestamp"] = datetime.now(UTC).isoformat()
    stored["prev_hash"] = prev_hash
    stored["chain_hash"] = _chain_hash(prev_hash, {k: v for k, v in stored.items() if k != "chain_hash"})

    with open(p, "a", encoding="utf-8") as f:
        f.write(_canonical(stored) + "\n")
    return stored


def list_records(path: str) -> list[dict]:
    p = Path(path)
    if not p.exists():
        return []
    records = []
    with open(p, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def verify_chain(path: str) -> tuple[bool, str]:
    """
    Recompute the whole hash chain. Returns (ok, message). Any tampering —
    edited content, deleted line, reordered lines — fails verification.
    """
    records = list_records(path)
    if not records:
        return True, "Ledger vazio — nada a verificar."
    prev_hash = GENESIS_PREV_HASH
    for i, rec in enumerate(records):
        if rec.get("prev_hash") != prev_hash:
            return False, f"Quebra na cadeia no registro {i + 1}: prev_hash não confere."
        body = {k: v for k, v in rec.items() if k != "chain_hash"}
        if _chain_hash(prev_hash, body) != rec.get("chain_hash"):
            return False, f"Registro {i + 1} adulterado: chain_hash não confere."
        prev_hash = rec["chain_hash"]
    return True, f"Cadeia íntegra: {len(records)} registro(s) verificados."
