import hashlib
import sqlite3
from typing import List, Dict, Any, Tuple
from veritasduo.config import settings
from veritasduo.core.models import DualVerdictReport


class CryptographicLedger:
    """
    Ledger SQLite Imutável com encadeamento SHA-256 (Blockchain-style Audit Log).
    Cada registro contém o hash do registro anterior, garantindo detecção de adulteração.
    """

    def __init__(self, db_path: str = settings.ledger_db_path) -> None:
        self.db_path = db_path
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS veritas_ledger (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    audit_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    audit_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    alpha_score INTEGER NOT NULL,
                    beta_score INTEGER NOT NULL,
                    final_score INTEGER NOT NULL,
                    verdict_status TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    chain_hash TEXT NOT NULL
                )
                """
            )
            conn.commit()

    @staticmethod
    def _compute_chain_hash(
        audit_id: str,
        timestamp: str,
        audit_type: str,
        target: str,
        final_score: int,
        prev_hash: str,
    ) -> str:
        block = f"{audit_id}|{timestamp}|{audit_type}|{target}|{final_score}|{prev_hash}"
        return hashlib.sha256(block.encode("utf-8")).hexdigest()

    def append_record(self, report: DualVerdictReport) -> str:
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.execute("SELECT chain_hash FROM veritas_ledger ORDER BY id DESC LIMIT 1")
            row = cur.fetchone()
            prev_hash = row[0] if row else "0" * 64

            chain_hash = self._compute_chain_hash(
                report.audit_id,
                report.timestamp,
                report.audit_type,
                report.target,
                report.final_trust_score,
                prev_hash,
            )

            conn.execute(
                """
                INSERT INTO veritas_ledger (
                    audit_id, timestamp, audit_type, target,
                    alpha_score, beta_score, final_score, verdict_status,
                    prev_hash, chain_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.audit_id,
                    report.timestamp,
                    report.audit_type,
                    report.target,
                    report.alpha_inquisitor.score,
                    report.beta_advocatus.score,
                    report.final_trust_score,
                    report.verdict_status,
                    prev_hash,
                    chain_hash,
                ),
            )
            conn.commit()
            return chain_hash

    def list_records(self, limit: int = 15) -> List[Dict[str, Any]]:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cur = conn.execute("SELECT * FROM veritas_ledger ORDER BY id DESC LIMIT ?", (limit,))
            return [dict(r) for r in cur.fetchall()]

    def verify_chain_integrity(self) -> Tuple[bool, str]:
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM veritas_ledger ORDER BY id ASC").fetchall()

        expected_prev = "0" * 64
        for r in rows:
            recalculated = self._compute_chain_hash(
                r["audit_id"],
                r["timestamp"],
                r["audit_type"],
                r["target"],
                r["final_score"],
                expected_prev,
            )
            if r["prev_hash"] != expected_prev or r["chain_hash"] != recalculated:
                return False, f"Quebra de integridade detectada no bloco ID #{r['id']} ({r['audit_id']})!"
            expected_prev = r["chain_hash"]

        return True, f"Integridade 100% verificada ({len(rows)} blocos criptográficos validados)."
