"""SQLite WAL (synchronous=FULL) durable grammar registry and parse audit store."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
from pathlib import Path

from backend.app.schemas import GrammarRecord, SqliteWalStatus


class GrammarAuditStore:
    """Thread-safe SQLite WAL store with synchronous=FULL crash recovery guarantees."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._lock = threading.Lock()
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5.0, isolation_level=None)
        try:
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=FULL;")
            conn.execute("PRAGMA foreign_keys=ON;")
        except sqlite3.Error:
            conn.close()
            raise
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS grammars (
                        name TEXT PRIMARY KEY,
                        title TEXT NOT NULL,
                        category TEXT NOT NULL,
                        description TEXT NOT NULL,
                        rules_text TEXT NOT NULL,
                        default_rule TEXT NOT NULL,
                        rule_count INTEGER NOT NULL,
                        sha256 TEXT NOT NULL,
                        created_at REAL NOT NULL
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS parse_audits (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        request_id TEXT NOT NULL,
                        grammar_name TEXT NOT NULL,
                        hardened_status TEXT NOT NULL,
                        baseline_status TEXT NOT NULL,
                        redacted_count INTEGER NOT NULL,
                        steps_used INTEGER NOT NULL,
                        duration_ms REAL NOT NULL,
                        thermal_state TEXT NOT NULL,
                        created_at REAL NOT NULL
                    );
                    """
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def seed_builtins(self, builtins: list[GrammarRecord]) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                now = time.time()
                for g in builtins:
                    conn.execute(
                        """
                        INSERT INTO grammars (
                            name, title, category, description, rules_text,
                            default_rule, rule_count, sha256, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(name) DO UPDATE SET
                            title=excluded.title,
                            category=excluded.category,
                            description=excluded.description,
                            rules_text=excluded.rules_text,
                            default_rule=excluded.default_rule,
                            rule_count=excluded.rule_count,
                            sha256=excluded.sha256;
                        """,
                        (
                            g.name,
                            g.title,
                            g.category,
                            g.description,
                            g.rules_text,
                            g.default_rule,
                            g.rule_count,
                            g.sha256,
                            now,
                        ),
                    )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def upsert_custom_grammar(self, record: GrammarRecord) -> GrammarRecord:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    INSERT INTO grammars (
                        name, title, category, description, rules_text,
                        default_rule, rule_count, sha256, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(name) DO UPDATE SET
                        title=excluded.title,
                        category=excluded.category,
                        description=excluded.description,
                        rules_text=excluded.rules_text,
                        default_rule=excluded.default_rule,
                        rule_count=excluded.rule_count,
                        sha256=excluded.sha256;
                    """,
                    (
                        record.name,
                        record.title,
                        record.category,
                        record.description,
                        record.rules_text,
                        record.default_rule,
                        record.rule_count,
                        record.sha256,
                        time.time(),
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()
        return record

    def list_grammars(self) -> list[GrammarRecord]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT name, title, category, description, rules_text,
                           default_rule, rule_count, sha256
                    FROM grammars
                    ORDER BY CASE WHEN category = 'builtin' THEN 0 ELSE 1 END, name ASC;
                    """
                ).fetchall()
            finally:
                conn.close()

        return [
            GrammarRecord(
                name=str(r[0]),
                title=str(r[1]),
                category="builtin" if str(r[2]) == "builtin" else "custom",
                description=str(r[3]),
                rules_text=str(r[4]),
                default_rule=str(r[5]),
                rule_count=int(r[6]),
                sha256=str(r[7]),
            )
            for r in rows
        ]

    def get_grammar(self, name: str) -> GrammarRecord | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT name, title, category, description, rules_text,
                           default_rule, rule_count, sha256
                    FROM grammars
                    WHERE name = ?;
                    """,
                    (name,),
                ).fetchone()
            finally:
                conn.close()
        if row is None:
            return None
        return GrammarRecord(
            name=str(row[0]),
            title=str(row[1]),
            category="builtin" if str(row[2]) == "builtin" else "custom",
            description=str(row[3]),
            rules_text=str(row[4]),
            default_rule=str(row[5]),
            rule_count=int(row[6]),
            sha256=str(row[7]),
        )

    def record_audit(
        self,
        *,
        request_id: str,
        grammar_name: str,
        hardened_status: str,
        baseline_status: str,
        redacted_count: int,
        steps_used: int,
        duration_ms: float,
        thermal_state: str,
    ) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    INSERT INTO parse_audits (
                        request_id, grammar_name, hardened_status, baseline_status,
                        redacted_count, steps_used, duration_ms, thermal_state, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        request_id,
                        grammar_name,
                        hardened_status,
                        baseline_status,
                        redacted_count,
                        steps_used,
                        duration_ms,
                        thermal_state,
                        time.time(),
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def wal_status(self) -> SqliteWalStatus:
        with self._lock:
            conn = self._connect()
            try:
                jm = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
                sync = int(conn.execute("PRAGMA synchronous;").fetchone()[0])
                integrity = str(conn.execute("PRAGMA quick_check;").fetchone()[0]).lower()
                g_count = int(conn.execute("SELECT COUNT(*) FROM grammars;").fetchone()[0])
                a_count = int(conn.execute("SELECT COUNT(*) FROM parse_audits;").fetchone()[0])
            finally:
                conn.close()
        return SqliteWalStatus(
            journal_mode=jm,
            synchronous=sync,
            integrity=integrity,
            grammars_count=g_count,
            audit_events_count=a_count,
        )


def compute_rules_sha256(rules_text: str) -> str:
    return hashlib.sha256(rules_text.encode("utf-8")).hexdigest()
