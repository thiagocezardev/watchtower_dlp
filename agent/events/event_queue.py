"""Fila local persistente de eventos (SQLite, WAL).

- Sobrevive a reinício do serviço e a queda do servidor.
- Deduplica por event_id.
- Limite de tamanho: ao exceder, descarta os mais antigos e conta os
  descartados (o contador vai no heartbeat).
- Guarda apenas o JSON do evento (metadados).
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id    TEXT NOT NULL UNIQUE,
    body        TEXT NOT NULL,
    created_at  REAL NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    next_try_at REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_next ON events(next_try_at, seq);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
"""


class EventQueue:
    def __init__(self, path: Path | str, max_events: int = 50_000) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_events = max_events
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None, timeout=5)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ---------------------------------------------------------------- write
    def put(self, event: Dict[str, Any]) -> bool:
        body = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO events(event_id, body, created_at) VALUES (?,?,?)",
                (event["event_id"], body, time.time()),
            )
            inserted = cur.rowcount == 1
            if inserted:
                self._enforce_limit()
            return inserted

    def _enforce_limit(self) -> None:
        (n,) = self._db.execute("SELECT COUNT(*) FROM events").fetchone()
        excess = n - self.max_events
        if excess > 0:
            self._db.execute(
                "DELETE FROM events WHERE seq IN (SELECT seq FROM events ORDER BY seq LIMIT ?)", (excess,)
            )
            self._db.execute(
                "INSERT INTO meta(k, v) VALUES('dropped', ?) ON CONFLICT(k) DO UPDATE SET v = v + excluded.v",
                (excess,),
            )

    # ----------------------------------------------------------------- read
    def due_batch(self, limit: int, now: float | None = None) -> List[Tuple[int, Dict[str, Any]]]:
        now = time.time() if now is None else now
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, body FROM events WHERE next_try_at <= ? ORDER BY seq LIMIT ?", (now, limit)
            ).fetchall()
        return [(seq, json.loads(body)) for seq, body in rows]

    def ack(self, seqs: List[int]) -> None:
        if not seqs:
            return
        with self._lock:
            self._db.executemany("DELETE FROM events WHERE seq = ?", [(s,) for s in seqs])

    def nack(self, seqs: List[int], base_delay: float, max_delay: float = 3600.0) -> None:
        """Reagenda com backoff exponencial por evento."""
        if not seqs:
            return
        now = time.time()
        with self._lock:
            for s in seqs:
                row = self._db.execute("SELECT attempts FROM events WHERE seq = ?", (s,)).fetchone()
                if row is None:
                    continue
                attempts = row[0] + 1
                delay = min(max_delay, base_delay * (2 ** min(attempts - 1, 10)))
                self._db.execute(
                    "UPDATE events SET attempts = ?, next_try_at = ? WHERE seq = ?", (attempts, now + delay, s)
                )

    def size(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def dropped(self) -> int:
        with self._lock:
            row = self._db.execute("SELECT v FROM meta WHERE k = 'dropped'").fetchone()
        return row[0] if row else 0
