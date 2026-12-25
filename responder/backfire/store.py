"""SQLite audit trail. Every decision is recorded, including the refusals."""
from __future__ import annotations

import sqlite3
import threading

PENDING, RUNNING, ACTIVE = "pending", "running", "active"
REVERTING, REVERTED, FAILED, DENIED, REJECTED = (
    "reverting", "reverted", "failed", "denied", "rejected")
_OPEN = (PENDING, RUNNING, ACTIVE, REVERTING)
_BY_ITSELF = "the server did it by itself"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY, rule_id TEXT, technique TEXT, agent_id TEXT, source_ip TEXT,
  actor TEXT, target TEXT, event_time REAL, alert_time REAL, received REAL NOT NULL);
CREATE TABLE IF NOT EXISTS actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id TEXT NOT NULL REFERENCES alerts(id),
  agent_id TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL, verdict TEXT NOT NULL,
  reason TEXT NOT NULL, state TEXT NOT NULL, created REAL NOT NULL, executed REAL,
  expires REAL, confirmed REAL, reverted REAL, decided_by TEXT, error TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS one_open_action ON actions(agent_id, kind, target)
  WHERE state IN ('pending','running','active','reverting');
"""


class Store:
    def __init__(self, path: str = ":memory:"):
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _run(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._db.execute(sql, args)

    def add_alert(self, a, now: float) -> bool:
        """False when this alert id was already processed (replay or retry)."""
        cur = self._run(
            "INSERT OR IGNORE INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?)",
            (a.id, a.rule_id, a.technique, a.agent_id, a.source_ip, a.actor, a.target,
             a.event_time, a.alert_time, now))
        return cur.rowcount == 1

    def add_action(self, alert, decision, state: str, now: float) -> int | None:
        """None when the same action is already open for that target."""
        try:
            return self._run(
                "INSERT INTO actions(alert_id,agent_id,kind,target,verdict,reason,state,created)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (alert.id, alert.agent_id, decision.kind, decision.target, decision.verdict,
                 decision.reason, state, now)).lastrowid
        except sqlite3.IntegrityError:
            return None

    def escalate(self, alert, decision, now: float) -> int | None:
        """What was waiting for a person no longer needs one. None if nothing was waiting."""
        with self._lock:
            rows = self._db.execute(
                "UPDATE actions SET state='running', verdict=?, reason=?, alert_id=?, created=?"
                " WHERE agent_id=? AND kind=? AND target=? AND state='pending' RETURNING id",
                (decision.verdict, decision.reason, alert.id, now,
                 alert.agent_id, decision.kind, decision.target)).fetchall()
        return rows[0][0] if rows else None

    def record_done(self, alert, kind: str, target: str, now: float) -> None:
        """The host acted by itself. If an order was on its way, its times are corrected."""
        settled = self._run(
            "UPDATE actions SET state='active', reason=?, executed=?, confirmed=?, expires=NULL, error=NULL"
            " WHERE agent_id=? AND kind=? AND target=? AND state IN ('pending','running','active')",
            (_BY_ITSELF, alert.done, alert.done, alert.agent_id, kind, target)).rowcount
        if not settled:
            self._run(
                "INSERT OR IGNORE INTO actions(alert_id,agent_id,kind,target,verdict,reason,state,"
                "created,executed,confirmed) VALUES (?,?,?,?,'auto',?,'active',?,?,?)",
                (alert.id, alert.agent_id, kind, target, _BY_ITSELF, now, alert.done, alert.done))

    def date(self, alert, kind: str, target: str) -> None:
        """This alert knows when it all started and the one that opened the action did not."""
        self._run(
            "UPDATE actions SET alert_id=? WHERE agent_id=? AND kind=? AND target=?"
            " AND state IN ('pending','running','active','reverting')"
            " AND (SELECT event_time FROM alerts WHERE id=alert_id) IS NULL",
            (alert.id, alert.agent_id, kind, target))

    def move(self, action_id: int, old: str, new: str, **fields) -> bool:
        """Atomic state change; False if someone else got there first."""
        sets = "".join(f", {name}=?" for name in fields)
        cur = self._run(f"UPDATE actions SET state=?{sets} WHERE id=? AND state=?",
                        (new, *fields.values(), action_id, old))
        return cur.rowcount == 1

    def action(self, action_id: int) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone()
        return dict(row) if row else None

    def confirm(self, action_id: int, now: float) -> bool:
        """The agent reported that the change really happened on the host."""
        return self._run("UPDATE actions SET confirmed=? WHERE id=? AND confirmed IS NULL",
                         (now, action_id)).rowcount == 1

    def recent_auto(self, kind: str, since: float) -> int:
        # A failed order changed nothing, so it does not spend the budget.
        with self._lock:
            return self._db.execute(
                "SELECT COUNT(*) FROM actions WHERE kind=? AND verdict='auto'"
                " AND state<>'failed' AND created>=?",
                (kind, since)).fetchone()[0]

    def expired(self, now: float) -> list[int]:
        with self._lock:
            return [r[0] for r in self._db.execute(
                "SELECT id FROM actions WHERE state='active' AND expires<=? ORDER BY id", (now,))]

    def interrupted(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._db.execute(
                "SELECT * FROM actions WHERE state IN ('running','reverting')")]

    def timeline(self, limit: int = 200) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._db.execute(
                "SELECT x.*, a.technique, a.rule_id, a.source_ip, a.actor, a.target AS named,"
                " a.event_time, a.alert_time, a.received"
                " FROM actions x JOIN alerts a ON a.id=x.alert_id ORDER BY x.id DESC LIMIT ?",
                (limit,))]
