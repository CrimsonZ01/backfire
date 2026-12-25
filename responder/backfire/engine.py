"""Glue: alert in, decisions recorded, actions executed, and undone on time."""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable

from . import store as st
from .alert import parse
from .policy import APPROVAL, AUTO, REVOKE_CERT, Policy, decide

log = logging.getLogger("backfire")
CONFIRM_RULE = "100290"


class Engine:
    def __init__(self, policy: Policy, store: st.Store, executor,
                 clock: Callable[[], float] = time.time):
        self.policy, self.store, self.executor, self.clock = policy, store, executor, clock
        # Deciding and recording must be one step, or parallel alerts overspend the budget.
        self._decide = threading.Lock()

    def recover(self) -> None:
        """After a crash we cannot know if an action landed, so undo it.

        What never expires is repeated instead: undoing it would favour the attacker.
        """
        for a in self.store.interrupted():
            if a["state"] == st.RUNNING and not self.policy.ttl[a["kind"]]:
                self._apply(a["id"])
            else:
                self.store.move(a["id"], a["state"], st.ACTIVE, expires=self.clock())

    def handle(self, raw: object) -> list[dict]:
        accepted = self.accept(raw)
        self.execute(accepted)
        return [self.store.action(i) for i, _ in accepted]

    def accept(self, raw: object) -> list[tuple[int, str]]:
        """Decide and record, without touching any host."""
        if self._confirmation(raw):
            return []
        alert = parse(raw)
        if alert is None:
            return []
        now, ready = self.clock(), []
        with self._decide:
            if not self.store.add_alert(alert, now):
                return []
            if alert.done is not None and alert.certificate:
                self.store.record_done(alert, REVOKE_CERT, alert.certificate, now)
            since = now - self.policy.budget_window
            for d in decide(alert, self.policy, lambda k: self.store.recent_auto(k, since)):
                state = {AUTO: st.RUNNING, APPROVAL: st.PENDING}.get(d.verdict, st.DENIED)
                action_id = self.store.add_action(alert, d, state, now)
                if action_id is None and state == st.RUNNING:
                    # Or an attacker would park their account first and act freely afterwards.
                    action_id = self.store.escalate(alert, d, now)
                if action_id is not None:
                    ready.append((action_id, state))
                elif alert.event_time is not None:
                    self.store.date(alert, d.kind, d.target)
        return ready

    def execute(self, accepted: list[tuple[int, str]]) -> None:
        for action_id, state in accepted:
            if state == st.RUNNING:
                self._apply(action_id)

    def _confirmation(self, raw: object) -> bool:
        if not isinstance(raw, dict) or not isinstance(raw.get("rule"), dict):
            return False
        if str(raw["rule"].get("id")) != CONFIRM_RULE:
            return False
        data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
        agent = raw.get("agent") if isinstance(raw.get("agent"), dict) else {}
        number = str(data.get("backfire_action", ""))
        action = self.store.action(int(number)) if number.isascii() and number.isdigit() else None
        # Only the host that got the order may report on it.
        if action is None or str(agent.get("id")) != action["agent_id"]:
            return True
        result, verb = data.get("backfire_result"), data.get("backfire_verb")
        detail = f"refused by the host: {data.get('backfire_detail', '')}"[:300]
        if result == "applied":
            self.store.confirm(action["id"], self.clock())
        elif result == "refused" and verb == "apply" and action["confirmed"] is None:
            for state in (st.RUNNING, st.ACTIVE):
                self.store.move(action["id"], state, st.FAILED, error=detail)
        elif result == "refused" and verb == "revert":
            for state in (st.REVERTING, st.REVERTED):
                self.store.move(action["id"], state, st.ACTIVE, reverted=None,
                                expires=self.clock() + 60, error=detail)
        return True

    def _apply(self, action_id: int) -> bool:
        a = self.store.action(action_id)
        try:
            self.executor.apply(a)
        except Exception as exc:  # the audit trail must record any failure
            log.exception("action %s failed", action_id)
            self.store.move(action_id, st.RUNNING, st.FAILED, error=str(exc)[:300])
            return False
        now, ttl = self.clock(), self.policy.ttl[a["kind"]]
        return self.store.move(action_id, st.RUNNING, st.ACTIVE, executed=now,
                               expires=now + ttl if ttl else None)

    def approve(self, action_id: int, who: str) -> bool:
        return (self.store.move(action_id, st.PENDING, st.RUNNING, decided_by=who)
                and self._apply(action_id))

    def reject(self, action_id: int, who: str) -> bool:
        return self.store.move(action_id, st.PENDING, st.REJECTED, decided_by=who)

    def revert(self, action_id: int, who: str) -> bool:
        if not self.store.move(action_id, st.ACTIVE, st.REVERTING, decided_by=who):
            return False
        try:
            self.executor.revert(self.store.action(action_id))
        except Exception as exc:
            log.exception("revert %s failed", action_id)
            # Stay active and retry in a minute: a forgotten lockout is an outage.
            self.store.move(action_id, st.REVERTING, st.ACTIVE,
                            expires=self.clock() + 60, error=str(exc)[:300])
            return False
        return self.store.move(action_id, st.REVERTING, st.REVERTED,
                               reverted=self.clock(), error=None)

    def tick(self) -> None:
        for action_id in self.store.expired(self.clock()):
            self.revert(action_id, "timer")

    def run_timer(self, stop: threading.Event, every: float = 1.0) -> None:
        while not stop.wait(every):
            try:
                self.tick()
            except Exception:
                log.exception("timer")
