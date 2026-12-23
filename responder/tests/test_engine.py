import threading
import unittest

from backfire.alert import Alert
from backfire.executors import DryRun
from backfire.policy import _HARDENED, Policy, decide
from helpers import alert, engine


def summary(actions):
    return [(a["kind"], a["target"], a["state"]) for a in actions]


def host_says(action, verb, result, agent="001", detail=""):
    return {"rule": {"id": "100290"}, "agent": {"id": agent}, "data": {
        "backfire_action": str(action["id"]), "backfire_verb": verb,
        "backfire_result": result, "backfire_detail": detail}}


class Response(unittest.TestCase):
    def test_each_technique(self):
        ip = ("block_ip", "10.10.10.50", "active")
        want = {
            "100200": [ip], "100201": [ip], "100220": [ip],
            "100210": [ip, ("disable_user", "jdoe", "pending")],
            "100230": [("block_ip", "10.10.10.50", "pending"), ("disable_user", "jdoe", "pending")],
        }
        for rule, expected in want.items():
            with self.subTest(rule):
                self.assertEqual(summary(engine()[0].handle(alert(rule))), expected)
        self.assertEqual(summary(engine()[0].handle(alert("100240", ip=None))),
                         [("disable_user", "jdoe", "active")])

    def test_same_alert_twice_acts_once(self):
        e, _ = engine()
        self.assertEqual(len(e.handle(alert("100200"))), 1)
        self.assertEqual(e.handle(alert("100200")), [])

    def test_open_action_is_not_duplicated(self):
        e, _ = engine()
        e.handle(alert("100200", id="1"))
        self.assertEqual(e.handle(alert("100200", id="2")), [])
        self.assertEqual(len(e.executor.calls), 1)

    def test_expires_and_can_be_applied_again(self):
        e, clock = engine()
        e.handle(alert("100200", id="1"))
        clock.now += 899
        e.tick()
        self.assertEqual(len(e.executor.calls), 1)
        clock.now += 1
        e.tick()
        self.assertEqual(e.executor.calls[-1], ("revert", "block_ip", "10.10.10.50"))
        self.assertEqual(len(e.handle(alert("100200", id="2"))), 1)

    def test_approve_reject_revert(self):
        e, _ = engine()
        _, user = e.handle(alert("100210"))
        self.assertTrue(e.approve(user["id"], "ana"))
        self.assertFalse(e.approve(user["id"], "ana"))
        self.assertFalse(e.reject(user["id"], "ana"))
        self.assertTrue(e.revert(user["id"], "ana"))
        self.assertFalse(e.revert(user["id"], "ana"))
        self.assertFalse(e.approve(999, "ana"))

    def test_failed_apply_is_recorded(self):
        class Broken(DryRun):
            def apply(self, action):
                raise RuntimeError("agent offline")
        e, _ = engine(executor=Broken())
        with self.assertLogs("backfire", "ERROR"):
            (a,) = e.handle(alert("100200"))
        self.assertEqual((a["state"], a["error"]), ("failed", "agent offline"))

    def test_failed_revert_is_retried(self):
        class Flaky(DryRun):
            fail = True

            def revert(self, action):
                if self.fail:
                    self.fail = False
                    raise RuntimeError("timeout")
                super().revert(action)
        e, clock = engine(executor=Flaky())
        (a,) = e.handle(alert("100200"))
        clock.now += 900
        with self.assertLogs("backfire", "ERROR"):
            e.tick()
        self.assertEqual(e.store.action(a["id"])["state"], "active")
        clock.now += 60
        e.tick()
        self.assertEqual(e.store.action(a["id"])["state"], "reverted")

    def test_interrupted_action_is_undone_after_restart(self):
        e, _ = engine()
        (a,) = e.handle(alert("100200"))
        e.store.move(a["id"], "active", "running")
        e.recover()
        e.tick()
        self.assertEqual(e.store.action(a["id"])["state"], "reverted")

    def test_confirmation_from_the_host(self):
        e, _ = engine()
        (a,) = e.handle(alert("100200"))
        self.assertEqual(e.handle(host_says(a, "apply", "applied", agent="002")), [])
        self.assertIsNone(e.store.action(a["id"])["confirmed"])
        self.assertEqual(e.handle(host_says(a, "apply", "applied")), [])
        self.assertIsNotNone(e.store.action(a["id"])["confirmed"])

    def test_an_order_the_host_refused_is_not_shown_as_applied(self):
        e, _ = engine()
        (a,) = e.handle(alert("100200"))
        e.handle(host_says(a, "apply", "refused", agent="002"))
        self.assertEqual(e.store.action(a["id"])["state"], "active")
        e.handle(host_says(a, "apply", "refused", detail="directory is starting"))
        now = e.store.action(a["id"])
        self.assertEqual(now["state"], "failed")
        self.assertIn("directory is starting", now["error"])
        # and the same target can be acted on again
        self.assertEqual(e.handle(alert("100200", id="2"))[0]["state"], "active")

    def test_an_undo_the_host_refused_is_retried(self):
        e, clock = engine()
        (a,) = e.handle(alert("100200"))
        e.revert(a["id"], "ana")
        e.handle(host_says(a, "revert", "refused"))
        self.assertEqual(e.store.action(a["id"])["state"], "active")
        clock.now += 60
        e.tick()
        self.assertEqual(e.store.action(a["id"])["state"], "reverted")
        self.assertEqual(e.executor.calls.count(("revert", "block_ip", "10.10.10.50")), 2)

    def test_reports_about_nothing_are_ignored(self):
        e, _ = engine()
        for number in ("99", "x", "²", ""):
            self.assertEqual(e.handle(host_says({"id": number}, "apply", "refused")), [])

    def test_unknown_profile_is_an_error(self):
        with self.assertRaises(ValueError):
            Policy.from_dict({"profile": "hardenned"})


class AttackTheSoc(unittest.TestCase):
    """The attacker's goal here is to make the defence hurt its owner."""

    def disabled(self, e):
        return {t for verb, kind, t in e.executor.calls if (verb, kind) == ("apply", "disable_user")}

    def blocked(self, e):
        return {t for verb, kind, t in e.executor.calls if (verb, kind) == ("apply", "block_ip")}

    def test_mass_lockout_without_credentials(self):
        victims = {f"user{i}" for i in range(20)}
        for profile, expected in (("naive", victims), ("hardened", set())):
            e, _ = engine(profile)
            for i, v in enumerate(sorted(victims)):
                e.handle(alert("100220", v, id=str(i)))
            self.assertEqual(self.disabled(e), expected, profile)

    def test_a_name_without_an_authenticated_actor_is_never_punished(self):
        e, _ = engine()
        for technique in _HARDENED:
            a = Alert("1", "0", technique, "001", None, None, "victim", None, None)
            self.assertEqual(decide(a, e.policy, lambda kind: 0), [], technique)

    def test_blocking_the_siem_with_a_spoofed_source(self):
        for profile, expected in (("naive", {"10.10.10.1"}), ("hardened", set())):
            e, _ = engine(profile)
            e.handle(alert("100200", ip="10.10.10.1"))
            self.assertEqual(self.blocked(e), expected, profile)

    def test_disabling_the_administrator(self):
        for name in ("Administrator", "CORP\\administrator", "administratör@corp.lab"):
            naive, _ = engine("naive")
            naive.handle(alert("100240", name, ip=None))
            self.assertEqual(len(self.disabled(naive)), 1)
            hard, _ = engine()
            (a,) = hard.handle(alert("100240", name, ip=None))
            self.assertEqual((a["state"], self.disabled(hard)), ("denied", set()), name)

    def test_budget_stops_a_chain_of_stolen_accounts(self):
        e, clock = engine()
        states = [e.handle(alert("100240", f"u{i}", ip=None, id=str(i)))[0]["state"] for i in range(5)]
        self.assertEqual(states, ["active", "active", "pending", "pending", "pending"])
        clock.now += 601
        self.assertEqual(e.handle(alert("100240", "later", ip=None, id="9"))[0]["state"], "active")

    def test_failed_orders_do_not_spend_the_budget(self):
        class Offline(DryRun):
            down = True

            def apply(self, action):
                if self.down:
                    raise RuntimeError("agent offline")
                super().apply(action)
        e, _ = engine(executor=Offline())
        with self.assertLogs("backfire", "ERROR"):
            for i in range(4):
                e.handle(alert("100240", f"u{i}", ip=None, id=str(i)))
        e.executor.down = False
        states = [e.handle(alert("100240", f"v{i}", ip=None, id=f"b{i}"))[0]["state"] for i in range(3)]
        self.assertEqual(states, ["active", "active", "pending"])

    def test_budget_holds_under_parallel_alerts(self):
        e, _ = engine()
        go = threading.Barrier(16)

        def fire(i):
            go.wait()
            e.handle(alert("100240", f"u{i}", ip=None, id=str(i)))
        threads = [threading.Thread(target=fire, args=(i,)) for i in range(16)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(len(self.disabled(e)), 2)

    def test_unknown_networks_need_a_human(self):
        e, _ = engine()
        self.assertEqual(e.handle(alert("100200", ip="8.8.8.8"))[0]["state"], "pending")
