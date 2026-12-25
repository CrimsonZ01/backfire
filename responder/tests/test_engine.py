import threading
import unittest

from backfire.alert import Alert
from backfire.executors import DryRun
from backfire.policy import _HARDENED, Policy, decide
from helpers import alert, engine


def summary(actions):
    return [(a["kind"], a["target"], a["state"]) for a in actions]


def certificate(number="4", user="jdoe", id="1.1"):
    """The authority issued a certificate that says it belongs to somebody else."""
    raw = alert("100232", "CORP\\" + user, ip=None, id=id)
    raw["data"]["win"]["eventdata"].update(requestId=number, attributes="SAN:upn=administrator")
    return raw


def watch_says(number="4", requester="CORP\\jdoe", id="1.1"):
    """The server suspended a forged certificate by itself and tells the SOC."""
    return {"id": id, "timestamp": "2027-01-15T08:00:01.500+0000", "rule": {"id": "100234"}, "agent": {"id": "001"},
            "data": {"backfire_revoked": number, "backfire_requester": requester,
                     "backfire_named": "Administrator", "time": "2027-01-15T08:00:00.1234567Z"}}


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
        self.assertEqual(summary(engine()[0].handle(alert("100231", ip=None))),
                         [("disable_user", "jdoe", "pending")])
        self.assertEqual(summary(engine()[0].handle(certificate())), [("revoke_cert", "4", "active")])

    def test_a_revocation_never_undoes_itself(self):
        e, clock = engine()
        (a,) = e.handle(certificate())
        self.assertIsNone(a["expires"])
        clock.now += 365 * 86400
        e.tick()
        self.assertEqual(e.executor.calls, [("apply", "revoke_cert", "4")])
        self.assertTrue(e.revert(a["id"], "ana"))
        self.assertEqual(e.executor.calls[-1], ("revert", "revoke_cert", "4"))

    def test_what_the_server_did_by_itself_is_recorded_not_ordered(self):
        e, _ = engine()
        self.assertEqual(summary(e.handle(watch_says())), [("disable_user", "jdoe", "pending")])
        self.assertEqual(e.executor.calls, [])
        row = next(r for r in e.store.timeline() if r["kind"] == "revoke_cert")
        self.assertEqual((row["target"], row["state"], row["named"], row["expires"]), ("4", "active", "administrator", None))
        self.assertAlmostEqual(row["executed"], 1800000000.123456, 5)
        self.assertEqual(row["confirmed"], row["executed"])
        # and a person can still undo it
        self.assertTrue(e.revert(row["id"], "ana"))
        self.assertEqual(e.executor.calls, [("revert", "revoke_cert", "4")])

    def test_the_order_and_the_server_share_one_record(self):
        def rows(e):
            return [r for r in e.store.timeline() if r["kind"] == "revoke_cert"]
        # The order leaves first: the server's word corrects its time, and a late refusal changes nothing.
        e, _ = engine()
        (a,) = e.handle(certificate(id="a"))
        e.handle(watch_says(id="b"))
        e.handle(host_says(a, "apply", "refused", detail="busy"))
        (row,) = rows(e)
        self.assertEqual((row["state"], row["error"], row["reason"]), ("active", None, "the server did it by itself"))
        self.assertAlmostEqual(row["executed"], 1800000000.123456, 5)
        # The server speaks first: no order at all.
        e, _ = engine()
        e.handle(watch_says(id="a"))
        self.assertEqual(e.handle(certificate(id="b")), [])
        (row,) = rows(e)
        self.assertEqual(e.executor.calls, [])
        # Windows does know when it was issued, so the record takes that time.
        self.assertAlmostEqual(row["event_time"], 1800000000.123456, 5)

    def test_the_word_of_the_server_settles_what_was_waiting_for_a_person(self):
        e, _ = engine(budgets={"revoke_cert": 0})
        self.assertEqual(summary(e.handle(certificate(id="a"))), [("revoke_cert", "4", "pending")])
        e.handle(watch_says(id="b"))
        self.assertEqual([r["state"] for r in e.store.timeline() if r["kind"] == "revoke_cert"], ["active"])

    def test_a_report_without_a_usable_number_records_nothing(self):
        e, _ = engine()
        e.handle(watch_says(number="4;calc"))
        self.assertEqual([r["kind"] for r in e.store.timeline()], ["disable_user"])

    def test_an_interrupted_revocation_is_repeated_not_undone(self):
        e, _ = engine()
        (a,) = e.handle(certificate())
        e.store.move(a["id"], "active", "running")
        e.recover()
        e.tick()
        self.assertEqual(e.executor.calls, [("apply", "revoke_cert", "4")] * 2)
        self.assertEqual(e.store.action(a["id"])["state"], "active")

    def test_an_interrupted_undo_of_a_revocation_is_finished(self):
        e, _ = engine()
        (a,) = e.handle(certificate())
        e.store.move(a["id"], "active", "reverting", decided_by="ana")
        e.recover()
        e.tick()
        self.assertEqual(e.store.action(a["id"])["state"], "reverted")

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

    def test_waiting_for_a_person_does_not_shield_an_account(self):
        """Kerberoasting with your own account parked it, and the answer to DCSync got lost."""
        e, clock = engine()
        parked = e.handle(alert("100210", id="1.1"))[1]
        self.assertEqual((parked["target"], parked["state"]), ("jdoe", "pending"))
        clock.now += 3600
        done, = e.handle(alert("100240", id="1.2"))
        self.assertEqual(e.executor.calls[-1], ("apply", "disable_user", "jdoe"))
        # The same record, explained by the second alert and counted in today's budget.
        self.assertEqual((done["id"], done["state"], done["verdict"], done["created"], done["alert_id"]),
                         (parked["id"], "active", "auto", clock.now, "1.2"))
        self.assertEqual(e.store.recent_auto("disable_user", clock.now - 600), 1)

    def test_with_the_budget_spent_what_waits_keeps_waiting(self):
        e, _ = engine(budgets={"disable_user": 0})
        parked = e.handle(alert("100210", id="1.1"))[1]
        self.assertEqual(e.handle(alert("100240", id="1.2")), [])
        self.assertEqual(e.store.action(parked["id"])["state"], "pending")

    def test_a_certificate_in_the_name_of_a_victim_does_not_touch_the_victim(self):
        for requester, expected in (("CORP\\jdoe", [("disable_user", "jdoe", "pending")]),
                                    ("CORP\\Administrator", [("disable_user", "administrator", "denied")])):
            e, _ = engine()
            raw = alert("100231", requester, ip=None)
            raw["data"]["win"]["eventdata"]["attributes"] = "SAN:upn=ana.ruiz@corp.lab"
            self.assertEqual(summary(e.handle(raw)), expected)
            self.assertEqual(self.disabled(e), set())

    def test_many_forged_certificates_do_not_exhaust_the_response_at_once(self):
        e, _ = engine()
        states = [e.handle(certificate(str(i), id=str(i)))[0]["state"] for i in range(1, 23)]
        self.assertEqual(states, ["active"] * 20 + ["pending"] * 2)
        # and they leave the limit for accounts alone
        self.assertEqual(e.handle(alert("100240", "thief", ip=None, id="x"))[0]["state"], "active")

    def test_a_certificate_without_a_usable_number_is_left_alone(self):
        for number in ("", "4;calc", None):
            e, _ = engine()
            self.assertEqual(e.handle(certificate(number)), [], number)

    def test_the_control_group_does_not_revoke(self):
        e, _ = engine("naive")
        self.assertEqual(summary(e.handle(certificate())), [("disable_user", "jdoe", "active")])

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
