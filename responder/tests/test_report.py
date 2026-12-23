import os
import tempfile
import unittest

from backfire.engine import Engine
from backfire.executors import DryRun
from backfire.policy import Policy
from backfire.report import load, markdown, summarise
from backfire.store import Store
from helpers import CONFIG, Clock, alert

EVENT = 1_800_000_000.123456


class Report(unittest.TestCase):
    def test_from_a_real_database(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "b.db")
            store, clock = Store(path), Clock(EVENT + 2)
            engine = Engine(Policy.from_dict(CONFIG), store, DryRun(), clock)
            (first,) = engine.handle(alert("100200", id="1", ip="10.10.10.50"))
            clock.now = EVENT + 3
            engine.handle({"rule": {"id": "100290"}, "agent": {"id": "001"}, "data": {
                "backfire_action": str(first["id"]), "backfire_result": "applied"}})
            clock.now = EVENT + 6
            engine.handle(alert("100200", id="2", ip="10.10.10.51"))
            _, user = engine.handle(alert("100210", id="3", ip="10.10.10.52"))
            clock.now = EVENT + 500
            engine.approve(user["id"], "ana")
            store.close()
            lines = {(x["technique"], x["kind"]): x for x in summarise(load(path))}
        spray = lines["password_spray", "block_ip"]
        self.assertEqual(spray["actions"], 2)
        self.assertAlmostEqual(spray["executed"], 4, 3)
        self.assertAlmostEqual(spray["executed_worst"], 6, 3)
        self.assertAlmostEqual(spray["confirmed"], 3, 3)
        self.assertAlmostEqual(spray["detected"], 1.376544, 3)
        # 500 s of a person thinking must not look like a slow machine.
        self.assertIsNone(lines["kerberoast", "disable_user"]["executed"])
        self.assertIn("| password_spray | block_ip | 2 | 0 | 0 |", markdown(list(lines.values())))

    def test_empty(self):
        self.assertIn("Technique", markdown(summarise([])))
