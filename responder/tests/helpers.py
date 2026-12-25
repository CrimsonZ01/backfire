import json
import unittest
from pathlib import Path

from backfire.engine import Engine
from backfire.executors import DryRun
from backfire.policy import Policy
from backfire.store import Store

ROOT = Path(__file__).resolve().parents[2]
CONFIG = {
    "protected_users": ["administrator", "krbtgt", "breakglass"],
    "protected_networks": ["10.10.10.1/32", "10.10.10.10/32"],
    "allowed_networks": ["10.10.10.0/24"],
}
FIELDS = {"100200": "targetUserName", "100201": "targetUserName", "100210": "targetUserName",
          "100220": "targetUserName", "100230": "targetUserName", "100231": "requester",
          "100232": "requester",
          "100240": "subjectUserName"}


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def alert(rule, user="jdoe", ip="::ffff:10.10.10.50", id="1.1", agent="001"):
    event = {FIELDS[rule]: user}
    if ip is not None:
        event["ipAddress"] = ip
    return {"id": id, "timestamp": "2027-01-15T08:00:01.500+0000", "rule": {"id": rule},
            "agent": {"id": agent},
            "data": {"win": {"system": {"systemTime": "2027-01-15T08:00:00.1234567Z"},
                             "eventdata": event}}}


def engine(profile="hardened", executor=None, **over):
    clock = Clock()
    e = Engine(Policy.from_dict({**CONFIG, "profile": profile, **over}), Store(),
               executor or DryRun(), clock)
    unittest.addModuleCleanup(e.store.close)
    return e, clock


def samples():
    return [json.loads(line) for line in
            (ROOT / "detections/samples/synthetic.jsonl").read_text("utf-8").splitlines()]
