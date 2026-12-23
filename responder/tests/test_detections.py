"""Sigma and Wazuh versions of each rule must agree on the same events.

This checks logic, not Wazuh itself: wazuh-logtest does that in the lab.
"""
import re
import unittest
import xml.etree.ElementTree as ET

from backfire.alert import RULES
from helpers import ROOT, samples

try:
    import yaml
except ImportError:
    yaml = None

PAIRS = {"kerberoasting": "100210", "asrep_roasting": "100220", "certificate_logon": "100230",
         "dcsync": "100240", "kerberos_preauth_failure": "100198"}


def wazuh_rules():
    text = (ROOT / "detections/wazuh/backfire_rules.xml").read_text("utf-8")
    return {r.get("id"): r for r in ET.fromstring(f"<x>{text}</x>").iter("rule")}


def wazuh_match(rule, event):
    want = {"60103": "AUDIT_SUCCESS", "60104": "AUDIT_FAILURE"}[rule.findtext("if_sid")]
    if event["system"]["severityValue"] != want:
        return False
    for f in rule.iter("field"):
        _, section, name = f.get("name").split(".")
        value = event[section].get(name)
        hit = value is not None and re.search(f.text, value) is not None
        if hit == (f.get("negate") == "yes"):
            return False
    return True


def sigma_match(rule, event):
    values = {k.lower(): v for k, v in event["eventdata"].items()}
    values["eventid"] = event["system"]["eventID"]

    def one(key, wanted):
        name, _, op = key.partition("|")
        value = values.get(name.lower())
        if value is None:
            return False
        tests = {"": lambda w: value.lower() == w.lower(), "re": lambda w: bool(re.search(w, value)),
                 "endswith": lambda w: value.lower().endswith(w.lower()),
                 "contains": lambda w: w.lower() in value.lower()}
        return any(tests[op](str(w)) for w in (wanted if isinstance(wanted, list) else [wanted]))
    d = rule["detection"]
    hits = {k: all(one(*kv) for kv in v.items()) for k, v in d.items() if k != "condition"}
    assert d["condition"] in ("selection", "selection and not 1 of filter_*")
    filtered = "filter_" in d["condition"] and any(v for k, v in hits.items() if k.startswith("filter_"))
    return hits["selection"] and not filtered


class Detections(unittest.TestCase):
    def test_wazuh_logic(self):
        rules = wazuh_rules()
        for s in samples():
            fired = {i for i in PAIRS.values() if wazuh_match(rules[i], s["win"])}
            self.assertEqual(fired, set(s["expect"]), s["name"])

    @unittest.skipIf(yaml is None, "PyYAML not installed")
    def test_sigma_agrees(self):
        for name, rule_id in PAIRS.items():
            rule = yaml.safe_load((ROOT / f"detections/sigma/{name}.yml").read_text("utf-8"))
            for s in samples():
                self.assertEqual(sigma_match(rule, s["win"]), rule_id in s["expect"],
                                 f"{name}: {s['name']}")

    def test_every_response_rule_exists(self):
        self.assertLessEqual(set(RULES) | {"100290"}, set(wazuh_rules()))

    def test_every_rule_has_positive_and_negative_samples(self):
        everything = [set(s["expect"]) for s in samples()]
        for rule_id in PAIRS.values():
            self.assertTrue(any(rule_id in e for e in everything), rule_id)
        self.assertTrue(any(not e for e in everything))
