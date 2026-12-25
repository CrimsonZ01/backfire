"""Sigma and Wazuh versions of each rule must agree on the same events.

This checks logic, not Wazuh itself: wazuh-logtest does that in the lab.
"""
import json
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
         "certificate_request": "100231", "certificate_issued": "100232",
         "certificate_rejected": "100233", "dcsync": "100240", "kerberos_preauth_failure": "100198"}


def wazuh_rules():
    text = (ROOT / "detections/wazuh/backfire_rules.xml").read_text("utf-8")
    return {r.get("id"): r for r in ET.fromstring(f"<x>{text}</x>").iter("rule")}


def as_log(event):
    """The text a <regex> sees: the decoded event as compact JSON, line breaks turned into spaces."""
    flat = {part: {k: re.sub(r"[\r\n\t]", " ", v) for k, v in fields.items()} for part, fields in event.items()}
    return json.dumps({"win": flat}, separators=(",", ":"))


def wazuh_match(rule, event, rules):
    parent = rule.findtext("if_sid")
    if parent in rules:
        if not wazuh_match(rules[parent], event, rules):
            return False
    elif event["system"]["severityValue"] != {"60103": "AUDIT_SUCCESS", "60104": "AUDIT_FAILURE",
                                                "61101": "WARNING"}[parent]:
        return False
    for f in rule.iter("field"):
        _, section, name = f.get("name").split(".")
        value = event[section].get(name)
        hit = value is not None and re.search(f.text, value) is not None
        if hit == (f.get("negate") == "yes"):
            return False
    pattern = rule.findtext("regex")
    return pattern is None or re.search(pattern, as_log(event)) is not None


def sigma_match(rule, event):
    values = {k.lower(): v for k, v in event["eventdata"].items()}
    values["eventid"] = event["system"]["eventID"]
    values["provider_name"] = event["system"].get("providerName", "")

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
            fired = {i for i in PAIRS.values() if wazuh_match(rules[i], s["win"], rules)}
            self.assertEqual(fired, set(s["expect"]), s["name"])

    @unittest.skipIf(yaml is None, "PyYAML not installed")
    def test_sigma_agrees(self):
        for name, rule_id in PAIRS.items():
            rule = yaml.safe_load((ROOT / f"detections/sigma/{name}.yml").read_text("utf-8"))
            for s in samples():
                # sigma_only: Sigma cannot compare two fields of one event, so it says more.
                expected = rule_id in s["expect"] + s.get("sigma_only", [])
                self.assertEqual(sigma_match(rule, s["win"]), expected, f"{name}: {s['name']}")

    def test_every_response_rule_exists(self):
        self.assertLessEqual(set(RULES) | {"100290"}, set(wazuh_rules()))

    def test_every_rule_has_positive_and_negative_samples(self):
        everything = [set(s["expect"]) for s in samples()]
        for rule_id in PAIRS.values():
            self.assertTrue(any(rule_id in e for e in everything), rule_id)
        self.assertTrue(any(not e for e in everything))
