import unittest

from backfire.alert import InvalidAlert, clean_ip, clean_user, fold, parse, parse_time
from helpers import alert


class Cleaning(unittest.TestCase):
    def test_users(self):
        for raw, want in {"jdoe": "jdoe", "CORP\\JDoe": "jdoe", "jdoe@CORP.LAB": "jdoe",
                          " svc_sql ": "svc_sql", "WS01$@CORP.LAB": "ws01$", "-": None, "": None,
                          "a;b": None, "x\ny": None, "<b>x</b>": None, "a" * 65: None,
                          None: None, 5: None}.items():
            self.assertEqual(clean_user(raw), want, raw)

    def test_fold_ignores_accents_and_width(self):
        for name in ("Administratör", "ＡＤＭＩＮＩＳＴＲＡＴＯＲ", "administrator"):
            self.assertEqual(fold(name), "administrator")

    def test_ips(self):
        for raw, want in {"::ffff:10.10.10.50": "10.10.10.50", "10.10.10.50": "10.10.10.50",
                          "::1": None, "127.0.0.1": None, "0.0.0.0": None, "-": None, "": None,
                          "224.0.0.1": None, "fe80::1": None, "10.10.10.0/24": None,
                          "10.10.10.50; calc": None, None: None}.items():
            self.assertEqual(clean_ip(raw), want, raw)

    def test_time_with_seven_digits(self):
        self.assertAlmostEqual(parse_time("2027-01-15T08:00:00.1234567Z"), 1800000000.123456, 5)
        self.assertIsNone(parse_time("ayer"))


class Parsing(unittest.TestCase):
    def test_target_is_never_reported_as_actor(self):
        for rule in ("100200", "100201", "100220"):
            a = parse(alert(rule, "victim"))
            self.assertIsNone(a.actor)
            self.assertEqual(a.target, "victim")

    def test_unknown_rule_is_ignored(self):
        self.assertIsNone(parse({**alert("100210"), "rule": {"id": "5710"}}))

    def test_malformed(self):
        good = alert("100210")
        for bad in ([], None, {}, {**good, "id": ""}, {**good, "agent": {"id": "1; rm"}},
                    {**good, "rule": "x"}):
            with self.assertRaises(InvalidAlert):
                parse(bad)

    def test_missing_data_does_not_crash(self):
        for data in (None, {}, {"win": 3}, {"win": {"eventdata": []}}):
            a = parse({**alert("100210"), "data": data})
            self.assertIsNone(a.actor)
            self.assertIsNone(a.source_ip)
