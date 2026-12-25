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

    def test_certificate_request_says_who_asked_and_in_whose_name(self):
        for attributes, name in {
                "CertificateTemplate:VPN SAN:upn=Administrator@corp.lab": "administrator",
                "SAN:upn=jdoe@corp.lab&upn=ana.ruiz": "ana.ruiz",
                "SAN:dns=dc01.corp.lab": "dc01.corp.lab",
                "SAN:upn=jdoe@corp.lab": None, "SAN:upn=": None, "SAN:upn=<b>": None,
                "CertificateTemplate:User": None, None: None, 5: None}.items():
            raw = alert("100231", "CORP\\JDoe", ip=None)
            raw["data"]["win"]["eventdata"]["attributes"] = attributes
            a = parse(raw)
            self.assertEqual((a.technique, a.actor, a.target), ("cert_request", "jdoe", name), attributes)

    def test_certificate_number(self):
        for number, want in {"4": "4", "123456789": "123456789", "1234567890": None, "4;calc": None,
                             "4\n": None, "-4": None, "٤": None, "": None, None: None, 4: None}.items():
            raw = alert("100232", ip=None)
            raw["data"]["win"]["eventdata"]["requestId"] = number
            self.assertEqual(parse(raw).certificate, want, repr(number))

    def test_report_of_the_server_itself(self):
        a = parse({**alert("100210"), "rule": {"id": "100234"}, "data": {
            "backfire_revoked": "7", "backfire_requester": "CORP\\JDoe", "backfire_named": "Administrator",
            "time": "2027-01-15T08:00:00.1234567Z"}})
        self.assertEqual((a.technique, a.actor, a.target, a.certificate, a.source_ip),
                         ("cert_suspended", "jdoe", "administrator", "7", None))
        self.assertAlmostEqual(a.done, 1800000000.123456, 5)
        self.assertIsNone(a.event_time)    # when it was issued, the server only knows to the second
        self.assertIsNone(parse(alert("100210")).done)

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
