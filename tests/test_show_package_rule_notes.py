import unittest

from scripts.show_package_rule_notes import rule_notes


class RuleNotesTests(unittest.TestCase):
    def test_name_action_conflict(self):
        for action, name, conflict in [
            ("Drop", "ALLOW-payroll", True), ("Reject", "Accept payroll", True),
            ("Reject", "Permit payroll", True), ("Accept", "Deny payroll", True),
            ("Accept", "payroll_DROP", True), ("Accept", "Reject payroll", True),
            ("Accept", "Allow payroll", False), ("Drop", "Allowlist sync", False),
            ("Reject", "Do not allow payroll", False), ("Accept", "non-block", False),
            ("Drop", "Don't permit payroll", False), ("Drop", "Allow DNS, deny rest", False),
            ("Inner Layer", "Block payroll", False), ("unresolved", "Allow payroll", False),
        ]:
            with self.subTest(action=action, name=name):
                rule = {"name": name, "action": {"uid": "action-id"}}
                note = rule_notes(rule, {"action-id": {"name": action}})
                self.assertEqual(bool(note), conflict)
        self.assertIsNone(rule_notes({"name": "Allow payroll", "action": "Drop", "inline-layer": "child"}, {}))

    def test_generic_names(self):
        for name in (None, "  ", "Rule", " rULe_0042 ", "Rule 42", "Rule-9", "Rule #15"):
            with self.subTest(name=name):
                self.assertIn("traffic and its purpose", rule_notes({"name": name}, {}))
        for name in ("Rule 42 – Payroll DNS", "Payroll", "Firewall rules"):
            self.assertIsNone(rule_notes({"name": name}, {}))

    def test_dns_service_evidence(self):
        udp = {"type": "service-udp", "port": "53", "name": "Custom lookup"}
        objects = {
            "lookup": udp, "duplicate": {"type": "service-group", "members": ["lookup"]},
            "nested": {"type": "service-group", "members": ["duplicate", "duplicate"]},
            "cycle": {"type": "service-group", "members": ["nested", "cycle"]},
            "all": {"name": "Any", "type": "CpmiAnyObject"},
        }
        rule = {"action": {"name": "Accept"}, "name": "DNS for payroll"}
        for services, flagged in [
            (["lookup"], True), ([{"uid": "nested"}], True), (["cycle"], False),
            (["lookup", {"type": "service-tcp", "port": "54-100"}], True),
            (["lookup", {"type": "service-tcp", "port": "1-53"}], False),
            (["lookup", {"type": "service-tcp", "port": 53}], False),
            (["lookup", {"type": "service-tcp", "port": ">52"}], False),
            (["lookup", {"type": "service-tcp", "port": "<53"}], True),
            (["lookup", {"type": "service-tcp"}], False),
            ([dict(udp, port="1-1024")], False), (["lookup", "all"], False),
            (["lookup", "missing"], False), (["lookup", {"type": "service-group"}], False),
            (["lookup", {"type": "service-other"}], False),
        ]:
            with self.subTest(services=services):
                self.assertEqual(bool(rule_notes(dict(rule, service=services), objects)), flagged)
        for changes in ({"service-negate": True}, {"action": "Drop"}, {"inline-layer": "child"}):
            self.assertIsNone(rule_notes(dict(rule, service=["lookup"], **changes), objects))
