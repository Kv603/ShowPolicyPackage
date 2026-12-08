import unittest

from scripts.show_package_archive import ANY_UID, AccessRuleLayer
from scripts.show_package_layer_notes import LayerReview
from scripts.show_package_rule_notes import rule_notes


class AdditionalRuleNotesTests(unittest.TestCase):
    def setUp(self):
        self.objects = {
            "all": {"type": "CpmiAnyObject", "name": "Any"},
            "host": {"type": "host", "name": "Build host"},
            "custom": {"type": "host", "name": "Any"},
            "ssh": {"type": "service-tcp", "name": "Custom shell", "port": 22},
            "remote": {"type": "service-group", "members": ["ssh", {"type": "service-tcp", "port": "3389"}]},
            "admin": {"type": "service-group", "members": ["remote", "ssh"]},
            "workers": {"type": "group", "name": "CI runners", "members": ["subgroup"]},
            "subgroup": {"type": "group", "members": [{"uid": "host"}]},
            "empty": {"type": "group", "name": "Pilot servers", "members": [{"type": "group", "members": []}]},
            "none": {"type": "Track", "name": "None"},
            "log": {"type": "Track", "name": "Log"},
        }
        self.rule = {"uid": "r1", "name": "Payroll API", "type": "access-rule", "enabled": True,
                     "rule-number": 10, "action": "Accept", "source": [ANY_UID], "destination": ["host"],
                     "service": ["ssh"], "install-on": ["host"], "time": ["all"], "vpn": ["all"],
                     "content": ["all"], "content-direction": "any"}

    def note(self, **changes):
        return rule_notes(dict(self.rule, **changes), self.objects) or ""

    def test_any_in_three_fields(self):
        broad = dict(source=[ANY_UID], destination=["all"], service=[{"uid": ANY_UID}])
        phrase = "Source, Destination, and Service are all Any"
        self.assertIn(phrase, self.note(**broad))
        for change in ({"destination": ["host"]}, {"source": ["custom"]}, {"source": []},
                       {"service-negate": True}, {"inline-layer": "child"}, {"action": "Drop"}):
            self.assertNotIn(phrase, self.note(**(broad | change)))

    def test_any_source_administrative_ports(self):
        self.assertIn("accepts TCP/22, TCP/3389 from Any source", self.note(service=["admin"]))
        for change in ({"source": ["host"]}, {"source-negate": True}, {"service-negate": True},
                       {"service": [{"type": "service-tcp", "port": "1-4000"}]},
                       {"service": [{"type": "service-udp", "port": "3389"}]}, {"service": ["SSH"]}):
            self.assertNotIn("administrative access", self.note(**change))

    def test_deny_without_tracking(self):
        for track in ("none", {"type": {"uid": "none"}}):
            self.assertIn("tracking set to None", self.note(action="Reject", track=track))
        for track in ("log", None, "unresolved", {"alert": "none"}, {"type": {"name": "None", "type": "host"}}):
            self.assertNotIn("tracking set to None", self.note(action="Drop", track=track))
        self.assertNotIn("tracking set to None", self.note(track="none"))

    def test_only_empty_static_groups(self):
        self.assertIn("Destination contains only empty static groups (Pilot servers)", self.note(destination=["empty"]))
        self.assertIn("Service contains only empty static groups", self.note(service=[{"type": "service-group",
                                                                                      "members": []}]))
        cyclic = {"type": "group", "members": ["cycle"]}
        self.objects["cycle"] = cyclic
        for extra in ("host", "unknown", "cycle", {"type": "group"}, {"type": "group-with-exclusion", "members": []}):
            self.assertNotIn("only empty static groups", self.note(destination=["empty", extra]))
        self.assertNotIn("only empty static groups", self.note(destination=["empty"], **{"destination-negate": True}))

    def test_direct_member_repeated_in_static_group(self):
        sources = ["host", "workers"]
        self.assertIn("Source selects Build host directly and through CI runners", self.note(source=sources))
        for changes in ({"source": ["host"], "destination": ["workers"]},
                        {"source": sources, "source-negate": True},
                        {"source": ["host", {"type": "group-with-exclusion", "members": ["host"]}]},
                        {"source": ["host", {"type": "group", "members": [{"name": "Build host"}]}]}):
            self.assertNotIn("directly and through", self.note(**changes))

    def layer_review(self, *rules):
        return LayerReview(AccessRuleLayer("HQ", "Base", "HQ", self.objects, [("", r) for r in rules]))

    def test_opposite_decisions_in_layer_order(self):
        first = dict(self.rule, action="Drop", source=["host", "custom"])
        later = dict(first, uid="r2", action="Accept", source=["custom", {"uid": "host"}], comments="Different")
        review = self.layer_review(first, later)
        self.assertIsNone(review.earlier_conflict(first))
        self.assertIn("Earlier rule 10 (r1)", review.earlier_conflict(later))
        for changes in ({"install-on": ["custom"]}, {"time": ["host"]}, {"source-negate": True},
                        {"new-selector": True}, {"content-direction": "up"}, {"service": ["unknown"]},
                        {"action-settings": {"unknown-option": True}}, {"vpn": ["host"]},
                        {"service-resource": "custom"},
                        {"inline-layer": "child"}, {"uid": "r1"}, {"action": "Reject"}):
            review = self.layer_review(first, later)
            review.earlier_conflict(first)
            self.assertIsNone(review.earlier_conflict(later | changes), changes)
        for omitted in ("install-on", "time", "content"):
            incomplete = first.copy()
            del incomplete[omitted]
            review = self.layer_review(incomplete, later)
            review.earlier_conflict(incomplete)
            self.assertIsNone(review.earlier_conflict(later))
        self.assertIsNone(self.layer_review(later).earlier_conflict(later))

    def test_conflict_compares_legacy_data_selectors(self):
        first = dict(self.rule, action="Reject")
        later = dict(self.rule, uid="r2", icon="different")
        later["data"] = later.pop("content")
        later["data-direction"] = later.pop("content-direction")
        for negated in (True, False):
            review = self.layer_review(first, later)
            review.earlier_conflict(first)
            self.assertEqual(bool(review.earlier_conflict(dict(later, **{"data-negate": negated}))), not negated)

    def test_duplicate_descriptive_names(self):
        peer = dict(self.rule, uid="r2", name="  PAYROLL   api ", **{"rule-number": 15})
        review = self.layer_review(self.rule, peer)
        self.assertIn("15 (r2)", review.duplicate_name(self.rule))
        self.assertIn("10 (r1)", review.duplicate_name(peer))
        for change in ({"enabled": False}, {"uid": "r1"}, {"name": "Payroll DB"}):
            self.assertIsNone(self.layer_review(self.rule, peer | change).duplicate_name(self.rule))
        generic = dict(self.rule, name="Rule 42")
        self.assertIsNone(self.layer_review(generic, dict(peer, name="Rule 42")).duplicate_name(generic))
