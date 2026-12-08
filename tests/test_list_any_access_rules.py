import csv
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "list_any_access_rules.py"
FIELDS = ["package", "domain", "layer", "rule_number", "rule_uid", "rule_name",
          "enabled", "action", "source", "destination", "destination_port"]
ANY_UID = "97aeb369-9aea-11d5-bd16-0090272ccb30"
LAYER = {"uid": "main", "name": "Main Access", "domain": "HQ", "htmlFileName": "Main_Access-HQ.html"}


def rule(number, **changes):
    base = {"uid": f"rule-{number}", "name": f"Rule {number}", "type": "access-rule",
            "rule-number": number, "enabled": True, "action": "action-drop",
            "source": [ANY_UID], "destination": [ANY_UID], "service": [ANY_UID]}
    return {**base, **changes}


class AnyAccessRuleCLITests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.archive = self.root / "show_package.tar.gz"

    def write_archive(self, rules, *, objects=(), packages=("Production",), extra=None):
        members = {
            "index.json": {"domain": "Export domain", "policyPackages": [
                {"packageName": p, "objects": {"htmlObjectsFileName": p + "_objects.html"},
                 "accessLayers": [LAYER], "natLayer": {"htmlFileName": "NAT-HQ.html"}}
                for p in packages
            ]},
            "Main_Access-HQ.json": rules,
            "NAT-HQ.json": [rule(99, type="nat-rule")],
            "orphan.json": [rule(98)],
        }
        for p in packages:
            members[p + "_objects.json"] = [
                {"uid": "action-drop", "name": "Drop", "type": "RulebaseAction"}, *objects,
            ]
        members.update(extra or {})
        with tarfile.open(self.archive, "w:gz") as archive:
            for name, data in members.items():
                raw = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode("utf-8")
                entry = tarfile.TarInfo(name)
                entry.size = len(raw)
                archive.addfile(entry, io.BytesIO(raw))

    def invoke(self, *args):
        return subprocess.run([sys.executable, "-X", "utf8", "-B", str(SCRIPT), str(self.archive), *args],
                              capture_output=True, cwd=self.root, timeout=20)

    def parse_report(self, raw):
        reader = csv.DictReader(io.StringIO(raw.decode("utf-8"), newline=""), strict=True)
        self.assertEqual(reader.fieldnames, FIELDS)
        return list(reader)

    def test_three_distinct_columns_must_reference_the_any_object(self):
        obj = {"uid": "any-from-dictionary", "name": "Any", "type": "CpmiAnyObject"}
        named_host = {"uid": "custom-host", "name": "Any", "type": "host"}
        internal = {"uid": "specific", "name": "Internal", "type": "network"}
        label = 'Deny "all",\n外部'
        self.write_archive([
            {"type": "access-section", "name": "Section"},
            rule(1, source=[obj["uid"]], destination=[{"type": "CpmiAnyObject", "name": "Any"}],
                 service=["aNy"], enabled=False, name=label, **{"destination-negate": True}),
            rule(2, source=[ANY_UID, ANY_UID], service=["https"], **{"destination-port": "Any"}),
            rule(3, source=[named_host["uid"]]), rule(4, service=[named_host]),
            rule(5, source=["anywhere"]), rule(6, service=[]),
            rule(7, source=["specific"], comments="Any", time=["Any"]),
            rule(8, type="place-holder"), rule(9, type="nat-rule"),
            rule(10, source=["specific", ANY_UID]),
            rule(11, destination=[{"uid": "97aeb36a-9aea-11d5-bd16-0090272ccb30",
                                   "name": "None", "type": "CpmiAnyObject"}]),
        ], objects=[obj, named_host, internal])
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = self.parse_report(result.stdout)
        self.assertEqual([r["rule_uid"] for r in rows], ["rule-1", "rule-10"])
        self.assertEqual(rows[0], dict(zip(FIELDS, [
            "Production", "HQ", "Main Access", "1", "rule-1", label, "false", "Drop",
            "Any", "NOT Any", "Any",
        ])))
        self.assertEqual(rows[1]["enabled"], "true")
        self.assertEqual(rows[1]["source"], "Internal | Any")

    def test_inline_and_nested_rules_listed_once_per_package(self):
        nested = {"type": "access-section", "name": "Legacy section", "rulebase": [rule(30)]}
        parent_page = (
            b'<script>\n\t\tvar rulebase = {"layer":"Main Access","domain":"HQ","type":"access"};\n'
            b'\t\tvar uid_to_name = {"child":"Child Layer"};\n'
            b'\t\tvar failed_creating_layer = false;\n'
            b'\t\tvar inline_layer_uid_to_file_name = {"child":"Actual_inline_file.html"};\n'
            b'\t\tvar data = [];\n</script>'
        )
        self.write_archive([
            nested, rule(20, source=["limited"], **{"inline-layer": "child"}),
            rule(21, service=["https"], **{"inline-layer": "child"}),
        ], packages=("East", "West"), objects=[
            {"uid": "child", "name": "Child Layer", "type": "access-layer", "domain": {"name": "HQ"}},
        ], extra={
            "Main_Access-HQ.html": parent_page,
            "Actual_inline_file.json": [rule(40), rule(41, source=["limited"], **{"inline-layer": "main"})],
        })
        output = self.root / "report.csv"
        result = self.invoke("--output", str(output))
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = self.parse_report(output.read_bytes())
        self.assertCountEqual([(r["package"], r["rule_uid"]) for r in rows],
                              [(p, uid) for p in ("East", "West") for uid in ("rule-30", "rule-40")])
        self.assertTrue(all(r["layer"] == "Child Layer" for r in rows if r["rule_uid"] == "rule-40"))

    def test_no_matches_writes_only_headers(self):
        self.write_archive([rule(1, destination=["internal"])])
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.parse_report(result.stdout), [])

    def test_csv_keeps_layer_order_and_follows_disabled_parent(self):
        self.write_archive([rule(1, enabled=False, **{"inline-layer": "child"}), rule(2)],
                           objects=[{"uid": "child", "name": "Inner", "htmlFileName": "inner.html"}],
                           extra={"inner.json": [rule(3)]})
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([r["rule_uid"] for r in self.parse_report(result.stdout)],
                         ["rule-1", "rule-2", "rule-3"])

    def test_inline_layer_from_package_dictionary_when_html_is_absent(self):
        self.write_archive([rule(1, source=["limited"], **{"inline-layer": "child"})],
                           objects=[{"uid": "child", "name": "Inner", "type": "access-layer",
                                     "domain": {"name": "SMC User"}}],
                           extra={"Inner-Management_server.json": [rule(2)]})
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        [row] = self.parse_report(result.stdout)
        self.assertEqual((row["layer"], row["rule_uid"]), ("Inner", "rule-2"))

    def test_unreadable_input_preserves_existing_output(self):
        target = self.root / "result.csv"
        target.write_bytes(b"previous report")
        missing = self.invoke("--output", str(target))
        self.assertNotEqual(missing.returncode, 0)
        self.assertEqual(target.read_bytes(), b"previous report")

        self.write_archive([rule(1)], extra={"Main_Access-HQ.json": b"["})
        malformed = self.invoke("--output", str(target))
        self.assertNotEqual(malformed.returncode, 0)
        self.assertIn(b"Main_Access-HQ.json", malformed.stderr)
        self.assertEqual(target.read_bytes(), b"previous report")

        self.write_archive([rule(1), rule(2, **{"inline-layer": "missing-child"})])
        incomplete = self.invoke("--output", str(target))
        self.assertNotEqual(incomplete.returncode, 0)
        self.assertEqual(target.read_bytes(), b"previous report")

    def test_exporter_flagged_incomplete_layer_produces_no_report(self):
        self.write_archive([rule(1)], extra={
            "Main_Access-HQ.html": b"<script>\n\t\tvar failed_creating_layer = true;\n</script>",
        })
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Main_Access-HQ.html", result.stderr)
        self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
