import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from datetime import datetime
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree

import openpyxl
import xlrd

from scripts.show_package_workbook import _BinaryWriter, _XmlWriter, workbook_output


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "export_access_rules_excel.py"
LABEL = '=Review, "café" [,] 東京'
UNKNOWN = "22345678-0000-4000-8000-000000000001"


class ExportAccessRulesExcelTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "package"
        self.source.mkdir()
        layer = {"uid": "base", "name": "Base", "domain": "Layer domain", "htmlFileName": "base.html"}
        index = {"policyPackages": [{"packageName": "HQ", "accessLayers": [layer],
                                     "natLayer": {"htmlFileName": "nat.html"}}]}
        self.put("index.json", index)
        self.put("objects.json", [{"uid": uid, "name": name} for uid, name in [
            ("host", "Web host"), ("log", "Log"), ("allow", "Accept"), ("any", "Any"),
            ("svc", "HTTPS"), ("user", "Auditor"), ("child", "Inspection"),
        ]])
        self.rule = {
            "type": "access-rule", "uid": "rule-id", "rule-number": 51, "name": LABEL, "enabled": True,
            "domain": {"name": "Rule domain", "uid": "domain-id", "domain-type": "domain"}, "action": "allow",
            "source": ["host", {"uid": "any"}, "host"], "destination": ["any", UNKNOWN],
            "destination-negate": True, "service": ["svc"], "comments": "=1+1",
            "content": ["any"], "time": ["any"], "vpn": ["any"], "install-on": ["host"],
            "tags": [{"uid": "tag", "name": "External"}], "track": {"type": "log", "per-connection": True},
            "hits": {"value": 34875, "first-date": {"iso-8601": "2026-01-02T01:15:05.125+05:30"},
                     "last-date": {"iso-8601": "2026-01-02T12:00-0400"}},
            "meta-info": {"creator": "user", "creation-time": {"iso-8601": "2025-10-10T11:08-0400",
                                                              "posix": 1760108891185},
                          "last-modify-time": {"iso-8601": "2026-01-05T09:00:00Z"}},
            "custom-fields": {"field-1": UNKNOWN},
            "action-settings": {"linked-object": "host"},
        }
        self.put("base.json", [
            {"type": "access-section", "name": "Outbound", "from": 51, "to": 51},
            dict(self.rule, **{"inline-layer": "child"}), dict(self.rule, enabled=False, **{"inline-layer": "child"}),
            dict(self.rule, enabled="false"), dict(self.rule, enabled=False, **{"inline-layer": "child"}),
        ])
        self.put("base.html", b'var inline_layer_uid_to_file_name = {"child":"inline.html"};\nvar data = [];')
        self.put("inline.json", [{"type": "access-section", "name": "Nested", "rulebase": [
            {"type": "access-rule", "uid": "inner", "enabled": True, "rule-number": 1,
             "data": ["any"], "data-negate": True, "track": "log", "inline-layer": "base"},
        ]}])
        self.put("nat.json", [dict(self.rule, name="Wrong layer")])

    def put(self, name, value):
        data = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False).encode()
        (self.source / name).write_bytes(data)

    def invoke(self, source, *options):
        return subprocess.run([sys.executable, "-X", "utf8", "-B", str(SCRIPT), str(source), *options],
                              capture_output=True, encoding="utf-8", cwd=self.root, timeout=40)

    def archive(self):
        path = self.root / "show_package.tar.gz"
        with tarfile.open(path, "w:gz") as out:
            for file in self.source.iterdir():
                out.add(file, arcname="./" + file.name)
        return path

    def report(self, xlsm, source, *options):
        path = self.root / ("rules.xlsm" if xlsm else "rules.xls")
        flags = ["--xlsm"] if xlsm else []
        result = self.invoke(source, "-o", str(path), *flags, *options)
        self.assertEqual(result.returncode, 0, result.stderr)
        return path, result

    def test_both_formats_resolve_and_preserve_excel_types(self):
        dates = {
            "Created": datetime(2025, 10, 10, 15, 8, 11, 185000), "Modified": datetime(2026, 1, 5, 9),
            "First hit": datetime(2026, 1, 1, 19, 45, 5, 125000), "Last hit": datetime(2026, 1, 2, 16),
        }
        for xlsm in (False, True):
            with self.subTest(xlsm=xlsm):
                path, result = self.report(xlsm, self.archive() if xlsm else self.source)
                self.assertEqual(result.stderr, "")
                self.assertIn("2 enabled rules", result.stdout)
                self.assertIn("2 disabled, 1 with missing or invalid", result.stdout)
                if xlsm:
                    with zipfile.ZipFile(path) as archive:
                        manifest = ElementTree.fromstring(archive.read("[Content_Types].xml"))
                        types = {item.get("PartName"): item.get("ContentType") for item in manifest}
                        self.assertEqual(types["/xl/workbook.xml"], "application/vnd.ms-excel.sheet.macroEnabled.main+xml")
                        self.assertNotIn("xl/vbaProject.bin", archive.namelist())
                    book = openpyxl.load_workbook(path)
                    self.addCleanup(book.close)
                    sheet = book["Rules"]
                    self.assertEqual(sheet.freeze_panes, "A2")
                    titles, *values = sheet.values
                    self.assertEqual(sheet.cell(2, titles.index("Rule name") + 1).data_type, "s")
                    self.assertEqual(sheet.cell(2, titles.index("Hits") + 1).data_type, "n")
                    self.assertEqual(sheet.cell(2, titles.index("Track per connection") + 1).data_type, "b")
                    for name, expected in dates.items():
                        cell = sheet.cell(2, titles.index(name) + 1)
                        self.assertEqual((cell.data_type, cell.value), ("d", expected), name)
                        self.assertEqual(cell.number_format, openpyxl.styles.numbers.BUILTIN_FORMATS[22])
                        self.assertEqual(sheet.column_dimensions[cell.column_letter].number_format, cell.number_format)
                        self.assertIsNone(sheet.cell(3, cell.column).value)
                else:
                    self.assertEqual(path.read_bytes()[:8], bytes.fromhex("d0cf11e0a1b11ae1"))
                    book = xlrd.open_workbook(path, formatting_info=True)
                    sheet = book.sheet_by_name("Rules")
                    titles, *values = [sheet.row_values(i) for i in range(sheet.nrows)]
                    self.assertEqual(sheet.cell_type(1, titles.index("Rule name")), xlrd.XL_CELL_TEXT)
                    self.assertEqual(sheet.cell_type(1, titles.index("Hits")), xlrd.XL_CELL_NUMBER)
                    self.assertEqual(sheet.cell_type(1, titles.index("Track per connection")), xlrd.XL_CELL_BOOLEAN)
                    for name, expected in dates.items():
                        col = titles.index(name)
                        cell = sheet.cell(1, col)
                        self.assertEqual(cell.ctype, xlrd.XL_CELL_DATE, name)
                        self.assertEqual(xlrd.xldate_as_datetime(cell.value, book.datemode), expected, name)
                        self.assertEqual(book.xf_list[cell.xf_index].format_key, 22)
                        self.assertEqual(book.xf_list[sheet.colinfo_map[col].xf_index].format_key, 22)
                        self.assertEqual(sheet.cell_value(2, col), "")
                parent, child = [dict(zip(titles, row)) for row in values]
                for key, expected in {
                    "Package": "HQ", "Domain": "Layer domain", "Section": "Outbound", "Rule domain": "Rule domain",
                    "Rule name": LABEL, "Rule number": 51, "Rule UID": "rule-id", "Action": "Accept",
                    "Source": "Web host\nAny\nWeb host", "Destination": "NOT (Any\n" + UNKNOWN + ")",
                    "Service": "HTTPS", "Track type": "Log", "Hits": 34875, "Created by": "Auditor",
                    "Tags": "External", "Comments": "=1+1",
                }.items():
                    self.assertEqual(parent[key], expected, key)
                extra = json.loads(parent["Additional fields"])
                self.assertEqual(extra["action-settings"]["linked-object"], "Web host")
                self.assertEqual(extra["custom-fields"]["field-1"], UNKNOWN)
                self.assertEqual(extra["meta-info"]["creation-time"]["posix"], 1760108891185)
                self.assertEqual(extra["domain"]["domain-type"], "domain")
                self.assertEqual((child["Layer"], child["Section"], child["Track type"], child["Content"]),
                                 ("Inspection", "Nested", "Log", "NOT (Any)"))

    def test_notes_in_both_workbook_formats(self):
        self.put("inline.json", [dict(self.rule, name="Block DNS", service=[{
            "type": "service-udp", "name": "Lookups", "port": "53"
        }]), dict(self.rule, name="Rule 42", enabled=False)])
        for xlsm in (False, True):
            with self.subTest(xlsm=xlsm):
                path, _ = self.report(xlsm, self.source)
                if xlsm:
                    book = openpyxl.load_workbook(path)
                    self.addCleanup(book.close)
                    sheet = book["Rules"]
                    titles, parent, child = sheet.values
                    self.assertTrue(sheet.cell(3, titles.index("Our Notes") + 1).alignment.wrap_text)
                else:
                    book = xlrd.open_workbook(path, formatting_info=True)
                    sheet = book.sheet_by_name("Rules")
                    titles, parent, child = [sheet.row_values(i) for i in range(sheet.nrows)]
                    style = book.xf_list[sheet.cell_xf_index(2, titles.index("Our Notes"))]
                    self.assertTrue(style.alignment.text_wrapped)
                self.assertEqual(list(titles[-2:]), ["Our Notes", "Additional fields"])
                self.assertFalse(parent[-2])
                mismatch, dns = child[-2].splitlines()
                self.assertIn("‘Block’ and the action is Accept", mismatch)
                self.assertIn("UDP/53 without TCP/53", dns)
                self.assertEqual(child[titles.index("Comments")], "=1+1")
                self.assertEqual(json.loads(child[-1])["service"][0]["port"], "53")

    def test_timestamp_fallbacks_and_unusable_input(self):
        self.put("base.json", [dict(self.rule, **{
            "hits": {"first-date": {"posix": 0}, "last-date": {"iso-8601": "invalid"}},
            "meta-info": {"creation-time": {"posix": "invalid", "iso-8601": "2026-01-05T09:00:00"},
                          "last-modify-time": {"iso-8601": "1800-01-01T00:00:00Z"}},
        })])
        path, result = self.report(True, self.source, "--warnings")
        self.assertIn("creation-time.posix", result.stderr)
        self.assertIn("hits.last-date", result.stderr)
        self.assertIn("last-modify-time", result.stderr)
        book = openpyxl.load_workbook(path)
        self.addCleanup(book.close)
        head, data = book.active.values
        row = dict(zip(head, data))
        self.assertEqual(row["First hit"], datetime(1970, 1, 1))
        self.assertEqual(row["Created"], datetime(2026, 1, 5, 9))
        self.assertIsNone(row["Last hit"])
        self.assertIsNone(row["Modified"])
        self.assertEqual(json.loads(row["Additional fields"])["hits"]["last-date"]["iso-8601"], "invalid")

    def test_index_input_progress_and_optional_warnings(self):
        _, result = self.report(False, self.source / "index.json", "--progress", "--warnings")
        self.assertIn("4/4 scanned", result.stderr)
        self.assertIn("written=1", result.stderr)
        self.assertIn("HQ / Base, rule 51 (rule-id): destination: unresolved", result.stderr)
        self.assertIn("enabled: expected a JSON boolean", result.stderr)
        self.assertNotIn("unresolved", result.stdout)

    def test_shared_layer_resolves_against_each_packages_own_dictionary(self):
        layer = {"name": "Shared", "htmlFileName": "shared.html"}
        self.put("index.json", {"policyPackages": [
            {"packageName": name, "accessLayers": [layer]} for name in ("East", "West")
        ]})
        self.put("shared.json", [{"type": "access-rule", "enabled": True, "inline-layer": "inner"}])
        self.put("inner.json", [{"type": "access-rule", "enabled": True, "source": ["same"]}])
        for name in ("East", "West"):
            self.put(f"{name}_objects.json", [{"uid": "same", "name": f"{name} site"},
                                              {"uid": "inner", "name": "Inner", "htmlFileName": "inner.html"}])
        path, _ = self.report(True, self.archive())
        book = openpyxl.load_workbook(path)
        self.addCleanup(book.close)
        head, *rows = book.active.values
        self.assertEqual([(r[head.index("Package")], r[head.index("Layer")], r[head.index("Source")]) for r in rows],
                         [("East", "Shared", None), ("East", "Inner", "East site"),
                          ("West", "Shared", None), ("West", "Inner", "West site")])

    def test_inner_layers_expand_in_place_at_first_enabled_use(self):
        def rule(uid, number, child=None, enabled=True):
            record = {"uid": uid, "rule-number": number, "type": "access-rule", "enabled": enabled}
            if child:
                record["inline-layer"] = child
            return record

        roots = [{"uid": "base", "name": "Base", "htmlFileName": "base.html"},
                 {"uid": "b", "name": "Inspection", "htmlFileName": "also-indexed.html"},
                 {"uid": "end", "name": "Final", "htmlFileName": "final.html"}]
        self.put("index.json", {"policyPackages": [{"packageName": "HQ", "accessLayers": roots}]})
        self.put("objects.json", [{"uid": "a", "name": "Inspection"}, {"uid": "b", "name": "Inspection"},
                                  {"uid": "g", "name": "Logging"}])
        self.put("base.html", b'var inline_layer_uid_to_file_name = {"a":"a.html"};')
        self.put("base.json", [rule("disabled", 10, "a", False), rule("before", 15),
                               rule("first", 20, "a"), rule("again", 25, "a"),
                               rule("other", 30, "b"), rule("after", 35)])
        self.put("a.json", [{"type": "access-section", "name": "Inside", "rulebase": [
            rule("nested-call", 1, "g"), rule("hidden", 2, enabled=False), rule("resume", 3),
        ]}])
        self.put("a.html", b'var inline_layer_uid_to_file_name = {"g":"g.html"};')
        self.put("g.json", [rule("cycle", 1, "a")])
        self.put("also-indexed.json", [rule("shared-grandchild", 1, "g")])
        self.put("final.json", [rule("final", 1)])
        expected = [
            ("before", "Base", "", 15), ("first", "Base", "", 20),
            ("nested-call", "Inspection", "Inside", 1), ("cycle", "Logging", "", 1),
            ("resume", "Inspection", "Inside", 3), ("again", "Base", "", 25),
            ("other", "Base", "", 30), ("shared-grandchild", "Inspection", "", 1),
            ("after", "Base", "", 35), ("final", "Final", "", 1),
        ]
        for xlsm in (False, True):
            with self.subTest(xlsm=xlsm):
                path, _ = self.report(xlsm, self.archive() if xlsm else self.source)
                if xlsm:
                    book = openpyxl.load_workbook(path, read_only=True)
                    try:
                        headers, *data = book["Rules"].values
                    finally:
                        book.close()
                else:
                    sheet = xlrd.open_workbook(path).sheet_by_name("Rules")
                    headers, *data = [sheet.row_values(i) for i in range(sheet.nrows)]
                rows = [dict(zip(headers, row)) for row in data]
                self.assertEqual([(r["Rule UID"], r["Layer"], r["Section"] or "", r["Rule number"])
                                  for r in rows], expected)

    def test_only_enabled_access_rules_can_open_a_child(self):
        self.put("inline.json", b'[invalid JSON')
        self.put("base.json", [
            dict(self.rule, enabled=False, **{"inline-layer": "child"}),
            dict(self.rule, enabled=False, **{"inline-layer": {}}),
            dict(self.rule, enabled="true", **{"inline-layer": "missing"}),
            dict(self.rule, type="place-holder", **{"inline-layer": "child"}),
            self.rule,
        ])
        path, result = self.report(False, self.source)
        self.assertIn("1 enabled rules", result.stdout)
        self.assertEqual(result.stderr, "")
        previous = path.read_bytes()
        self.put("base.json", [dict(self.rule, **{"inline-layer": "missing"})])
        result = self.invoke(self.source, "-o", str(path))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing", result.stderr)
        self.assertEqual(path.read_bytes(), previous)

    def test_each_caller_checks_child_even_after_first_expansion(self):
        callers = [dict(self.rule, uid=uid, name=uid, **{"inline-layer": "child"})
                   for uid in ("first", "second")]
        self.put("base.json", callers)
        for child, empty in (([], True), ([dict(self.rule, enabled=False)], True),
                             ([dict(self.rule, enabled=True)], False),
                             ([dict(self.rule, enabled="unknown")], False),
                             ([dict(self.rule, type="place-holder")], False)):
            with self.subTest(child=child):
                self.put("inline.json", child)
                path, _ = self.report(True, self.source)
                book = openpyxl.load_workbook(path, read_only=True)
                try:
                    headers, *data = book["Rules"].values
                finally:
                    book.close()
                notes = {r[headers.index("Rule UID")]: r[headers.index("Our Notes")] or "" for r in data}
                for uid in ("first", "second"):
                    self.assertEqual("Inline layer Inspection contains no enabled Access Control rules"
                                     in notes[uid], empty)

    def test_related_notes_use_inline_layer_order_in_both_formats(self):
        base = dict(self.rule, name="Payroll API", source=["host"], destination=["host"],
                    **{"action-settings": {}, "content-direction": "any", "destination-negate": False})
        self.put("base.json", [dict(base, uid="parent", action="Drop"),
                               dict(base, uid="caller", name="Inspect traffic", **{"inline-layer": "child"})])
        self.put("inline.json", [dict(base, uid="disabled", enabled=False, action="Drop"),
                                 dict(base, uid="accept", action="Accept", **{"rule-number": 1}),
                                 dict(base, uid="reject", action="Reject", **{"rule-number": 2})])
        for xlsm in (False, True):
            with self.subTest(xlsm=xlsm):
                path, _ = self.report(xlsm, self.archive())
                if xlsm:
                    book = openpyxl.load_workbook(path, read_only=True)
                    try:
                        headers, *rows = book["Rules"].values
                    finally:
                        book.close()
                else:
                    sheet = xlrd.open_workbook(path).sheet_by_name("Rules")
                    headers, *rows = [sheet.row_values(i) for i in range(sheet.nrows)]
                notes = {r[headers.index("Rule UID")]: r[headers.index("Our Notes")] or "" for r in rows}
                self.assertEqual(list(notes), ["parent", "caller", "accept", "reject"])
                self.assertFalse(notes["parent"])
                self.assertFalse(notes["caller"])
                self.assertNotIn("Earlier rule", notes["accept"])
                self.assertIn("also used by 2 (reject)", notes["accept"])
                self.assertIn("Earlier rule 1 (accept)", notes["reject"])
                self.assertIn("also used by 1 (accept)", notes["reject"])

    def test_optional_html_label_json_warning_is_always_visible(self):
        self.put("base.html", b'var rulebase = {bad label};\n'
                 b'var inline_layer_uid_to_file_name = {"child":"inline.html"};\nvar data = [];')
        _, result = self.report(False, self.source)
        self.assertIn("Invalid optional JSON label", result.stderr)
        self.assertIn("base.html", result.stderr)

    def test_repairs_report_even_without_flags_and_leave_strings_untouched(self):
        self.put("base.json", b'\xef\xbb\xbf[\n{"type":"access-rule", "enabled":true, "comments":"a \\" ,} ,] b",},\n]')
        path, result = self.report(True, self.source)
        self.assertIn("byte-order mark", result.stderr)
        self.assertIn("line 2 column", result.stderr)
        self.assertIn("2 trailing comma(s)", result.stderr)
        book = openpyxl.load_workbook(path)
        self.addCleanup(book.close)
        head, row = book.active.values
        self.assertEqual(dict(zip(head, row))["Comments"], 'a " ,} ,] b')

    def test_fatal_json_errors_leave_existing_output_intact(self):
        path = self.root / "rules.xlsm"
        path.write_bytes(b"previous")
        for raw, expected in [(b'[{', "line 1 column"), (b'[{"enabled":true,"enabled":false}]', "duplicate JSON key"),
                              (b'[,]', "line 1 column"), (b'[\xff]', "decode")]:
            with self.subTest(raw=raw):
                self.put("inline.json", raw)
                result = self.invoke(self.source, "--xlsm", "-o", str(path))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("inline.json", result.stderr)
                self.assertIn(expected, result.stderr)
                self.assertEqual(path.read_bytes(), b"previous")

    def test_empty_report_and_extension_validation(self):
        self.put("base.json", [])
        result = self.invoke(self.source)
        self.assertEqual(result.returncode, 0, result.stderr)
        sheet = xlrd.open_workbook(self.root / "access_rules.xls").sheet_by_name("Rules")
        self.assertEqual(sheet.nrows, 1)
        self.assertNotEqual(self.invoke(self.source, "-o", "wrong.xlsm").returncode, 0)
        self.assertFalse((self.root / "wrong.xlsm").exists())

    def test_sheet_rollover_and_reversible_long_values_in_both_formats(self):
        text = ("ab" * 16400) + "😀" * 17000 + " 😀\n" * 254
        for xlsm, engine in ((False, _BinaryWriter), (True, _XmlWriter)):
            with self.subTest(xlsm=xlsm), patch.object(engine, "max_rows", 3):
                path = self.root / ("long.xlsm" if xlsm else "long.xls")
                cols = (("Rule UID", 20), ("Comments", 40))
                with workbook_output(path, xlsm, cols) as out:
                    for uid in ("r1", "r2", "r3"):
                        out.append([uid, text])
                if xlsm:
                    book = openpyxl.load_workbook(path, read_only=True)
                    self.addCleanup(book.close)
                    sheets = {s.title: list(s.values) for s in book}
                else:
                    book = xlrd.open_workbook(path)
                    sheets = {s.name: [s.row_values(i) for i in range(s.nrows)] for s in book.sheets()}
                self.assertEqual(list(sheets["Rules 2"][0]), ["Rule UID", "Comments"])
                self.assertEqual(sheets["Rules 2"][1][0], "r3")
                self.assertIn("Rules 2 row 2", sheets["Rules 2"][1][1])
                parts = [r for name, rows in sheets.items() if name.startswith("Long values") for r in rows[1:]
                         if list(r[:3]) == ["Rules 2", 2, "Comments"]]
                self.assertEqual("".join(r[4] for r in sorted(parts, key=lambda r: r[3])), text)


if __name__ == "__main__":
    unittest.main()
