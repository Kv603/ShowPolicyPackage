import csv
import io
import json
import os
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import call, patch

import dns.resolver


EXPORTER = Path(__file__).resolve().parents[1] / "scripts" / "export_objects.py"
DNS_REPORT = "fqdn_objects.csv"
IP_REPORT = "ip_network_objects.csv"
URL_REPORT = "application_site_urls.csv"
COMMON = ["package", "domain", "uid", "name", "object_type"]
DNS_HEADERS = COMMON + ["dns_name", "match_mode", "dns_status", "first_ip", "comment"]
IP_HEADERS = COMMON + [
    "address", "prefix_length", "object_cidr", "reserved",
    "iana_assignment", "lookup_ip", "registry_cidrs", "owner", "asn", "lookup_status",
    "range_first", "range_last", "comment",
]
URL_HEADERS = COMMON + [
    "url_index", "url_value", "urls_defined_as_regular_expression", "hostname",
    "dns_status", "first_ip", "comment",
]


class ExportObjectsCLITests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.archive = self.root / "show_package.tar.gz"

    def write_export(self, dictionaries):
        packages = [
            {"packageName": name, "objects": {"htmlObjectsFileName": name + "_objects.html"}}
            for name in dictionaries
        ]
        entries = {
            name.replace(" ", "_") + "_objects.json": value for name, value in dictionaries.items()
        }
        entries["index.json"] = {"domain": "München", "policyPackages": packages}
        entries["layer.json"] = [{"uid": "wrong-source", "name": ".layer.test", "type": "dns-domain"}]
        entries["Sales_EU_gateway_objects.json"] = [
            {"uid": "wrong-source", "type": "host", "ipv4-address": "10.0.0.9"}
        ]
        with tarfile.open(self.archive, "w:gz", format=tarfile.GNU_FORMAT) as archive:
            for name, value in entries.items():
                data = value if isinstance(value, bytes) else json.dumps(value, ensure_ascii=False).encode()
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))

    def export(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(EXPORTER), str(self.archive), *map(str, args)],
            cwd=self.root, capture_output=True, text=True, timeout=30,
        )

    def read_report(self, path, headers):
        with path.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream, strict=True)
            self.assertEqual(reader.fieldnames, headers)
            rows = list(reader)
        for row in rows:
            self.assertEqual(list(row), headers)
            self.assertNotIn(None, row.values())
        return rows

    def test_standalone_objects_without_index(self):
        self.archive = self.root / "export folder" / "objects.json"
        self.archive.parent.mkdir()
        self.archive.write_text(json.dumps([
            {"type": "host", "ipv4-address": "1.1.1.1", "domain": {"name": "Global"}},
            {"type": "dns-domain", "name": ".example.org", "is-sub-domain": False},
            {"type": "application-site", "url-list": ["https://example.org/path"], "domain": "Local"},
        ]), encoding="utf-8")
        result = self.export("--no-registry", "--verbose", "--progress")
        self.assertEqual(result.returncode, 0, result.stderr)
        [ip] = self.read_report(self.root / IP_REPORT, IP_HEADERS)
        [dns] = self.read_report(self.root / DNS_REPORT, DNS_HEADERS)
        [url] = self.read_report(self.root / URL_REPORT, URL_HEADERS)
        self.assertEqual((ip["package"], dns["package"], url["package"]), ("", "", ""))
        self.assertEqual((ip["domain"], dns["domain"], url["domain"]), ("Global", "", "Local"))
        self.assertEqual(ip["lookup_status"], "NOT_REQUESTED")
        self.assertEqual((dns["dns_name"], url["hostname"]), ("example.org", "example.org"))

    def test_named_dictionary_ignores_neighboring_files(self):
        self.archive = self.root / "Sales_EU_objects.JSON"
        self.archive.write_text('[{"type":"host","ipv4-address":"10.0.0.1"}]', encoding="utf-8")
        (self.root / "index.json").write_text("broken", encoding="utf-8")
        result = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        [ip] = self.read_report(self.root / IP_REPORT, IP_HEADERS)
        self.assertEqual(ip["package"], "Sales_EU")

    def test_invalid_standalone_objects_preserve_reports(self):
        self.archive = self.root / "objects.json"
        report = self.root / DNS_REPORT
        report.write_bytes(b"previous")
        for data, message in (("[", "Invalid JSON"), ("{}", "array of objects"), ("[{}, 1]", "Entry 2")):
            with self.subTest(data=data):
                self.archive.write_text(data, encoding="utf-8")
                result = self.export()
                self.assertEqual(result.returncode, 1)
                self.assertIn("objects.json", result.stderr)
                self.assertIn(message, result.stderr)
                self.assertEqual(report.read_bytes(), b"previous")
                self.assertFalse((self.root / IP_REPORT).exists())

    @unittest.skipUnless(os.environ.get("EXPORT_OBJECTS_EXE"), "set EXPORT_OBJECTS_EXE to test a build")
    def test_relocated_executable(self):
        self.write_export({"Sales EU": [
            {"type": "host", "name": "dual", "ipv4-address": "0.0.0.0", "ipv6-address": "2001:db8::4"},
            {"type": "host", "name": "public", "ipv4-address": "1.1.1.1"},
            {"type": "dns-domain", "name": ".bücher.test", "is-sub-domain": False},
            {"type": "application-site", "name": "site", "url-list": ["https://example.test/path"]},
        ]})
        source = self.export("--no-registry")
        self.assertEqual(source.returncode, 0, source.stderr)
        folder = self.root / "portable tools"
        folder.mkdir()
        exe = shutil.copy2(Path(os.environ["EXPORT_OBJECTS_EXE"]).resolve(), folder)
        env = dict(os.environ, PYTHONPATH="", PYTHONHOME="", PATH="")
        result = subprocess.run(
            [exe, self.archive.name, "--output-dir", "exe reports", "--verbose", "--progress", "--no-registry"],
            cwd=self.root, env=env, capture_output=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"Scanning objects", result.stderr)
        self.assertIn(b"IANA_ONLY=2", result.stderr)
        self.assertIn(b"NOT_REQUESTED=1", result.stderr)
        self.assertNotIn(b"Registry lookups:", result.stderr)
        for report in (DNS_REPORT, IP_REPORT, URL_REPORT):
            self.assertEqual((self.root / "exe reports" / report).read_bytes(),
                             (self.root / report).read_bytes())
        (self.root / "objects.json").write_text('[{"type":"host","ipv4-address":"10.0.0.1"}]', encoding="utf-8")
        direct = subprocess.run([exe, "objects.json", "--no-registry", "--dns-workers", "2"], cwd=self.root, env=env,
                                capture_output=True, timeout=60)
        self.assertEqual(direct.returncode, 0, direct.stderr)
        [ip] = self.read_report(self.root / IP_REPORT, IP_HEADERS)
        self.assertEqual((ip["address"], ip["package"]), ("10.0.0.1", ""))
        missing = subprocess.run([exe, "missing.tar.gz"], cwd=self.root, env=env,
                                 capture_output=True, timeout=60)
        self.assertEqual(missing.returncode, 1)
        self.assertIn(b"missing.tar.gz", missing.stderr)

    def test_dns_workers_cli(self):
        self.write_export({"Sample": []})
        for value in ("0", "-1", "abc"):
            result = self.export("--dns-workers", value)
            self.assertEqual(result.returncode, 2)
            self.assertIn("--dns-workers", result.stderr)
        for flags, expected in (((), 5), (("--dns-workers", "3"), 3)):
            result = self.export("--resolve-dns", "--verbose", *flags)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"up to {expected} workers", result.stderr)

    def test_feedback_flags_are_independent_and_leave_stdout_unchanged(self):
        self.write_export({"Sample": [{"type": "host", "ipv4-address": "10.1.2.3"}]})
        baseline = self.export()
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        self.assertEqual(baseline.stderr, "")
        for flags in (("--verbose",), ("--progress",), ("--verbose", "--progress")):
            with self.subTest(flags=flags):
                result = self.export(*flags)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, baseline.stdout)
                self.assertEqual("Scanning objects" in result.stderr, "--progress" in flags)
                self.assertEqual("IANA_ONLY=1" in result.stderr, "--verbose" in flags)
                self.assertNotIn("Registry lookups", result.stderr)

    def test_progress_counts_distinct_lookups_and_verbose_counts_rows(self):
        self.write_export({"Sample": [
            {"type": "host", "uid": str(i), "ipv4-address": "1.1.1.1"} for i in range(2)
        ] + [{"type": "dns-domain", "name": ".example.org", "is-sub-domain": False}]})
        with patch.object(sys, "path", [str(EXPORTER.parent), *sys.path]):
            export = runpy.run_path(str(EXPORTER))["export"]
        with patch("dns.resolver.Resolver") as resolver, patch("show_package_rdap._lookup") as lookup, \
                patch("sys.stderr", new_callable=io.StringIO) as stderr:
            resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
            lookup.return_value = {"lookup_status": "ERROR"}
            export(self.archive, self.root, resolve_dns=True, verbose=True, progress=True)
            lookup.assert_called_once()
            output = stderr.getvalue()
            self.assertRegex(output, r"DNS lookups: 100%.*1/1")
            self.assertRegex(output, r"Registry lookups: 100%.*1/1")
            self.assertIn("NXDOMAIN=1", output)
            self.assertIn("ERROR=2", output)

    def test_reports_preserve_provenance_and_csv_text(self):
        label = 'Serveur "été",\n備用'
        fqdn = {"uid": "domain-1", "name": ".Mail.Example.test", "type": "dns-domain", "is-sub-domain": False}
        host = {
            "uid": "host-1", "name": label, "type": "host", "domain": {"name": "Globál"},
            "ipv4-address": "192.0.2.50", "ipv6-address": "2001:db8::4",
        }
        network = {
            "uid": "net-1", "name": "Private subnet", "type": "network",
            "subnet4": "10.20.30.0", "subnet-mask": "255.255.255.0",
        }
        site = {"uid": "site-1", "name": label, "type": "application-site",
                "url-list": [r"\/api.wise-sandbox\.com", 'bad,\n"entry"']}
        self.write_export({"Sales EU": [host, fqdn, site], "Audit": [fqdn, network, site]})
        result = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        dns = self.read_report(self.root / DNS_REPORT, DNS_HEADERS)
        self.assertCountEqual(
            [(r["package"], r["domain"], r["uid"], r["name"], r["dns_name"],
              r["match_mode"], r["dns_status"], r["first_ip"]) for r in dns],
            [(p, "München", "domain-1", ".Mail.Example.test", "mail.example.test",
              "exact", "NOT_REQUESTED", "") for p in ("Sales EU", "Audit")],
        )
        ips = self.read_report(self.root / IP_REPORT, IP_HEADERS)
        self.assertCountEqual(
            [(r["package"], r["domain"], r["uid"], r["name"], r["object_type"],
              r["address"], r["prefix_length"], r["object_cidr"]) for r in ips],
            [
                ("Sales EU", "Globál", "host-1", label, "host", "192.0.2.50", "32", "192.0.2.50/32"),
                ("Sales EU", "Globál", "host-1", label, "host", "2001:db8::4", "128", "2001:db8::4/128"),
                ("Audit", "München", "net-1", "Private subnet", "network", "10.20.30.0",
                 "24", "10.20.30.0/24"),
            ],
        )
        for row in ips:
            self.assertEqual(row["reserved"], "yes")
            self.assertTrue(row["iana_assignment"])
            self.assertEqual(row["owner"], row["iana_assignment"])
            self.assertEqual(row["lookup_status"], "IANA_ONLY")
            for field in ("lookup_ip", "registry_cidrs", "asn"):
                self.assertEqual(row[field], "")

        self.assertTrue(all(row["object_type"] == "dns-domain" for row in dns))
        urls = self.read_report(self.root / URL_REPORT, URL_HEADERS)
        self.assertEqual(len(urls), 4)
        for package in ("Sales EU", "Audit"):
            first, second = [r for r in urls if r["package"] == package]
            self.assertEqual((first["object_type"], first["uid"], first["domain"], first["name"]),
                             ("application-site", "site-1", "München", label))
            self.assertEqual((first["url_index"], first["url_value"], first["hostname"], first["dns_status"]),
                             ("1", site["url-list"][0], "api.wise-sandbox.com", "NOT_REQUESTED"))
            self.assertEqual((second["url_index"], second["url_value"], second["dns_status"]),
                             ("2", site["url-list"][1], "INVALID_URL"))
            self.assertTrue(second["comment"])
        second = self.root / "second"
        result = self.export("--output-dir", second)
        self.assertEqual(result.returncode, 0, result.stderr)
        for filename in (DNS_REPORT, IP_REPORT, URL_REPORT):
            self.assertEqual((self.root / filename).read_bytes(), (second / filename).read_bytes())

    def test_no_matching_objects_writes_only_headers(self):
        self.write_export({"Sales EU": [{"type": "group", "members": ["unavailable-uid"]}]})
        result = self.export("--resolve-dns")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.read_report(self.root / DNS_REPORT, DNS_HEADERS), [])
        self.assertEqual(self.read_report(self.root / IP_REPORT, IP_HEADERS), [])
        self.assertEqual(self.read_report(self.root / URL_REPORT, URL_HEADERS), [])

    def test_resolve_dns_for_suffix_object(self):
        self.write_export({"Sales EU": [{
            "uid": "suffix", "type": "dns-domain", "name": ".example.test", "is-sub-domain": True,
        }]})
        with patch.object(sys, "path", [str(EXPORTER.parent), *sys.path]):
            export = runpy.run_path(str(EXPORTER))["export"]
        with patch("dns.resolver.Resolver") as factory, patch("sys.stderr", new_callable=io.StringIO) as stderr:
            factory.return_value.resolve.side_effect = [
                dns.exception.Timeout(), dns.resolver.NoAnswer(), [SimpleNamespace(address="192.0.2.7")],
            ]
            factory.return_value.nameservers = []
            export(self.archive, self.root, resolve_dns=True, progress=True, verbose=True)
            self.assertIn("DNS timeout retries", stderr.getvalue())
            self.assertIn("DNS retries: 1 resolved, 0 still timed out", stderr.getvalue())
        [row] = self.read_report(self.root / DNS_REPORT, DNS_HEADERS)
        self.assertEqual((row["match_mode"], row["dns_status"], row["first_ip"]),
                         ("suffix", "OK", "192.0.2.7"))

    def test_invalid_later_dictionary_preserves_all_outputs(self):
        self.write_export({"Good": [], "Broken": b"{"})
        for preexisting in (False, True):
            with self.subTest(preexisting=preexisting):
                outputs = [self.root / filename for filename in (DNS_REPORT, IP_REPORT, URL_REPORT)]
                if preexisting:
                    for path in outputs:
                        path.write_bytes(path.name.encode())
                result = self.export()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Broken_objects.json", result.stderr)
                for path in outputs:
                    if preexisting:
                        self.assertEqual(path.read_bytes(), path.name.encode())
                    else:
                        self.assertFalse(path.exists())

    def test_reports_are_published_before_registry_even_if_lookup_fails(self):
        self.write_export({"Sample": [
            {"type": "host", "ipv4-address": "1.1.1.1"},
            {"type": "dns-domain", "name": ".example.org", "is-sub-domain": False},
            {"type": "application-site", "url-list": ["https://example.org/path"]},
        ]})
        ip_path = self.root / IP_REPORT
        ip_path.write_bytes(b"previous IPs")
        published = []

        def check_reports(rows, **kwargs):
            self.assertEqual(published, [(DNS_REPORT, 1), (URL_REPORT, 1)])
            self.assertEqual(self.read_report(self.root / DNS_REPORT, DNS_HEADERS)[0]["dns_name"], "example.org")
            self.assertEqual(self.read_report(self.root / URL_REPORT, URL_HEADERS)[0]["hostname"], "example.org")
            self.assertEqual(ip_path.read_bytes(), b"previous IPs")
            raise RuntimeError("lookup interrupted")

        with patch.object(sys, "path", [str(EXPORTER.parent), *sys.path]):
            with patch("show_package_rdap.enrich_registry", side_effect=check_reports):
                export = runpy.run_path(str(EXPORTER))["export"]
                with self.assertRaisesRegex(RuntimeError, "lookup interrupted"):
                    export(self.archive, self.root, on_report=lambda p, n: published.append((p.name, n)))
        self.assertTrue((self.root / DNS_REPORT).exists())
        self.assertTrue((self.root / URL_REPORT).exists())
        self.assertEqual(ip_path.read_bytes(), b"previous IPs")
        self.assertFalse((self.root / ".show-package-csv-stage").exists())

    def test_no_registry_preserves_local_classification(self):
        self.write_export({"Sample": [
            {"type": "host", "ipv4-address": addr, "uid": addr}
            for addr in ("1.1.1.1", "10.0.0.1", "invalid")
        ]})
        with patch.object(sys, "path", [str(EXPORTER.parent), *sys.path]):
            with patch("show_package_rdap.enrich_registry") as registry:
                export = runpy.run_path(str(EXPORTER))["export"]
                export(self.archive, self.root, registry=False)
                registry.assert_not_called()
        rows = {r["address"]: r for r in self.read_report(self.root / IP_REPORT, IP_HEADERS)}
        public = rows["1.1.1.1"]
        self.assertEqual((public["lookup_ip"], public["lookup_status"]), ("1.1.1.1", "NOT_REQUESTED"))
        self.assertFalse(any(public[key] for key in ("registry_cidrs", "owner", "asn")))
        self.assertEqual(rows["10.0.0.1"]["lookup_status"], "IANA_ONLY")
        self.assertEqual(rows["invalid"]["lookup_status"], "INVALID_ADDRESS")

    def test_unwritable_ip_report_keeps_completed_reports(self):
        self.write_export({"Good": []})
        dns_path = self.root / DNS_REPORT
        dns_path.write_bytes(b"previous DNS report")
        (self.root / IP_REPORT).mkdir()
        result = self.export()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.read_report(dns_path, DNS_HEADERS), [])
        self.assertEqual(self.read_report(self.root / URL_REPORT, URL_HEADERS), [])
        self.assertFalse((self.root / ".show-package-csv-stage").exists())

    def test_unwritable_url_report_keeps_completed_dns_and_leaves_ip_untouched(self):
        self.write_export({"Good": []})
        dns_path = self.root / DNS_REPORT
        ip_path = self.root / IP_REPORT
        dns_path.write_bytes(b"previous DNS")
        (self.root / URL_REPORT).mkdir()
        for existing_ip in (False, True):
            with self.subTest(existing_ip=existing_ip):
                if existing_ip:
                    ip_path.write_bytes(b"previous IPs")
                result = self.export()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.read_report(dns_path, DNS_HEADERS), [])
                if existing_ip:
                    self.assertEqual(ip_path.read_bytes(), b"previous IPs")
                else:
                    self.assertFalse(ip_path.exists())
                self.assertFalse((self.root / ".show-package-csv-stage").exists())

    def test_range_and_network_comments_survive_export(self):
        self.write_export({"Sales EU": [
            {"type": "address-range", "name": "Tweety-10.11.12.128-131",
             "ipv4-address-first": "10.11.12.128", "ipv4-address-last": "10.11.12.132"},
            {"type": "network", "name": "Tender-192.168.252.0/25",
             "subnet4": "192.168.252.1", "mask-length4": 25},
        ]})
        result = self.export()
        self.assertEqual(result.returncode, 0, result.stderr)
        span, subnet = self.read_report(self.root / IP_REPORT, IP_HEADERS)
        self.assertEqual((span["object_type"], span["range_first"], span["range_last"], span["lookup_ip"]),
                         ("address-range", "10.11.12.128", "10.11.12.132", ""))
        for token in ("ipv4-address-last", "10.11.12.131", "10.11.12.132"):
            self.assertIn(token, span["comment"])
        self.assertEqual(subnet["object_cidr"], "192.168.252.0/25")
        for token in ("subnet4", "192.168.252.0", "192.168.252.1"):
            self.assertIn(token, subnet["comment"])

    def test_escaped_archive_url_shares_exact_dns_query_with_domain_report(self):
        entry = r"\/api.wise-sandbox\.com"
        self.write_export({"Apps": [
            {"type": "dns-domain", "name": ".API.Wise-Sandbox.com", "is-sub-domain": False},
            {"type": "application-site", "name": "Wise", "url-list": [
                entry, entry, r"\/missing\.example", "*.example.com", "https://192.0.2.1/path",
            ], "urls-defined-as-regular-expression": True},
        ]})
        with patch.object(sys, "path", [str(EXPORTER.parent), *sys.path]):
            export = runpy.run_path(str(EXPORTER))["export"]
        with patch("dns.resolver.Resolver") as resolver:
            resolve = resolver.return_value.resolve
            resolve.side_effect = [
                dns.resolver.NoAnswer(), [SimpleNamespace(address="2001:db8::5")], dns.resolver.NXDOMAIN(),
            ]
            self.assertEqual(export(self.archive, self.root, resolve_dns=True, dns_workers=1), (1, 0, 5))
            self.assertEqual(resolve.call_args_list, [
                call("api.wise-sandbox.com.", "A", search=False, lifetime=5.0),
                call("api.wise-sandbox.com.", "AAAA", search=False, lifetime=5.0),
                call("missing.example.", "A", search=False, lifetime=5.0),
            ])
        [domain] = self.read_report(self.root / DNS_REPORT, DNS_HEADERS)
        urls = self.read_report(self.root / URL_REPORT, URL_HEADERS)
        self.assertEqual(domain["first_ip"], "2001:db8::5")
        self.assertEqual([r["dns_status"] for r in urls],
                         ["OK", "OK", "NXDOMAIN", "SKIPPED_PATTERN", "IP_LITERAL"])
        for row in urls[:2]:
            self.assertEqual((row["url_value"], row["hostname"], row["first_ip"]),
                             (entry, "api.wise-sandbox.com", domain["first_ip"]))
