import csv
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


EXPORTER = Path(__file__).resolve().parents[1] / "scripts" / "export_objects.py"
DNS_REPORT = "fqdn_objects.csv"
IP_REPORT = "ip_network_objects.csv"
COMMON = ["package", "domain", "uid", "name"]
DNS_HEADERS = COMMON + ["dns_name", "match_mode", "dns_status", "first_ip"]
IP_HEADERS = COMMON + [
    "object_type", "address", "prefix_length", "object_cidr", "reserved",
    "iana_assignment", "lookup_ip", "registry_cidrs", "owner", "asn", "lookup_status",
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

    def test_two_reports_preserve_provenance_and_csv_text(self):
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
        self.write_export({"Sales EU": [host, fqdn], "Audit": [fqdn, network]})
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

        second = self.root / "second"
        second.mkdir()
        result = self.export("--output-dir", second)
        self.assertEqual(result.returncode, 0, result.stderr)
        for filename in (DNS_REPORT, IP_REPORT):
            self.assertEqual((self.root / filename).read_bytes(), (second / filename).read_bytes())

    def test_no_matching_objects_writes_only_headers(self):
        self.write_export({"Sales EU": [{"type": "group", "members": ["unavailable-uid"]}]})
        result = self.export("--resolve-dns")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.read_report(self.root / DNS_REPORT, DNS_HEADERS), [])
        self.assertEqual(self.read_report(self.root / IP_REPORT, IP_HEADERS), [])

    def test_resolve_dns_for_suffix_object(self):
        self.write_export({"Sales EU": [{
            "uid": "suffix", "type": "dns-domain", "name": ".example.test", "is-sub-domain": True,
        }]})
        result = self.export("--resolve-dns")
        self.assertEqual(result.returncode, 0, result.stderr)
        [row] = self.read_report(self.root / DNS_REPORT, DNS_HEADERS)
        self.assertEqual((row["match_mode"], row["dns_status"], row["first_ip"]),
                         ("suffix", "SKIPPED_SUFFIX", ""))

    def test_invalid_later_dictionary_preserves_both_outputs(self):
        self.write_export({"Good": [], "Broken": b"{"})
        for preexisting in (False, True):
            with self.subTest(preexisting=preexisting):
                outputs = [self.root / filename for filename in (DNS_REPORT, IP_REPORT)]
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

    def test_unwritable_ip_report_restores_existing_dns_report(self):
        self.write_export({"Good": []})
        dns_path = self.root / DNS_REPORT
        dns_path.write_bytes(b"previous DNS report")
        (self.root / IP_REPORT).mkdir()
        result = self.export()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(dns_path.read_bytes(), b"previous DNS report")
        self.assertFalse((self.root / ".show-package-csv-stage").exists())
