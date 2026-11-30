import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from scripts.show_package_archive import ArchiveError, iter_package_objects


class ShowPackageArchiveTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "export.tar.gz"

    def make_archive(self, entries):
        with tarfile.open(self.path, "w:gz", format=tarfile.GNU_FORMAT) as archive:
            for filename, value in entries:
                member = tarfile.TarInfo(filename)
                if isinstance(value, tarfile.TarInfo):
                    archive.addfile(value)
                    continue
                data = value if isinstance(value, bytes) else json.dumps(value).encode()
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))

    @staticmethod
    def index(*names):
        return {
            "domain": "Main",
            "policyPackages": [
                {"packageName": name, "objects": {"htmlObjectsFileName": name + "_objects.html"}}
                for name in names
            ],
        }

    def objects(self):
        return list(iter_package_objects(self.path))

    def test_dictionary_selection_and_domain_provenance(self):
        self.make_archive([
            ("Sales_EU_objects.json", [{"uid": "1", "domain": {"name": "Global"}}]),
            ("Sales_EU_gateway_objects.json", b"ignored"),
            ("access-layer.json", b"ignored"),
            ("./Old Package_objects.json", [{"uid": "2"}]),
            ("./index.json", self.index("Old Package", "Sales / EU")),
        ])
        self.assertCountEqual(self.objects(), [
            ("Old Package", {"uid": "2", "domain": {"name": "Main"}}),
            ("Sales / EU", {"uid": "1", "domain": {"name": "Global"}}),
        ])

    def test_filename_hash_counts_utf16_units(self):
        name = "🚦" * 98 + " North"
        stem = name + "_objects"
        digest = hashlib.md5(stem.encode("utf-8"), usedforsecurity=False).hexdigest()[:8]
        filename = "🚦" * 75 + "_" + digest + ".json"
        self.make_archive([("index.json", self.index(name)), (filename, [{"uid": "x"}])])
        self.assertEqual(self.objects(), [(name, {"uid": "x", "domain": {"name": "Main"}})])

    def test_empty_packages_and_dictionaries(self):
        self.make_archive([("index.json", self.index())])
        self.assertEqual(self.objects(), [])
        self.make_archive([("index.json", self.index("Empty")), ("Empty_objects.json", [])])
        self.assertEqual(self.objects(), [])

    def test_missing_and_malformed_members(self):
        index = ("index.json", self.index("Standard"))
        for entries, error in [
            ([("Standard_objects.json", [])], "Missing package index"),
            ([("index.json", b"{")], "Invalid JSON in 'index.json'"),
            ([("index.json", {"policyPackages": {}})], "policyPackages array"),
            ([("index.json", {"policyPackages": [{}]})], "packageName"),
            ([index, ("../Standard_objects.json", [])], "Missing object dictionary"),
            ([index, ("Standard_objects.json", b"[")], "Invalid JSON in 'Standard_objects.json'"),
            ([index, ("Standard_objects.json", {})], "array of objects"),
            ([index, ("Standard_objects.json", [23])], "Entry 1"),
        ]:
            with self.subTest(error=error):
                self.make_archive(entries)
                with self.assertRaisesRegex(ArchiveError, error):
                    self.objects()

    def test_ambiguous_members_and_package_collisions(self):
        index = ("index.json", self.index("A B"))
        raw = ("A B_objects.json", [])
        sanitized = ("A_B_objects.json", [])
        for entries in [
            [index, index, raw],
            [index, raw, raw],
            [index, raw, sanitized],
            [("index.json", self.index("A B", "A:B")), sanitized],
        ]:
            with self.subTest(entries=entries):
                self.make_archive(entries)
                with self.assertRaisesRegex(ArchiveError, "Ambiguous"):
                    self.objects()

    def test_gateway_and_layer_reports_claim_dictionary(self):
        index = self.index("Foo_gateway", "Foo")
        foo = index["policyPackages"][1]
        foo["htmlGatewaysFileName"] = "Foo_gateway_objects.html"
        entries = [("index.json", index), ("Foo_gateway_objects.json", [{"uid": "x"}]), ("Foo_objects.json", [])]
        # The gateway page is written only when a gateway is present.
        foo["gatewayAndServerList"] = []
        self.make_archive(entries)
        self.assertEqual(self.objects(), [("Foo_gateway", {"uid": "x", "domain": {"name": "Main"}})])
        foo["gatewayAndServerList"] = [{"name": "Gateway", "uid": "gw"}]
        self.make_archive(entries)
        with self.assertRaisesRegex(ArchiveError, "'Foo_gateway'.*gateway report for package 'Foo'"):
            self.objects()
        foo["gatewayAndServerList"] = []
        layer = {"htmlFileName": "Foo_gateway_objects.html"}
        for key in ("accessLayers", "threatLayers", "httpsLayers", "natLayer"):
            with self.subTest(key=key):
                foo[key] = layer if key == "natLayer" else [layer]
                self.make_archive(entries)
                with self.assertRaisesRegex(ArchiveError, "'Foo_gateway'.*layer report for package 'Foo'"):
                    self.objects()
                del foo[key]

    def test_symlink_and_hardlink_are_never_followed(self):
        for member_type in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            with self.subTest(member_type=member_type):
                link = tarfile.TarInfo("Standard_objects.json")
                link.type = member_type
                link.linkname = "Standard_gateway_objects.json"
                self.make_archive([
                    ("index.json", self.index("Standard")),
                    (link.linkname, [{"uid": "no"}]),
                    (link.name, link),
                ])
                with self.assertRaisesRegex(ArchiveError, "not a regular file"):
                    self.objects()

    def test_corrupt_or_truncated_gzip(self):
        self.path.write_bytes(b"not an archive")
        with self.assertRaisesRegex(ArchiveError, "Cannot read archive"):
            self.objects()
        self.make_archive([("index.json", self.index())])
        self.path.write_bytes(self.path.read_bytes()[:-4])
        with self.assertRaisesRegex(ArchiveError, "Cannot read archive"):
            self.objects()


if __name__ == "__main__":
    unittest.main()
