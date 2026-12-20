import ipaddress
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.show_package_ip import build_ip_rows, compile_assignments


def network(subnet, prefix):
    version = ipaddress.ip_address(subnet).version
    return {"type": "network", f"subnet{version}": subnet, f"mask-length{version}": prefix}


def host(address):
    version = ipaddress.ip_address(address).version
    return {"type": "host", f"ipv{version}-address": address}


class AssignmentCompilerTests(unittest.TestCase):
    def test_missing_or_invalid_registry(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "assignments.csv"
            with self.assertRaises(FileNotFoundError):
                compile_assignments(path)
            header = "prefix,lookup_eligible,assignment\n"
            for data in ("wrong header", header, header + "bad,no,Example",
                         header + "10.0.0.0/8,maybe,Example",
                         header + "10.0.0.0/8,no,Private\n10.0.0.0/8,yes,Other"):
                with self.subTest(data=data):
                    path.write_text(data, encoding="utf-8")
                    with self.assertRaisesRegex(RuntimeError, "assignments.csv"):
                        compile_assignments(path)

    def test_unnamed_allocation_overrides_broader_assignment(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "assignments.csv"
            path.write_text("prefix,lookup_eligible,assignment\n10.0.0.0/8,no,Private\n"
                            "::/0,no,Reserved\n2001:200::/23,yes,\n", encoding="utf-8")
            tables = compile_assignments(path)
            self.assertIn((int(ipaddress.ip_address("2001:200::")), True, ""), tables[6])
            self.assertIn((int(ipaddress.ip_address("2001:400::")), False, "Reserved"), tables[6])


class IpReportTests(unittest.TestCase):
    def test_host_address_and_dual_stack_network_masks(self):
        address = "8.8.8.8"
        row, = build_ip_rows(host(address))
        self.assertEqual(row["address"], address)
        self.assertEqual(row["object_type"], "host")
        self.assertEqual(row["prefix_length"], 32)
        self.assertEqual(row["object_cidr"], "8.8.8.8/32")
        self.assertEqual((row["reserved"], row["lookup_ip"]), ("no", address))
        dual = {
            "type": "network",
            "subnet4": "192.168.7.0", "subnet-mask": "255.255.255.0",
            "subnet6": "2001:db8:1234::", "mask-length6": 64,
        }
        rows = list(build_ip_rows(dual))
        self.assertCountEqual(
            [(r["object_type"], r["prefix_length"], r["object_cidr"]) for r in rows],
            [("network", 24, "192.168.7.0/24"), ("network", 64, "2001:db8:1234::/64")],
        )

    def test_public_exceptions_inside_nonpublic_space(self):
        for obj, reserved, lookup in (
            (network("192.0.0.0", 24), "mixed", "192.0.0.9"),
            (host("192.0.0.9"), "no", "192.0.0.9"),
            (network("::", 8), "mixed", "64:ff9b::"),
            (host("64:ff9b::1234"), "no", "64:ff9b::1234"),
        ):
            with self.subTest(obj=obj):
                row, = build_ip_rows(obj)
                self.assertEqual((row["reserved"], row["lookup_ip"]), (reserved, lookup))

    def test_whole_address_spaces_do_not_enumerate_hosts(self):
        for obj, network_class, first_public in (
            (network("0.0.0.0", 0), ipaddress.IPv4Network, "1.0.0.0"),
            (network("::", 0), ipaddress.IPv6Network, "64:ff9b::"),
        ):
            with self.subTest(obj=obj), patch.object(
                network_class, "hosts", side_effect=AssertionError("enumerated hosts")
            ), patch.object(
                network_class, "__iter__", side_effect=AssertionError("enumerated addresses")
            ):
                row, = build_ip_rows(obj)
                self.assertEqual((row["reserved"], row["lookup_ip"]), ("mixed", first_public))

    def test_iana_only_records_carry_assignment_and_no_lookup(self):
        for address, assignment in (
            ("10.1.2.3", "private"),
            ("100.100.1.1", "shared"),
            ("224.0.0.1", "multicast"),
            ("192.0.2.99", "documentation"),
            ("2001:db8::1", "documentation"),
            ("fc00::1", "unique-local"),
            ("3000::1", "reserved"),
        ):
            with self.subTest(address=address):
                row, = build_ip_rows(host(address))
                self.assertEqual(row["reserved"], "yes")
                self.assertIn(assignment, row["iana_assignment"].lower())
                self.assertEqual(row["owner"], row["iana_assignment"])
                self.assertEqual(row["lookup_status"], "IANA_ONLY")
                self.assertEqual((row["lookup_ip"], row["registry_cidrs"], row["asn"]), ("", "", ""))

    def test_invalid_address_or_mask_preserves_unenriched_row(self):
        for obj in (
            {"type": "host", "ipv6-address": "an:invalid:address"},
            {"type": "network", "subnet4": "8.8.8.0", "subnet-mask": "255.0.255.0"},
            {"type": "network", "subnet4": "8.8.8.0"},
            {"type": "network", "subnet6": "2001:db8::", "mask-length6": 129},
        ):
            with self.subTest(obj=obj):
                row, = build_ip_rows(obj)
                self.assertEqual(row["lookup_status"], "INVALID_ADDRESS")
                self.assertEqual((row["reserved"], row["lookup_ip"]), ("", ""))

    def test_unrelated_types_and_nested_addresses_are_ignored(self):
        for obj in (
            {"type": "simple-gateway", "ipv4-address": "8.8.8.8"},
            {"type": "group", "members": [host("8.8.4.4")]},
            {"type": [], "name": "Malformed object metadata"},
        ):
            with self.subTest(obj=obj):
                self.assertEqual(list(build_ip_rows(obj)), [])

    def test_range_shorthand_and_actual_enrichment(self):
        obj = {
            "type": "address-range", "name": "Tweety-10.11.12.128-131",
            "ipv4-address-first": "10.11.12.128", "ipv4-address-last": "10.11.12.131",
        }
        row, = build_ip_rows(obj)
        self.assertEqual(row["comment"], "")
        self.assertEqual((row["range_first"], row["range_last"]), ("10.11.12.128", "10.11.12.131"))
        self.assertEqual((row["owner"], row["object_cidr"]), ("Private-Use", ""))

        obj["ipv4-address-last"] = "10.11.12.132"
        row, = build_ip_rows(obj)
        self.assertEqual(row["comment"],
                         "Name implies ipv4-address-last=10.11.12.131, configured ipv4-address-last=10.11.12.132")
        obj.update({"ipv4-address-first": "192.0.0.7", "ipv4-address-last": "192.0.0.11"})
        row, = build_ip_rows(obj)
        self.assertEqual((row["reserved"], row["lookup_ip"]), ("mixed", "192.0.0.9"))
        self.assertIn("ipv4-address-first=10.11.12.128", row["comment"])

    def test_full_ranges_and_equivalent_ipv6_text(self):
        obj = {
            "type": "address-range", "name": "Pair-10.2.3.250-10.2.4.2_2001:db8::1-2001:db8::ab",
            "ipv4-address-first": "10.2.3.250", "ipv4-address-last": "10.2.4.2",
            "ipv6-address-first": "2001:0db8:0:0::1", "ipv6-address-last": "2001:DB8::AB",
        }
        rows = list(build_ip_rows(obj))
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["comment"] == "" for row in rows))
        self.assertEqual(rows[1]["range_last"], "2001:DB8::AB")

    def test_missing_malformed_and_reversed_ranges_are_retained(self):
        name = "Tweety-10.11.12.128-131"
        for last in (None, "junk", "2001:db8::1", "10.11.12.127"):
            with self.subTest(last=last):
                row, = build_ip_rows({
                    "type": "address-range", "name": name,
                    "ipv4-address-first": "10.11.12.128", "ipv4-address-last": last,
                })
                self.assertIn("ipv4-address-last=10.11.12.131", row["comment"])
                self.assertEqual(row["lookup_status"], "INVALID_ADDRESS")
                self.assertEqual((row["lookup_ip"], row["range_last"]), ("", last or ""))
        row, = build_ip_rows({"type": "address-range", "ipv6-address-last": "2001:db8::1"})
        self.assertIn("Missing ipv6-address-first", row["comment"])
        self.assertEqual(row["range_last"], "2001:db8::1")

    def test_named_cidr_compares_raw_fields_independently(self):
        base = {"type": "network", "name": "Tender-192.168.252.0/25", "subnet4": "192.168.252.0"}
        for masks in ({"mask-length4": 25}, {"subnet-mask": "255.255.255.128"},
                      {"mask-length4": "25", "subnet-mask": "255.255.255.128"}):
            with self.subTest(masks=masks):
                row, = build_ip_rows({**base, **masks})
                self.assertEqual(row["comment"], "")
        row, = build_ip_rows({**base, "subnet4": "192.168.252.1", "mask-length4": 25})
        self.assertEqual(row["object_cidr"], "192.168.252.0/25")
        self.assertIn("subnet4=192.168.252.0, configured subnet4=192.168.252.1", row["comment"])
        row, = build_ip_rows({**base, "mask-length4": 24, "subnet-mask": "255.255.255.192"})
        self.assertIn("mask-length4=25, configured mask-length4=24", row["comment"])
        self.assertIn("subnet-mask=255.255.255.128, configured subnet-mask=255.255.255.192", row["comment"])
        self.assertEqual((row["lookup_ip"], row["lookup_status"]), ("", "INVALID_ADDRESS"))
        row, = build_ip_rows(base)
        self.assertIn("mask", row["comment"])
        self.assertEqual(row["lookup_status"], "INVALID_ADDRESS")

    def test_host_names_are_compared_per_family_without_guessing(self):
        obj = {
            "type": "host", "name": "Mail-10.11.12.13_2001:db8::5",
            "ipv4-address": "10.11.12.14", "ipv6-address": "2001:0DB8::5",
        }
        v4, v6 = build_ip_rows(obj)
        self.assertIn("ipv4-address=10.11.12.13, configured ipv4-address=10.11.12.14", v4["comment"])
        self.assertEqual(v6["comment"], "")
        del obj["ipv4-address"]
        v6, = build_ip_rows(obj)
        self.assertIn("configured ipv4-address=<missing>", v6["comment"])
        for name in ("Ordinary server", "host1.2.3.4.example"):
            row, = build_ip_rows({**host("8.8.8.8"), "name": name})
            self.assertEqual(row["comment"], "")
        row, = build_ip_rows({**host("8.8.8.8"), "name": "Pair-8.8.8.8_1.1.1.1"})
        self.assertIn("Ambiguous", row["comment"])
        self.assertEqual(row["lookup_ip"], "8.8.8.8")

    def test_range_like_host_name_and_invalid_named_ranges(self):
        row, = build_ip_rows({**host("10.0.0.1"), "name": "Foo-10.0.0.1-200"})
        self.assertIn("Ambiguous host name", row["comment"])
        self.assertNotIn("Name implies ipv4-address=", row["comment"])
        for expression in ("10.11.12.999-131", "10.11.12.128-999", "10.11.12.128-1"):
            obj = {"type": "address-range", "name": "Tweety-" + expression,
                   "ipv4-address-first": "10.11.12.128", "ipv4-address-last": "10.11.12.131"}
            with self.subTest(expression=expression):
                row, = build_ip_rows(obj)
                self.assertIn("Invalid", row["comment"])
                self.assertEqual(row["lookup_status"], "IANA_ONLY")

    def test_ipv6_network_name_and_ambiguous_ranges(self):
        obj = {**network("2001:db8::1", 64), "name": "Branch-2001:0DB8::/48"}
        row, = build_ip_rows(obj)
        self.assertIn("subnet6=2001:db8::, configured subnet6=2001:db8::1", row["comment"])
        self.assertIn("mask-length6=48, configured mask-length6=64", row["comment"])
        obj = {"type": "address-range", "name": "Pool_10.0.0.1-4_10.0.0.9-11",
               "ipv4-address-first": "10.0.0.1", "ipv4-address-last": "10.0.0.4"}
        row, = build_ip_rows(obj)
        self.assertIn("Ambiguous", row["comment"])
