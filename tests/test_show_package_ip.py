import ipaddress
import unittest
from unittest.mock import patch

from scripts.show_package_ip import build_ip_rows


def network(subnet, prefix):
    version = ipaddress.ip_address(subnet).version
    return {"type": "network", f"subnet{version}": subnet, f"mask-length{version}": prefix}


def host(address):
    version = ipaddress.ip_address(address).version
    return {"type": "host", f"ipv{version}-address": address}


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
            {"type": "address-range", "ipv4-address-first": "8.8.8.1"},
        ):
            with self.subTest(obj=obj):
                self.assertEqual(list(build_ip_rows(obj)), [])
