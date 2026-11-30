import io
import json
import unittest
from urllib.error import HTTPError
from unittest.mock import call, patch

import dns.resolver
import ipwhois.exceptions as errors

from scripts import show_package_rdap as rdap


class RegistryTests(unittest.TestCase):
    @patch("ipwhois.IPWhois")
    def test_shuffle_unique_eligible_addresses_preserves_report_order(self, client):
        rows = [
            {"lookup_ip": "8.8.8.8"}, {"lookup_ip": "", "lookup_status": "RESERVED"},
            {"lookup_ip": "1.1.1.1"}, {"lookup_ip": "8.8.8.8"},
        ]

        def reverse(addresses):
            client.assert_not_called()
            self.assertEqual(addresses, ["8.8.8.8", "1.1.1.1"])
            addresses.reverse()

        client.return_value.lookup_rdap.side_effect = [
            {"network": {"cidr": "1.1.1.0/24"}},
            {
                "asn": "AS15169", "asn_cidr": "8.8.8.0/24", "asn_description": "Transit",
                "network": {"name": "NET-ID", "cidr": "8.8.8.0/25, 8.8.8.128/26"},
                "entities": ["ADMIN", "OWNER"],
                "objects": {
                    "ADMIN": {"roles": ["technical"], "contact": {"name": "Tech"}},
                    "OWNER": {"roles": ["registrant"], "contact": {"name": "Registrant, Inc."}},
                },
            },
        ]
        with patch.object(rdap.random, "shuffle", side_effect=reverse) as shuffle:
            rdap.enrich_registry(iter(rows))
        shuffle.assert_called_once()
        self.assertEqual(client.call_args_list, [
            call("1.1.1.1", timeout=rdap.TIMEOUT), call("8.8.8.8", timeout=rdap.TIMEOUT),
        ])
        self.assertEqual(rows[0], {
            "lookup_ip": "8.8.8.8", "registry_cidrs": "8.8.8.0/25 8.8.8.128/26",
            "owner": "Registrant, Inc.", "asn": "15169", "lookup_status": "OK",
        })
        self.assertEqual(rows[0], rows[3])
        self.assertEqual(rows[1], {"lookup_ip": "", "lookup_status": "RESERVED"})
        self.assertEqual(rows[2]["lookup_status"], "PARTIAL")
        self.assertEqual((rows[2]["asn"], rows[2]["owner"]), ("", ""))

    @patch("ipwhois.IPWhois")
    @patch.object(rdap, "_get_json")
    def test_bootstrap_handles_library_rejection_and_asn_failure(self, fetch, client):
        rows = [{"lookup_ip": ip} for ip in ("192.0.0.9", "192.0.0.10")]
        first_url = "https://specific.example/rdap/ip/192.0.0.9"
        second_url = "https://specific.example/rdap/ip/192.0.0.10"
        registry = {
            "startAddress": "192.0.0.9", "endAddress": "192.0.0.11",
            "entities": [
                {"roles": ["technical"], "vcardArray": ["vcard", [["fn", {}, "text", "NOC"]]]},
                {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Registrant"]]]},
            ],
        }
        records = {
            "https://data.iana.org/rdap/ipv4.json": {
                "services": [
                    [["192.0.0.0/8"], ["https://default.example/"]],
                    [["192.0.0.0/24"], ["http://insecure.example/", "https://specific.example/rdap/"]],
                ],
            },
            first_url: registry,
            second_url: {**registry, "arin_originas0_originautnums": [65537]},
        }
        fetch.side_effect = records.__getitem__
        instance = client.return_value
        client.side_effect = [errors.IPDefinedError(), instance]
        instance.lookup_rdap.side_effect = errors.ASNRegistryError()
        with patch.object(rdap.random, "shuffle"):
            rdap.enrich_registry(rows)
        self.assertEqual(fetch.call_args_list, [
            call("https://data.iana.org/rdap/ipv4.json"), call(first_url), call(second_url),
        ])
        self.assertEqual(rows[0], {
            "lookup_ip": "192.0.0.9", "registry_cidrs": "192.0.0.9/32 192.0.0.10/31",
            "owner": "Registrant", "asn": "", "lookup_status": "PARTIAL",
        })
        self.assertEqual((rows[1]["lookup_status"], rows[1]["asn"]), ("OK", "65537"))

    @patch("dns.resolver.Resolver", side_effect=dns.resolver.NoResolverConfiguration())
    @patch.object(rdap, "_get_json")
    def test_broken_resolver_tries_https_and_continues_after_failure(self, fetch, resolver):
        rows = [{"lookup_ip": "8.8.8.8"}, {"lookup_ip": "8.8.4.4"}]
        fetch.side_effect = [
            {"services": [[["8.0.0.0/8"], ["https://registry.example/"]]]},
            TimeoutError(),
            {"startAddress": "8.8.4.0", "endAddress": "8.8.4.255"},
        ]
        with patch.object(rdap.random, "shuffle"):
            rdap.enrich_registry(rows)
        self.assertEqual(resolver.call_count, 2)
        self.assertEqual(fetch.call_args_list, [
            call("https://data.iana.org/rdap/ipv4.json"),
            call("https://registry.example/ip/8.8.8.8"),
            call("https://registry.example/ip/8.8.4.4"),
        ])
        self.assertEqual([row["lookup_status"] for row in rows], ["ERROR", "PARTIAL"])
        self.assertEqual([row["registry_cidrs"] for row in rows], ["", "8.8.4.0/24"])

    @patch("ipwhois.IPWhois", side_effect=errors.ASNLookupError())
    @patch.object(rdap, "_get_json")
    def test_ipv6_authoritative_cidr_extension(self, fetch, client):
        rows = [{"lookup_ip": "2606:4700::1"}]
        fetch.side_effect = [
            {"services": [[["2606:4700::/32"], ["https://example.test/"]]]},
            {"cidr0_cidrs": [{"v6prefix": "2606:4700::", "length": 40}]},
        ]
        rdap.enrich_registry(rows)
        self.assertEqual(rows[0]["registry_cidrs"], "2606:4700::/40")
        self.assertEqual(fetch.call_args.args[0], "https://example.test/ip/2606:4700::1")

    @patch("ipwhois.IPWhois", side_effect=errors.ASNRegistryError())
    @patch.object(rdap, "_get_json")
    def test_authoritative_registrant_reference_preserves_available_fields(self, fetch, client):
        responses = [
            {"services": [[["8.0.0.0/8"], ["https://registry.example/"]]]},
            {
                "startAddress": "8.8.8.0", "endAddress": "8.8.8.255",
                "entities": [{"roles": ["registrant"], "handle": "ORG 123"}],
            },
        ]
        for contact, expected in [
            ({"vcardArray": ["vcard", [["org", {}, "text", "Registrant"]]]}, "Registrant"),
            (TimeoutError(), ""),
        ]:
            with self.subTest(expected=expected):
                fetch.side_effect = [*responses, contact]
                rows = [{"lookup_ip": "8.8.8.8"}]
                rdap.enrich_registry(rows)
                self.assertEqual(fetch.call_args.args[0], "https://registry.example/entity/ORG%20123")
                self.assertEqual(rows[0]["registry_cidrs"], "8.8.8.0/24")
                self.assertEqual((rows[0]["owner"], rows[0]["lookup_status"]), (expected, "PARTIAL"))

    @patch("ipwhois.IPWhois")
    def test_no_eligible_addresses_skips_library(self, client):
        rows = [{"lookup_ip": "", "lookup_status": "MIXED"}]
        rdap.enrich_registry(rows)
        self.assertEqual(rows, [{"lookup_ip": "", "lookup_status": "MIXED"}])
        client.assert_not_called()

    @patch("ipwhois.IPWhois")
    def test_network_and_rate_errors_leave_other_rows_intact(self, client):
        rows = [{"lookup_ip": ip} for ip in ("8.8.8.8", "1.1.1.1", "9.9.9.9")]
        client.return_value.lookup_rdap.side_effect = [
            errors.HTTPRateLimitError(), errors.HTTPLookupError(),
            {"asn": "NA", "network": {"name": "NET-ID", "cidr": "9.9.9.0/24"}},
        ]
        with patch.object(rdap.random, "shuffle"):
            rdap.enrich_registry(rows)
        self.assertEqual([r["lookup_status"] for r in rows], ["RATE_LIMITED", "ERROR", "PARTIAL"])
        self.assertTrue(all(r["owner"] == r["asn"] == "" for r in rows))

    @patch.object(rdap.time, "sleep")
    @patch.object(rdap, "urlopen")
    def test_fallback_rate_limits_respect_wait_and_bound_attempts(self, open_url, sleep):
        url = "https://registry.example/ip/8.8.8.8"
        limited = HTTPError(url, 429, "Too Many Requests", {"Retry-After": "2"}, None)
        open_url.side_effect = [limited, io.BytesIO(json.dumps({"ok": True}).encode())]
        self.assertEqual(rdap._get_json(url), {"ok": True})
        sleep.assert_called_once_with(2)
        self.assertEqual(open_url.call_count, 2)
        self.assertTrue(all(c.kwargs["timeout"] == rdap.TIMEOUT for c in open_url.call_args_list))

        open_url.reset_mock()
        open_url.side_effect = HTTPError(url, 429, "Too Many Requests", {"Retry-After": "999"}, None)
        with self.assertRaises(HTTPError):
            rdap._get_json(url)
        self.assertEqual(open_url.call_count, 1)


if __name__ == "__main__":
    unittest.main()
