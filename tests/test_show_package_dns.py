import unittest
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import dns.exception
import dns.message
import dns.rcode
import dns.resolver

from scripts.show_package_dns import DNS_FIELDS, build_dns_row, enrich_dns, normalize_hostname


def domain(name, flag=False):
    return build_dns_row({"type": "dns-domain", "name": name, "is-sub-domain": flag})


def url_entry(hostname, status="NOT_REQUESTED", comment=""):
    return {"hostname": hostname, "dns_status": status, "first_ip": "", "comment": comment}


class DnsReportTests(unittest.TestCase):
    def test_extracts_only_domain_objects_and_preserves_match_mode(self):
        self.assertIsNone(build_dns_row({"type": "host", "name": "www.example.com"}))
        exact = domain(".BÜCHER.Example.")
        self.assertEqual(tuple(exact), DNS_FIELDS)
        self.assertEqual(exact["dns_name"], "xn--bcher-kva.example")
        self.assertEqual(exact["match_mode"], "exact")
        self.assertEqual(exact["comment"], "")
        self.assertEqual(domain(".example.com", True)["match_mode"], "suffix")
        for obj in ({"is-sub-domain": "false"}, {}):
            row = build_dns_row({"type": "dns-domain", "name": ".example.com", **obj})
            self.assertEqual(row["match_mode"], "unknown")

    def test_only_domain_objects_strip_the_leading_dot(self):
        self.assertEqual(normalize_hostname("Host.Example."), "host.example")
        self.assertEqual(normalize_hostname(".host.example"), "")
        self.assertEqual(domain(".host.example")["dns_name"], "host.example")
        bad = domain("..host.example")
        self.assertEqual(bad["dns_name"], "")
        self.assertIn("valid DNS name", bad["comment"])
        self.assertEqual(bad["dns_status"], "NOT_REQUESTED")

    @patch("dns.resolver.Resolver")
    def test_unicode_and_underscore_owner_names_reach_dns_unchanged(self, factory):
        rows = [domain(".faß.de"), domain("._service.example"), domain("._service.faß.de")]
        factory.return_value.resolve.return_value = [SimpleNamespace(address="192.0.2.1")]
        enrich_dns(rows, True)
        names = ["xn--fa-hia.de", "_service.example", "_service.xn--fa-hia.de"]
        self.assertEqual([r["dns_name"] for r in rows], names)
        self.assertEqual([r["dns_status"] for r in rows], ["OK"] * 3)
        self.assertEqual(factory.return_value.resolve.call_args_list, [
            call(name + ".", "A", search=False, lifetime=5.0) for name in names
        ])

    @patch("dns.resolver.Resolver")
    def test_disabled_never_creates_resolver(self, factory):
        rows = [domain(".exact.example"), domain(".suffix.example", True), domain(".x", None)]
        enrich_dns(rows, False)
        self.assertEqual([r["dns_status"] for r in rows], ["NOT_REQUESTED"] * 3)
        factory.assert_not_called()

    @patch("dns.resolver.Resolver")
    def test_unqueryable_names_and_modes(self, factory):
        rows = [domain(".example", True), domain(".unknown", None)]
        for name in ("", ".bad..example", "a" * 64 + ".example", "*.example", None):
            rows.append(domain(name))
        enrich_dns(rows, True)
        self.assertEqual(
            [r["dns_status"] for r in rows],
            ["SKIPPED_SUFFIX", "SKIPPED_UNKNOWN_MODE"] + ["INVALID_NAME"] * 5,
        )
        factory.assert_not_called()

    @patch("dns.resolver.Resolver")
    def test_query_order_first_address_and_cache(self, factory):
        factory.return_value.resolve.side_effect = [
            [SimpleNamespace(address="192.0.2.1"), SimpleNamespace(address="192.0.2.2")],
            dns.resolver.NoAnswer(),
            [SimpleNamespace(address="2001:db8::1")],
        ]
        rows = [domain(".WwW.Example"), domain("www.example."), domain(".v6.example")]
        enrich_dns(rows, True)
        self.assertEqual([r["dns_status"] for r in rows], ["OK"] * 3)
        self.assertEqual([r["first_ip"] for r in rows], ["192.0.2.1", "192.0.2.1", "2001:db8::1"])
        self.assertEqual(factory.return_value.resolve.call_args_list, [
            call("www.example.", "A", search=False, lifetime=5.0),
            call("v6.example.", "A", search=False, lifetime=5.0),
            call("v6.example.", "AAAA", search=False, lifetime=5.0),
        ])
        factory.assert_called_once_with()

    @patch("dns.resolver.Resolver")
    def test_deduplicates_across_both_reports_and_preserves_url_diagnostics(self, factory):
        factory.return_value.resolve.side_effect = [
            dns.resolver.NoAnswer(),
            [SimpleNamespace(address="2001:db8::24")],
            dns.resolver.NXDOMAIN(),
        ]
        domains = [domain(".HOST.example."), domain(".absent.example")]
        urls = [url_entry("host.example"), url_entry("absent.example"), url_entry("host.example")]
        skipped = [url_entry("", "INVALID_URL", "Missing host"),
                   url_entry("", "SKIPPED_PATTERN", "Multiple possible hosts"),
                   url_entry("192.0.2.3", "IP_LITERAL")]
        original_skipped = [row.copy() for row in skipped]

        enrich_dns(domains, False, urls + skipped)
        factory.assert_not_called()
        self.assertTrue(all(row["dns_status"] == "NOT_REQUESTED" for row in domains + urls))
        self.assertEqual(skipped, original_skipped)
        enrich_dns(domains, True, urls + skipped)
        self.assertEqual(skipped, original_skipped)
        self.assertEqual([row["first_ip"] for row in urls], ["2001:db8::24", "", "2001:db8::24"])
        self.assertEqual([row["dns_status"] for row in domains + urls],
                         ["OK", "NXDOMAIN", "OK", "NXDOMAIN", "OK"])
        self.assertEqual(factory.return_value.resolve.call_args_list, [
            call("host.example.", "A", search=False, lifetime=5.0),
            call("host.example.", "AAAA", search=False, lifetime=5.0),
            call("absent.example.", "A", search=False, lifetime=5.0),
        ])
        factory.assert_called_once_with()

    def test_distinct_negative_and_failed_lookups(self):
        refused_query = dns.message.make_query("refused.example.", "A")
        refusal = dns.message.make_response(refused_query)
        refusal.set_rcode(dns.rcode.REFUSED)
        refused = dns.resolver.NoNameservers(
            request=refused_query, errors=[("192.0.2.53", False, 53, "REFUSED", refusal)],
        )
        for status, responses in (
            ("NXDOMAIN", [dns.resolver.NXDOMAIN()]),
            ("NODATA", [dns.resolver.NoAnswer(), dns.resolver.NoAnswer()]),
            ("TIMEOUT", [dns.exception.Timeout(), dns.resolver.NoAnswer()]),
            ("REFUSED", [refused, dns.resolver.NoAnswer()]),
            ("NO_NAMESERVERS", [dns.resolver.NoNameservers(), dns.resolver.NoAnswer()]),
            ("ERROR", [OSError("offline"), dns.resolver.NoAnswer()]),
        ):
            with self.subTest(status=status):
                resolver = Mock()
                resolver.resolve.side_effect = responses
                rows = [domain(".negative.example"), domain("NEGATIVE.EXAMPLE")]
                with patch("dns.resolver.Resolver", return_value=resolver):
                    enrich_dns(rows, True)
                self.assertEqual([r["dns_status"] for r in rows], [status, status])
                self.assertEqual([r["first_ip"] for r in rows], ["", ""])
                self.assertEqual(resolver.resolve.call_count, len(responses))

    @patch("dns.resolver.Resolver", side_effect=dns.resolver.NoResolverConfiguration())
    def test_missing_resolver_configuration_preserves_every_row(self, factory):
        rows = [domain(".example.com"), domain(".example.org")]
        enrich_dns(rows, True)
        self.assertEqual([r["dns_status"] for r in rows], ["NO_NAMESERVERS"] * 2)
        factory.assert_called_once_with()
