import unittest
from threading import Barrier, Lock
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import dns.exception
import dns.message
import dns.rcode
import dns.resolver
import dns.rrset

from scripts.show_package_dns import DNS_FIELDS, build_dns_row, enrich_dns, normalize_hostname


def domain(name, flag=False):
    return build_dns_row({"type": "dns-domain", "name": name, "is-sub-domain": flag})


def url_entry(hostname, status="NOT_REQUESTED", comment=""):
    return {"hostname": hostname, "dns_status": status, "first_ip": "", "comment": comment}


def reply(name, kind, *records):
    message = dns.message.make_response(dns.message.make_query(name, kind))
    for owner, record_type, value in records:
        message.answer.append(dns.rrset.from_text(owner, 60, "IN", record_type, value))
    return dns.message.from_wire(message.to_wire())


class DnsReportTests(unittest.TestCase):
    @patch("dns.resolver.Resolver")
    def test_concurrent_passes_respect_limits_and_preserve_row_order(self, factory):
        for limit, options in ((5, {}), (2, {"workers": 2}), (1, {"workers": 1})):
            with self.subTest(limit=limit):
                count = limit * 2
                rows = [domain(f"h{i}.test") for i in range(count)]
                urls = [url_entry("h0.test")]
                barrier = Barrier(limit, timeout=5)
                lock = Lock()
                active = peak = initial_done = 0

                def resolve(name, kind, *, lifetime, search):
                    nonlocal active, peak, initial_done
                    if kind == "AAAA":
                        with lock:
                            initial_done += 1
                        raise dns.resolver.NoAnswer()
                    with lock:
                        active += 1
                        peak = max(active, peak)
                        if lifetime == 15:
                            self.assertEqual(initial_done, count)
                    barrier.wait()
                    with lock:
                        active -= 1
                    if lifetime == 5:
                        raise dns.exception.Timeout()
                    return [SimpleNamespace(address="192.0.2." + name.split(".")[0][1:])]

                factory.return_value.resolve.side_effect = resolve
                enrich_dns(rows, True, urls, **options)
                self.assertEqual(peak, limit)
                self.assertEqual([row["first_ip"] for row in rows], [f"192.0.2.{i}" for i in range(count)])
                self.assertEqual(urls[0]["first_ip"], "192.0.2.0")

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
        enrich_dns(rows, True, workers=1)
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
        rows = [domain(".bad..example", True), domain(".unknown", None)]
        for name in ("", ".bad..example", "a" * 64 + ".example", "*.example", None):
            rows.append(domain(name))
        enrich_dns(rows, True)
        self.assertEqual(
            [r["dns_status"] for r in rows],
            ["INVALID_NAME", "SKIPPED_UNKNOWN_MODE"] + ["INVALID_NAME"] * 5,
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
        enrich_dns(rows, True, workers=1)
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
        enrich_dns(domains, True, urls + skipped, workers=1)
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
            ("TIMEOUT", [dns.exception.Timeout(), dns.resolver.NoAnswer()] * 2),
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

    @patch("dns.resolver.Resolver")
    def test_split_and_in_answer_aliases_to_ipv6(self, factory):
        first = reply("start.test.", "AAAA", ("start.test.", "CNAME", "mid.test."))
        last = reply("mid.test.", "AAAA", ("mid.test.", "CNAME", "end.test."),
                     ("end.test.", "AAAA", "2001:db8::1"))
        factory.return_value.resolve.side_effect = [
            dns.resolver.NoAnswer(), dns.resolver.NoAnswer(response=first),
            dns.resolver.Answer(last.question[0].name, dns.rdatatype.AAAA, 1, last),
        ]
        rows = [domain("start.test"), domain("start.test", True)]
        enrich_dns(rows, True)
        self.assertEqual([r["first_ip"] for r in rows], ["2001:db8::1"] * 2)
        factory.return_value.resolve.assert_called_with("mid.test.", "AAAA", search=False, lifetime=5.0)

    @patch("dns.resolver.Resolver")
    def test_alias_cycle_and_depth(self, factory):
        for length, target in ((2, "0.test."), (17, "17.test.")):
            with self.subTest(length=length):
                factory.return_value.resolve.side_effect = [
                    dns.resolver.NoAnswer(response=reply(f"{i}.test.", "A",
                        (f"{i}.test.", "CNAME", target if i == length - 1 else f"{i+1}.test.")))
                    for i in range(length)
                ]
                rows = [domain("0.test")]
                enrich_dns(rows, True)
                self.assertEqual(rows[0]["dns_status"], "CNAME_LOOP")

    @patch("dns.resolver.Resolver")
    def test_any_truncated_then_tcp_prefers_ipv4_for_suffix_only(self, factory):
        server = Mock()
        factory.return_value.nameservers = [server]
        factory.return_value.resolve.side_effect = dns.resolver.NoAnswer()
        server.query.side_effect = [dns.message.Truncated(), reply("x.test.", "ANY",
            ("unrelated.test.", "A", "192.0.2.9"), ("x.test.", "CNAME", "y.test."),
            ("y.test.", "AAAA", "2001:db8::3"), ("y.test.", "A", "192.0.2.1"))]
        rows = [domain("x.test"), domain("x.test", True), domain("x.test", True)]
        urls = [url_entry("x.test")]
        enrich_dns(rows, True, urls)
        self.assertEqual([r["first_ip"] for r in rows], ["", "192.0.2.1", "192.0.2.1"])
        self.assertEqual([r["dns_status"] for r in rows + urls], ["NODATA", "OK", "OK", "NODATA"])
        self.assertEqual([c.kwargs["max_size"] for c in server.query.call_args_list], [False, True])
        self.assertEqual(server.query.call_args.args[0].question[0].rdtype, dns.rdatatype.ANY)

    @patch("dns.resolver.Resolver")
    def test_any_alias_continues_with_address_query(self, factory):
        server = Mock()
        factory.return_value.nameservers = [server]
        server.query.return_value = reply("x.test.", "ANY", ("x.test.", "CNAME", "y.test."))
        factory.return_value.resolve.side_effect = [dns.resolver.NXDOMAIN(), [SimpleNamespace(address="192.0.2.5")]]
        rows = [domain("x.test", True)]
        enrich_dns(rows, True)
        factory.return_value.resolve.assert_called_with("y.test.", "A", search=False, lifetime=5.0)
        self.assertEqual(rows[0]["first_ip"], "192.0.2.5")

    @patch("dns.resolver.Resolver")
    def test_suffix_negative_and_timeout_results(self, factory):
        refused = reply("x.test.", "ANY")
        refused.set_rcode(dns.rcode.REFUSED)
        for response, expected in (
            (reply("x.test.", "ANY"), "SKIPPED_SUFFIX"),
            (refused, "SKIPPED_SUFFIX"),
            (reply("x.test.", "ANY", ("x.test.", "TXT", "example")), "NO_ADDRESS"),
            (dns.exception.Timeout(), "TIMEOUT"),
        ):
            with self.subTest(expected=expected):
                server = Mock()
                factory.return_value.nameservers = [server]
                factory.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
                server.query.side_effect = [response, response]
                rows = [domain("x.test", True)]
                enrich_dns(rows, True)
                self.assertEqual((rows[0]["dns_status"], rows[0]["first_ip"]), (expected, ""))
                self.assertEqual(server.query.call_count, 2 if expected == "TIMEOUT" else 1)

    @patch("dns.resolver.Resolver")
    def test_retry_only_timeouts_after_first_pass(self, factory):
        server = Mock()
        factory.return_value.nameservers = [server]
        server.query.return_value = reply("slow.test.", "ANY", ("slow.test.", "A", "192.0.2.1"))
        resolve = factory.return_value.resolve
        resolve.side_effect = [dns.exception.Timeout(), dns.resolver.NoAnswer(), dns.resolver.NXDOMAIN(),
                               [SimpleNamespace(address="192.0.2.2")]]
        rows = [domain("slow.test"), domain("slow.test", True), domain("other.test")]
        urls = [url_entry("slow.test")]
        enrich_dns(rows, True, urls, workers=1)
        self.assertEqual(resolve.call_args_list, [
            call("slow.test.", "A", search=False, lifetime=5.0),
            call("slow.test.", "AAAA", search=False, lifetime=5.0),
            call("other.test.", "A", search=False, lifetime=5.0),
            call("slow.test.", "A", search=False, lifetime=15.0),
        ])
        server.query.assert_called_once()
        self.assertEqual([r["first_ip"] for r in rows + urls], ["192.0.2.2", "192.0.2.1", "", "192.0.2.2"])

    @patch("dns.resolver.Resolver", side_effect=dns.resolver.NoResolverConfiguration())
    def test_missing_resolver_configuration_preserves_every_row(self, factory):
        rows = [domain(".example.com"), domain(".example.org")]
        enrich_dns(rows, True)
        self.assertEqual([r["dns_status"] for r in rows], ["NO_NAMESERVERS"] * 2)
        factory.assert_called_once_with()
