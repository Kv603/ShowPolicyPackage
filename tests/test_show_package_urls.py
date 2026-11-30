import csv
import io
import unittest

from scripts.show_package_urls import URL_FIELDS, build_url_rows


def url_rows(entries, regex=False):
    return list(build_url_rows({
        "type": "application-site", "urls-defined-as-regular-expression": regex,
        "url-list": entries,
    }))


class ApplicationSiteUrlTests(unittest.TestCase):
    def test_escaped_hostname_and_path_only_patterns(self):
        entries = [
            r"\/api.wise-sandbox\.com",
            r"^https?:\/\/api\.wise-sandbox\.com\/v[12]\/(first|second)$",
            r"api\.wise-sandbox\.com/path/.*",
            r"api\.wise-sandbox\.com\?id=[0-9]+",
        ]
        rows = url_rows(entries, regex=True)
        self.assertEqual([row["url_value"] for row in rows], entries)
        self.assertEqual([row["hostname"] for row in rows], ["api.wise-sandbox.com"] * 4)
        for row in rows:
            self.assertEqual(tuple(row), URL_FIELDS)
            self.assertIs(row["urls_defined_as_regular_expression"], True)
            self.assertEqual((row["dns_status"], row["first_ip"], row["comment"]),
                             ("NOT_REQUESTED", "", ""))
        self.assertEqual(url_rows([entries[0]])[0]["hostname"], "api.wise-sandbox.com")

    def test_urls_preserve_order_and_extract_authority_only(self):
        entries = [
            "https://API.Example.COM:8443/v1/items?next=https://decoy.test/path#ref",
            "api.example.com/path", "api.example.com/path", "api.example.com:8443/v",
            "//BÜCHER.example./x", "https://user:pass@api.example.com/path",
        ]
        rows = url_rows(entries)
        self.assertEqual([r["url_index"] for r in rows], list(range(1, 7)))
        self.assertEqual([r["url_value"] for r in rows], entries)
        self.assertEqual([r["hostname"] for r in rows], [
            "api.example.com", "api.example.com", "api.example.com",
            "api.example.com", "xn--bcher-kva.example", "api.example.com",
        ])

    def test_ip_literals_are_retained(self):
        rows = url_rows(["https://192.0.2.10/path", "http://[2001:DB8::1]:8080/v",
                         "2001:db8::2", "192.0.2.1"])
        self.assertEqual([r["hostname"] for r in rows], [
            "192.0.2.10", "2001:db8::1", "2001:db8::2", "192.0.2.1",
        ])
        for row in rows:
            self.assertEqual((row["dns_status"], row["first_ip"]), ("IP_LITERAL", ""))

    def test_patterns_do_not_trigger_lookups(self):
        entries = ["*.example.com", r"(api|www)\.example\.com", r"[ab]pi\.example\.com",
                   r".*\.example\.com", r"api.example.com/path|other.example.com/else",
                   r"www\.apis?\.example\.com", r"^https?://api[0-9]+\.example\.com/abc"]
        for row in url_rows(entries, regex=True):
            with self.subTest(value=row["url_value"]):
                self.assertEqual((row["dns_status"], row["hostname"]), ("SKIPPED_PATTERN", ""))
                self.assertTrue(row["comment"])
        self.assertEqual(url_rows(["*.example.com"])[0]["dns_status"], "SKIPPED_PATTERN")

    def test_malformed_and_relative_entries_do_not_promote_path_or_query(self):
        entries = [
            "", "  ", None, {"bad": 1}, "/redirect?to=api.example.com",
            "/api.example.com", "directory/api.example.com", ".example.com",
            "https:///api.example.com", "https://bad..name/path",
            "ftp://ftp.example.com", "https://api.example.com:65536/v",
            "https://[2001:db8::1/path", "999.1.1.3", "https://host.example:",
            "https://host.example/\nsecond.example", "https://host.example/bad space",
        ]
        rows = url_rows(entries)
        self.assertEqual(len(rows), len(entries))
        for row in rows:
            with self.subTest(value=row["url_value"]):
                self.assertEqual((row["hostname"], row["first_ip"], row["dns_status"]),
                                 ("", "", "INVALID_URL"))
                self.assertTrue(row["comment"])
        self.assertEqual((rows[2]["url_value"], rows[3]["url_value"]), ("null", '{"bad": 1}'))

    def test_missing_and_malformed_lists(self):
        for obj in ({"type": "application-site"}, {"type": "application-site", "url-list": []},
                    {"type": "host", "url-list": ["example.com"]}):
            self.assertEqual(list(build_url_rows(obj)), [])
        row, = url_rows("example.com")
        self.assertEqual((row["url_index"], row["url_value"], row["hostname"], row["dns_status"]),
                         ("", "example.com", "", "INVALID_URL"))

    def test_csv_preserves_original_entry_text(self):
        entries = ['https://example.com/path?q=",é"', 'broken\n\t"entry",']
        buffer = io.StringIO(newline="")
        writer = csv.DictWriter(buffer, fieldnames=URL_FIELDS)
        writer.writeheader()
        writer.writerows(url_rows(entries))
        buffer.seek(0)
        self.assertEqual([r["url_value"] for r in csv.DictReader(buffer)], entries)


if __name__ == "__main__":
    unittest.main()
