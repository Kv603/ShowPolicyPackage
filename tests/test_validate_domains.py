import io
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import dns.exception
import dns.resolver
import requests

from scripts import validate_domains as vd


def response(status, data):
    reply = Mock(status_code=status)
    reply.json.return_value = data
    return reply


class DomainTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("VALIDATE_DOMAINS_EXE"), "set VALIDATE_DOMAINS_EXE to test a build")
    def test_relocated_validator_uses_embedded_lists(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "portable tools"
            folder.mkdir()
            exe = shutil.copy2(Path(os.environ["VALIDATE_DOMAINS_EXE"]).resolve(), folder)
            # co.uk is a public suffix with a valid TLD but no registrable label.
            # Both cases require local data and neither needs a live lookup.
            result = subprocess.run(
                [exe, "--progress", "-o", "results.csv"], cwd=root,
                input="name,hostname\na,.co.uk.\nb,.www.example.com_Fake\n",
                env=dict(os.environ, PATH="", PYTHONPATH="", PYTHONHOME=""),
                text=True, capture_output=True, timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertIn("Validating domains", result.stderr)
            self.assertEqual((root / "results.csv").read_text(encoding="utf-8"),
                             "co.uk,,INVALID_DOMAIN\nwww.example.com_fake,example.com_fake,INVALID_TLD\n")

    def test_stdin_text_and_csv(self):
        for source in ("", " .a.com_fake\nb.com_fake\n", "\ufeffname,hostname\nx,a.com_fake\ny,b.com_fake\n",
                       'dns_name,comment\na.com_fake,"two\nlines"\nb.com_fake,ok\n'):
            stdout = io.StringIO()
            with patch("sys.argv", ["validate_domains"]), patch("sys.stdin", io.StringIO(source)), redirect_stdout(stdout):
                vd.main()
            self.assertEqual(stdout.getvalue(), "a.com_fake,a.com_fake,INVALID_TLD\n"
                             "b.com_fake,b.com_fake,INVALID_TLD\n" if source else "")

    @patch.object(vd, "dns_check", return_value="")
    @patch.object(vd, "registration", return_value="")
    @patch.object(vd, "registry_directory", return_value=({}, "REGISTRY_UNSUPPORTED"))
    @patch.object(vd, "REGISTRY_INTERVAL", 0)
    def test_cli_text_and_exporter_formats(self, directory, registration, dns_check):
        names = ["  .www.example.com ", ".www.example.com_Fake", " .mail.example.de. "]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for field in ("", "dns_name", "hostname"):
                with self.subTest(field=field):
                    src = root / ("input.csv" if field else "input.txt")
                    data = "\n".join(names)
                    if field:
                        data = f"name,{field},comment\n" + "\n".join(
                            f'"label, text",{name},test' for name in names + ["", "192.0.2.1"])
                    src.write_text(data, encoding="utf-8-sig")
                    out = root / "out.csv"
                    flags = ["-o", str(out)] if field else []
                    stdout, stderr = io.StringIO(), io.StringIO()
                    args = ["validate_domains", str(src), "--progress", "--verbose", *flags]
                    with patch("sys.argv", args), redirect_stdout(stdout), redirect_stderr(stderr):
                        vd.main()
                    if field:
                        self.assertEqual(stdout.getvalue(), "")
                    output = out.read_text(encoding="utf-8") if field else stdout.getvalue()
                    self.assertEqual(output, "www.example.com_fake,example.com_fake,INVALID_TLD\n")
                    self.assertIn("Validating domains", stderr.getvalue())
                    self.assertIn("mail.example.de -> example.de OK", stderr.getvalue())
                    self.assertCountEqual([c.args[0] for c in dns_check.call_args_list],
                                          ["example.com", "example.de"])
                    dns_check.reset_mock()
                    self.assertEqual(registration.call_count, 2)
                    registration.reset_mock()
            self.assertEqual(directory.call_count, 3)

    @patch.object(vd, "dns_check", return_value="DNS_TIMEOUT")
    @patch.object(vd, "registration", return_value="REGISTRY_UNAVAILABLE")
    @patch.object(vd, "registry_directory", return_value=({}, "REGISTRY_UNSUPPORTED"))
    def test_unique_names_and_shared_checks(self, directory, registration, dns_check):
        names = ["..A.Example.co.uk..", "a.example.co.uk", "b.example.co.uk"]
        self.assertEqual(list(vd.validate(names, Mock())), [
            (n, "example.co.uk", "REGISTRY_UNAVAILABLE|DNS_TIMEOUT")
            for n in ("a.example.co.uk", "b.example.co.uk")
        ])
        registration.assert_called_once()
        dns_check.assert_called_once_with("example.co.uk")
        self.assertEqual(vd.clean_name("BÜCHER.de."), "xn--bcher-kva.de")

    @patch("dns.resolver.resolve")
    def test_dns_presence_and_parking(self, resolve):
        for names, expected in [
            (["NS1.SEDOPARKING.COM.", "ns2.sedoparking.com."], "PARKED"),
            (["ns1.afternic.com.", "ns2.afternic.com."], "PARKED"),
            (["ns1.sedoparking.com.", "other.example."], ""),
        ]:
            resolve.return_value = [SimpleNamespace(target=name) for name in names]
            self.assertEqual(vd.dns_check("example.com"), expected)
        resolve.side_effect = dns.resolver.NoAnswer()
        self.assertEqual(vd.dns_check("example.com"), "")
        resolve.side_effect = dns.resolver.NXDOMAIN()
        self.assertEqual(vd.dns_check("example.com"), "NXDOMAIN")
        resolve.side_effect = [dns.exception.Timeout(), dns.exception.Timeout()]
        self.assertEqual(vd.dns_check("example.com"), "DNS_TIMEOUT")

    def test_country_registry_fallbacks(self):
        for domain, base in [
            ("example.us", "https://rdap.nic.us/"),
            ("example.ws", "https://rdap.website.ws/"),
            ("example.co", "https://rdap.registry.co/co/"),
            ("example.io", "https://rdap.identitydigital.services/rdap/"),
            ("example.me", "https://rdap.identitydigital.services/rdap/"),
            ("example.sh", "https://rdap.identitydigital.services/rdap/"),
        ]:
            with self.subTest(domain=domain):
                session = Mock()
                directory = ({}, "REGISTRY_UNSUPPORTED")
                session.get.return_value = response(200, {"ldhName": domain.upper()})
                self.assertEqual(vd.registration(domain, session, directory), "")
                session.get.assert_called_once_with(base + "domain/" + domain, timeout=8)
                session.get.return_value = response(404, {"errorCode": 404})
                self.assertEqual(vd.registration(domain, session, directory), "UNREGISTERED")

    def test_ws_text_error_is_specific_to_the_verified_service(self):
        session = Mock()
        reply = session.get.return_value
        reply.status_code = 404
        reply.json.side_effect = ValueError()
        reply.url = "https://rdap.website.ws/domain/example.ws"
        reply.text = "404 Not found"
        directory = ({}, "REGISTRY_UNSUPPORTED")
        self.assertEqual(vd.registration("example.ws", session, directory), "UNREGISTERED")
        override = ({"ws": "https://registry.example/"}, "REGISTRY_UNSUPPORTED")
        self.assertEqual(vd.registration("example.ws", session, override), "REGISTRY_UNAVAILABLE")
        session.get.assert_called_with("https://registry.example/domain/example.ws", timeout=8)
        reply.text = "Page not found"
        self.assertEqual(vd.registration("example.ws", session, directory), "REGISTRY_UNAVAILABLE")

    @patch("socket.create_connection")
    def test_ug_whois(self, connect):
        sock = connect.return_value.__enter__.return_value
        for body, expected in [
            ("Status: ACTIVE\nRegistered On: 2016-02-17", ""),
            (">>> Domain not Found", "UNREGISTERED"),
            (">>> This domain violates registry policy.", "REGISTRY_POLICY"),
            ("", "REGISTRY_UNAVAILABLE"),
        ]:
            sock.makefile.return_value.__enter__.return_value.read.return_value = (
                "Domain Name: EXAMPLE.CO.UG\n" + body).encode()
            self.assertEqual(vd.registration("example.co.ug", None, ({}, "")), expected)
        sock.sendall.assert_called_with(b"example.co.ug\r\n")
        connect.side_effect = TimeoutError()
        self.assertEqual(vd.registration("example.co.ug", None, ({}, "")), "REGISTRY_TIMEOUT")

    @patch("socket.create_connection")
    def test_eu_whois(self, connect):
        sock = connect.return_value.__enter__.return_value
        for body, expected in [
            ("Domain: example.eu\nRegistrant:\n  NOT DISCLOSED!\nRegistrar:\n  Name: EURid vzw", ""),
            ("Domain: example.eu\nStatus: AVAILABLE", "UNREGISTERED"),
            ("Domain: other.eu\nStatus: AVAILABLE", "REGISTRY_UNAVAILABLE"),
            ("Domain: example.eu\nStatus: RESERVED", "REGISTRY_UNAVAILABLE"),
            ("Domain: example.eu\nRegistrar:", "REGISTRY_UNAVAILABLE"),
        ]:
            sock.makefile.return_value.__enter__.return_value.read.return_value = body.encode()
            self.assertEqual(vd.registration("example.eu", None, ({}, "")), expected)
        connect.assert_called_with(("whois.eu", 43), timeout=8)
        sock.sendall.assert_called_with(b"example.eu\r\n")

    def test_identity_digital_domains_share_registry_queue(self):
        order = list(vd.lookup_order(["example.me", "example.io", "example.sh", "other.eu", "example.eu"], {}))
        shared = "rdap.identitydigital.services"
        self.assertEqual([host for host, _ in order], [shared, "whois.eu", shared, "whois.eu", shared])

    def test_swiss_registry(self):
        session = Mock()
        session.get.return_value = response(200, {"ldhName": "example.ch"})
        self.assertEqual(vd.registration("example.ch", session, ({}, "")), "")
        reply = response(404, {})
        reply.url = "https://rdap.nic.ch/domain/example.ch"
        reply.text = ""
        session.get.return_value = reply
        self.assertEqual(vd.registration("example.ch", session, ({}, "")), "UNREGISTERED")

    @patch.object(vd, "registry_directory", return_value=({"com": "https://shared/com/", "net": "https://shared/net/"}, ""))
    @patch.object(vd, "registration", return_value="UNREGISTERED")
    @patch.object(vd, "dns_check", return_value="")
    @patch.object(vd, "REGISTRY_INTERVAL", 0)
    def test_interleaving_and_deferred_order(self, dns_check, registration, directory):
        names = ["x.invalid", "a.com", "b.net", "c.com", "d.ch", "e.ch", "sub.a.com", "a.com"]
        results = vd.validate(names, None)
        first = next(results)
        self.assertEqual(registration.call_count, 5)
        self.assertEqual([row[0] for row in [first, *results]], names[:-1])
        self.assertEqual([c.args[0].endswith(".ch") for c in registration.call_args_list],
                         [False, True, False, True, False])

    @patch.object(vd, "registry_directory", return_value=({}, ""))
    @patch.object(vd, "registration", side_effect=["", "REGISTRY_RATE_LIMITED"])
    @patch.object(vd, "dns_check", return_value="")
    @patch("time.sleep")
    def test_registry_spacing_and_backoff(self, sleep, dns_check, registration, directory):
        rows = list(vd.validate(["a.ch", "b.ch", "c.ch"], None))
        self.assertEqual([r[2] for r in rows], ["REGISTRY_RATE_LIMITED"] * 2)
        sleep.assert_called_once()
        self.assertEqual(registration.call_count, 2)

    @patch("time.sleep")
    def test_registry_results(self, sleep):
        session = Mock()
        session.get.side_effect = [
            response(200, {"services": [[["com"], ["https://registry.example/"]]]}),
            response(200, {"ldhName": "EXAMPLE.COM"}),
            response(404, {"errorCode": 404}),
            response(404, {}), response(429, {}), requests.Timeout(), requests.Timeout(),
        ]
        directory = vd.registry_directory(session)
        self.assertEqual(vd.registration("example.com", session, directory), "")
        self.assertEqual(vd.registration("example.de", session, directory), "UNREGISTERED")
        self.assertEqual(session.get.call_args.args[0], "https://rdap.denic.de/domain/example.de")
        for reason in ("REGISTRY_UNAVAILABLE", "REGISTRY_RATE_LIMITED", "REGISTRY_TIMEOUT"):
            self.assertEqual(vd.registration("example.com", session, directory), reason)
        self.assertEqual(vd.registration("example.net", session, directory), "REGISTRY_UNSUPPORTED")
        sleep.assert_called_once()

    @patch("dns.resolver.resolve", side_effect=dns.resolver.NoAnswer())
    def test_all_good_silent(self, resolve):
        session = Mock()
        session.get.side_effect = [
            response(200, {"services": [[["com"], ["https://registry.example/"]]]}),
            response(200, {"ldhName": "example.com"}),
        ]
        self.assertEqual(list(vd.validate(["mail.example.com"], session)), [])
