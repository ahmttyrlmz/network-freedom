import socket
import unittest
from unittest.mock import patch, MagicMock

from network_freedom.probe import validate_host, diagnose, measure
from network_freedom.__main__ import main


class HostTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(validate_host("Example.COM."), "example.com")
        self.assertEqual(validate_host("::1"), "::1")
        self.assertEqual(validate_host("örnek.test"), "xn--rnek-4qa.test")

    def test_invalid(self):
        for value in ("", "https://example.com", "a/b", "-bad.test", "a..b", "x y"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_host(value)

    def test_invalid_options(self):
        for port, timeout in ((0, 1), (65536, 1), (443, 0)):
            with self.assertRaises(ValueError):
                diagnose("example.com", port, timeout)


class ProbeTests(unittest.TestCase):
    @patch("network_freedom.probe.socket.getaddrinfo", side_effect=socket.gaierror("not found"))
    def test_dns_failure_stops_probe(self, resolver):
        results = diagnose("example.com")
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0]["ok"])

    @patch("network_freedom.probe.socket.create_connection")
    @patch("network_freedom.probe.socket.getaddrinfo")
    def test_tcp_without_tls(self, resolver, connect):
        resolver.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443))]
        connect.return_value.__enter__.return_value.getpeername.return_value = ("192.0.2.1", 443)
        results = diagnose("example.com", tls=False)
        self.assertEqual([r["stage"] for r in results], ["dns", "tcp"])
        self.assertTrue(all(r["ok"] for r in results))

    @patch("network_freedom.probe.socket.create_connection", side_effect=TimeoutError("timeout"))
    @patch("network_freedom.probe.socket.getaddrinfo")
    def test_tcp_failure(self, resolver, connect):
        resolver.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 443))]
        results = diagnose("example.com")
        self.assertEqual(len(results), 2)
        self.assertFalse(results[-1]["ok"])

    def test_measure(self):
        result = measure("test", lambda: "ok")
        self.assertTrue(result.ok)
        self.assertGreaterEqual(result.elapsed_ms, 0)


if __name__ == "__main__":
    unittest.main()
