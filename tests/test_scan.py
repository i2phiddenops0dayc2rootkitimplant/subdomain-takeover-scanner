"""Tests for candidate matching, input parsing, and offline mode."""

import unittest
from unittest import mock

import scan


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.fingerprints = scan.load_fingerprints()

    def test_fingerprints_have_required_fields(self):
        self.assertTrue(self.fingerprints)
        for item in self.fingerprints:
            self.assertIn("cname_pattern", item)
            self.assertIn("expected_signature", item)
            self.assertIn("confidence", item)

    def test_parse_targets_accepts_common_separators(self):
        targets = scan.parse_targets("a.example.com, b.example.com\nc.example.com")
        self.assertEqual(targets, ["a.example.com", "b.example.com", "c.example.com"])

    def test_parse_targets_rejects_bad_names(self):
        with self.assertRaises(scan.ScanError):
            scan.parse_targets("bad..name.example")

    def test_match_requires_both_signals(self):
        with mock.patch.object(scan, "resolve_cnames", return_value=["tenant-pages.example"]), \
             mock.patch.object(scan, "fetch_body", return_value="unrelated body"):
            result = scan.scan_host("docs.example.com", self.fingerprints, "https://resolver.example/dns-query")
        self.assertIsNone(result)

    def test_match_returns_candidate_with_both_signals(self):
        body = "The site you were looking for does not exist"
        with mock.patch.object(scan, "resolve_cnames", return_value=["tenant-pages.example"]), \
             mock.patch.object(scan, "fetch_body", return_value=body):
            result = scan.scan_host("docs.example.com", self.fingerprints, "https://resolver.example/dns-query")
        self.assertIsNotNone(result)
        self.assertEqual(result["status"], "candidate")
        self.assertEqual(result["service"], "static-site-host")
        self.assertEqual(result["cname_targets"], ["tenant-pages.example"])

    def test_no_cname_means_no_http_request(self):
        with mock.patch.object(scan, "resolve_cnames", return_value=[]), \
             mock.patch.object(scan, "fetch_body") as fetch:
            result = scan.scan_host("docs.example.com", self.fingerprints, "https://resolver.example/dns-query")
        self.assertIsNone(result)
        fetch.assert_not_called()

    def test_offline_report_is_network_free(self):
        with mock.patch.object(scan, "resolve_cnames") as resolve, \
             mock.patch.object(scan, "fetch_body") as fetch:
            report = scan.offline_report(["docs.example.com"], self.fingerprints)
        self.assertEqual(report["mode"], "offline")
        self.assertEqual(report["targets"], ["docs.example.com"])
        self.assertEqual(report["fingerprints_loaded"], len(self.fingerprints))
        resolve.assert_not_called()
        fetch.assert_not_called()

    def test_parse_dig_answer(self):
        output = "docs.example.com. 300 IN CNAME tenant-pages.example.\n"
        self.assertEqual(scan.parse_dig_answer(output), ["tenant-pages.example"])


if __name__ == "__main__":
    unittest.main()
