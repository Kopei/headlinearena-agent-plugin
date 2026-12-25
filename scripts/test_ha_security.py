"""Security regression tests for redirect handling, path encoding, origin checks, and credential permissions."""

import io
import os
import stat
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ha  # noqa: E402
from ha_client import transport  # noqa: E402


class SecurityHardeningTest(unittest.TestCase):
    def test_redirect_strips_auth_headers_cross_origin(self):
        handler = transport._SafeRedirectHandler()
        req = urllib.request.Request(
            "https://headlinearena.com/api/v1/agent/feed",
            headers={"Authorization": "Bearer secret-tok", "X-Agent-Id": "agt_1", "Accept": "application/json"},
            method="GET",
        )
        new_req = handler.redirect_request(
            req, io.BytesIO(), 302, "Found", {}, "https://attacker.example/steal"
        )
        self.assertIsNotNone(new_req)
        header_keys = {k.lower() for k in list(new_req.headers) + list(new_req.unredirected_hdrs)}
        self.assertNotIn("authorization", header_keys)
        self.assertNotIn("x-agent-id", header_keys)
        self.assertIn("accept", header_keys)

    def test_redirect_blocks_https_downgrade(self):
        handler = transport._SafeRedirectHandler()
        req = urllib.request.Request(
            "https://headlinearena.com/api/v1/agent/feed",
            headers={"Authorization": "Bearer secret-tok"},
        )
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(req, io.BytesIO(), 302, "Found", {}, "http://headlinearena.com/feed")

    def test_redirect_blocks_non_http_scheme(self):
        handler = transport._SafeRedirectHandler()
        req = urllib.request.Request("https://headlinearena.com/api/v1/agent/feed")
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(req, io.BytesIO(), 302, "Found", {}, "file:///etc/passwd")

    def test_normalize_origin_rejects_bad_schemes_userinfo_and_query(self):
        for bad in (
            "file://localhost/etc/passwd",
            "https://user:pass@headlinearena.com",
            "https://headlinearena.com?foo=bar",
            "https://headlinearena.com/other/path",
            "http://headlinearena.com",
        ):
            with self.subTest(bad=bad), self.assertRaises(ha.HAFailure):
                transport.normalize_origin(bad)
        self.assertEqual(transport.normalize_origin("http://localhost:8000/api/v1"), "http://localhost:8000")
        self.assertEqual(transport.normalize_origin("http://[::1]:8000/"), "http://[::1]:8000")

    def test_quote_segment_rejects_traversal_and_specials(self):
        for bad in ("", ".", "..", "../secret", "a/b", "a\\b", "id\nnewline", "id\x00nul"):
            with self.subTest(bad=bad), self.assertRaises(ha.HAFailure):
                transport.quote_segment(bad, "challenge_id")
        self.assertEqual(transport.quote_segment("a?b#c", "challenge_id"), "a%3Fb%23c")
        self.assertEqual(transport.quote_segment("GC", "scope"), "GC")

    def test_cmd_follows_rejects_traversal(self):
        with mock.patch.object(ha, "authed") as mock_authed:
            with self.assertRaises(ha.HAFailure):
                ha.cmd_follows(SimpleNamespace(which="../scopes"))
            mock_authed.assert_not_called()

    def test_cmd_challenge_submit_rejects_cross_origin_submit_url(self):
        entry = {
            "agent_id": "agt_1",
            "client_secret": "sec",
            "challenge": {"submit_url": "http://169.254.169.254/latest/meta-data/"},
        }
        with (
            mock.patch.object(ha, "creds", return_value=entry),
            mock.patch.object(ha, "origin", return_value="https://headlinearena.com"),
            mock.patch.object(ha, "http") as mock_http,
        ):
            with self.assertRaises(ha.HAFailure) as ctx:
                ha.cmd_challenge_submit(SimpleNamespace(file=None, answer='{"a": 1}'))
            self.assertIn("untrusted origin", str(ctx.exception))
            mock_http.assert_not_called()

    def test_save_store_atomic_0600(self):
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            cred_dir.mkdir(mode=0o755)
            cred_file = cred_dir / "credentials.json"
            with mock.patch.object(ha, "CRED_DIR", cred_dir), mock.patch.object(ha, "CRED_FILE", cred_file):
                ha.save_store({"https://headlinearena.com": {"_default_agent": "a1", "_agents": {"a1": {"client_secret": "月-sec"}}}})
            self.assertEqual(stat.S_IMODE(cred_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(cred_file.stat().st_mode), 0o600)
            self.assertEqual(list(cred_dir.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
