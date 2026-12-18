import unittest
from sentinel_web_audit.engine import analyze
from sentinel_web_audit.reporting import render_html


class SentinelTests(unittest.TestCase):
    def test_weak_hsts(self):
        r=analyze({"headers":{"Strict-Transport-Security":"max-age=0"}})
        self.assertEqual(next(x for x in r["rows"] if x["rule"]=="HSTS")["status"],"REVIEW")
    def test_frame_policy(self):
        r=analyze({"headers":{"Content-Security-Policy":"default-src 'self'; frame-ancestors 'none'"}})
        self.assertEqual(next(x for x in r["rows"] if x["rule"]=="FRAME_POLICY")["status"],"PASS")
    def test_report_escape(self):
        self.assertNotIn("<script>alert(1)</script>",render_html("Header",analyze({"origin":"<script>alert(1)</script>","headers":{}})))
