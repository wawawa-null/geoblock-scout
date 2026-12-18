import unittest

from geoscout import services


DEFAULTS = {
    "geo_body": ["not available in your country", "unsupported_country"],
    "challenge_body": ["Just a moment"],
}


class ClassifyTests(unittest.TestCase):
    def test_rule_ok_auth(self):
        service = {"rules": [{"status": [401], "body_contains": ["Missing bearer"], "verdict": "ok_auth", "note": "auth"}]}
        verdict, note = services.classify(service, DEFAULTS, 401, {}, "Missing bearer authentication")
        self.assertEqual((verdict, note), ("ok_auth", "auth"))

    def test_rule_requires_body_match(self):
        service = {"rules": [{"status": [401], "body_contains": ["Missing bearer"], "verdict": "ok_auth"}]}
        verdict, _ = services.classify(service, DEFAULTS, 401, {}, "something else")
        self.assertEqual(verdict, "ok_auth")  # falls through to the generic 401 rule

    def test_geo_block_by_body(self):
        verdict, note = services.classify({}, DEFAULTS, 403, {}, "This service is not available in your country")
        self.assertEqual(verdict, "geo_block")
        self.assertIn("not available in your country", note)

    def test_challenge_by_header(self):
        verdict, note = services.classify({}, DEFAULTS, 403, {"cf-mitigated": "challenge"}, "")
        self.assertEqual(verdict, "challenge")

    def test_challenge_by_body(self):
        verdict, _ = services.classify({}, DEFAULTS, 503, {}, "<html>Just a moment...</html>")
        self.assertEqual(verdict, "challenge")

    def test_http_451_is_geo(self):
        verdict, _ = services.classify({}, DEFAULTS, 451, {}, "")
        self.assertEqual(verdict, "geo_block")

    def test_plain_403_is_http_error(self):
        verdict, _ = services.classify({}, DEFAULTS, 403, {}, "forbidden")
        self.assertEqual(verdict, "http_error")

    def test_ok_redirect(self):
        verdict, _ = services.classify({}, DEFAULTS, 307, {}, "")
        self.assertEqual(verdict, "ok")

    def test_unreachable_stage(self):
        verdict, note = services.classify({}, DEFAULTS, None, {}, "", stage="tcp")
        self.assertEqual((verdict, note), ("unreachable", "tcp"))

    def test_421_is_http_error_not_ok(self):
        verdict, _ = services.classify({}, DEFAULTS, 421, {}, "Misdirected Request")
        self.assertEqual(verdict, "http_error")


if __name__ == "__main__":
    unittest.main()
