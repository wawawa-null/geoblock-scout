import unittest

from geoscout import net


class NetHelperTests(unittest.TestCase):
    def test_dechunk(self):
        raw = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"
        self.assertEqual(net._dechunk(raw), b"Wikipedia")

    def test_dechunk_with_extension(self):
        raw = b"5;foo=bar\r\nhello\r\n0\r\n\r\n"
        self.assertEqual(net._dechunk(raw), b"hello")

    def test_parse_head(self):
        head = b"HTTP/1.1 403 Forbidden\r\nCF-Mitigated: challenge\r\nServer: cloudflare\r\nServer: duplicate"
        version, code, reason, headers, _raw = net._parse_head(head)
        self.assertEqual((version, code, reason), ("1.1", 403, "Forbidden"))
        self.assertEqual(headers["cf-mitigated"], "challenge")
        self.assertEqual(headers["server"], "duplicate")

    def test_parse_head_rejects_garbage(self):
        with self.assertRaises(net.NetError):
            net._parse_head(b"not http at all")


if __name__ == "__main__":
    unittest.main()
