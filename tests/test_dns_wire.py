import struct
import unittest

from geoscout import dns_wire


def _a_record_response() -> bytes:
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    question = dns_wire.encode_name("example.com") + struct.pack(">HH", 1, 1)
    answer = struct.pack(">HHHIH", 0xC00C, 1, 1, 300, 4) + bytes([93, 184, 216, 34])
    return header + question + answer


class DnsWireTests(unittest.TestCase):
    def test_encode_name(self):
        self.assertEqual(dns_wire.encode_name("example.com"), b"\x07example\x03com\x00")
        self.assertEqual(dns_wire.encode_name("a.b."), b"\x01a\x01b\x00")

    def test_build_query_sets_id_and_rd(self):
        packet = dns_wire.build_query("example.com", "A", qid=0x1234)
        qid, flags = struct.unpack(">HH", packet[:4])
        self.assertEqual(qid, 0x1234)
        self.assertEqual(flags, 0x0100)
        self.assertTrue(packet.endswith(b"\x00\x01\x00\x01"))

    def test_parse_answer(self):
        msg = dns_wire.parse_response(_a_record_response())
        self.assertEqual(msg["id"], 0x1234)
        self.assertEqual(msg["rcode_name"], "NOERROR")
        self.assertEqual(dns_wire.addresses(msg), ["93.184.216.34"])
        self.assertEqual(msg["questions"][0]["name"], "example.com")

    def test_name_compression(self):
        # question: www.example.com A; answer name points at the "example.com" label.
        header = struct.pack(">HHHHHH", 0x0001, 0x8180, 1, 2, 0, 0)
        question = dns_wire.encode_name("www.example.com") + struct.pack(">HH", 1, 1)
        # offset of "example.com" inside question = 12 + 1 + 3 = 16
        target = dns_wire.encode_name("example.net")
        cname = struct.pack(">HHHIH", 0xC010, 5, 1, 60, len(target)) + target
        a_record = struct.pack(">HHHIH", 0xC00C, 1, 1, 60, 4) + bytes([1, 2, 3, 4])
        msg = dns_wire.parse_response(header + question + cname + a_record)
        self.assertEqual(dns_wire.addresses(msg), ["1.2.3.4"])
        self.assertEqual(dns_wire.cnames(msg), ["example.net"])


if __name__ == "__main__":
    unittest.main()
