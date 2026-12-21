import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_pcap

try:
    import generate_pcap_direct
except ModuleNotFoundError:
    generate_pcap_direct = None


class TestPcapConfig(unittest.TestCase):
    def test_settings_ini_resolves_to_skill_root(self):
        expected = Path(__file__).resolve().parents[1] / "settings.ini"
        self.assertEqual(generate_pcap.SETTINGS_FILE, expected)
        self.assertTrue(generate_pcap.SETTINGS_FILE.is_file())
        cfg = generate_pcap.load_config()
        self.assertEqual(cfg.get("output", "default_dir"), "/tmp")

    def test_empty_crlf_body_is_not_corrupted(self):
        if generate_pcap_direct is None:
            self.skipTest("scapy not installed")
        header, body = generate_pcap_direct.parse_http_content(
            "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        )
        self.assertEqual(header, "GET / HTTP/1.1\r\nHost: x")
        self.assertEqual(body, "")


class TestPcapContentLength(unittest.TestCase):
    def setUp(self):
        if generate_pcap_direct is None:
            self.skipTest("scapy not installed")

    def test_content_length_uses_utf8_byte_count(self):
        req = "POST / HTTP/1.1\r\nHost: x\r\n\r\n中文"
        fixed = generate_pcap_direct.fix_content_length(req)
        header = fixed.split("\r\n\r\n", 1)[0]
        self.assertIn("Content-Length: 6", header)
        self.assertTrue(fixed.endswith("\r\n\r\n中文"))

    def test_response_length_lf_only_uses_utf8_byte_count(self):
        resp = "HTTP/1.1 200 OK\nContent-Type: text/plain\n\n中文"
        fixed = generate_pcap_direct.fix_response_length(resp)
        header, body = fixed.split("\r\n\r\n", 1)
        self.assertIn("Content-Length: 6", header)
        self.assertIn("\r\nContent-Type: text/plain", header)
        self.assertEqual(body, "中文")


if __name__ == "__main__":
    unittest.main()
