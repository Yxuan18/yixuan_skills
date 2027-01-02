import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import mail_qq


class FakeSMTP:
    captured = []

    def __init__(self, host, port, timeout=None):
        self.host = host
        self.port = port

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def starttls(self):
        pass

    def login(self, user, password):
        pass

    def sendmail(self, sender, recipients, text):
        FakeSMTP.captured.append((sender, list(recipients), text))


class TestMail(unittest.TestCase):
    def test_send_email_keeps_bcc_out_of_wire_headers(self):
        FakeSMTP.captured = []
        msg = mail_qq.build_message(
            "a@example.com",
            ["b@example.com"],
            "subject",
            "body",
            bcc=["secret@example.com"],
        )
        with mock.patch.object(mail_qq.smtplib, "SMTP", FakeSMTP):
            mail_qq.send_email(
                "smtp.example", 587, "a@example.com", "password", msg
            )
        self.assertEqual(len(FakeSMTP.captured), 1)
        sender, recipients, wire = FakeSMTP.captured[0]
        self.assertEqual(sender, "a@example.com")
        self.assertIn("b@example.com", recipients)
        self.assertIn("secret@example.com", recipients)
        self.assertNotIn("secret@example.com", wire)
        self.assertNotIn("Bcc:", wire)

    def test_build_message_still_sets_bcc_header_for_callers(self):
        msg = mail_qq.build_message(
            "a@example.com", ["b@example.com"], "s", "b",
            cc=["c@example.com"], bcc=["secret@example.com"],
        )
        self.assertEqual(msg["Cc"], "c@example.com")
        self.assertEqual(msg["Bcc"], "secret@example.com")


if __name__ == "__main__":
    unittest.main()
