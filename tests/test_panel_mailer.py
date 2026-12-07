"""Panel SMTP notifications for paused schedules."""
import os
import unittest
from unittest import mock

from panel.app import mailer


class PanelMailerTests(unittest.TestCase):
    def test_schedule_notice_content(self):
        with mock.patch.dict(os.environ, {
                "SMTP_HOST": "smtp.test",
                "SMTP_FROM": "permesso@test"}), \
                mock.patch("smtplib.SMTP") as smtp:
            ok = mailer.send_schedule_notice(
                "ops@example.com", "Rossi Srl", "client-site.it",
                "paused_quota", "http://panel.test/targets/t1")
        self.assertTrue(ok)
        msg = smtp.return_value.__enter__.return_value \
            .send_message.call_args[0][0]
        self.assertEqual(msg["To"], "ops@example.com")
        self.assertIn("client-site.it", msg["Subject"])
        body = msg.get_content()
        self.assertIn("quota", body.lower())
        self.assertIn("http://panel.test/targets/t1", body)

    def test_not_configured_returns_false(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(mailer.send_schedule_notice(
                "ops@example.com", "T", "host", "paused_plan",
                "http://panel.test/targets/t1"))


if __name__ == "__main__":
    unittest.main()