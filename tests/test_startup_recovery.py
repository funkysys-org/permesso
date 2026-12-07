"""Panel startup recovery for scans orphaned by a restart.

A scan left in 'running' when the panel process died can never finish:
the worker only picks 'queued' rows. It would block scheduling and
target deletion forever, so startup marks it failed with a clear
reason. Queued scans are left alone (the worker will run them).
"""
import tempfile
import unittest
from pathlib import Path

from panel.app.main import Settings, create_app
from panel.app.store import Store


class StartupRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.data_dir = self.tmp / "p"
        store = Store(str(self.data_dir / "platform.db"))
        self.tid = store.create_tenant("Restart Srl", plan="pro")
        self.target = store.create_target(
            self.tid, "restart.example.com", "", "80,443", "passive")
        self.running = store.create_scan(self.tid, self.target)
        store.x("UPDATE scans SET status='running', started_at=?"
                " WHERE id=?", ("2026-12-07T18:16:00+00:00", self.running))
        self.queued = store.create_scan(self.tid, self.target)
        self.done = store.create_scan(self.tid, self.target)
        store.x("UPDATE scans SET status='done', finished_at=?"
                " WHERE id=?", ("2026-12-07T18:00:00+00:00", self.done))
        store.save_schedule(
            self.tid, self.target, "daily", 3, 0, 0, 1,
            "2026-12-08T02:00:00+00:00")
        store.close()

    def _boot(self):
        return create_app(Settings(
            base_url="http://platform.test",
            data_dir=str(self.data_dir),
            nullaosta_url="http://nullaosta.test",
            nullaosta_admin_token="",
            admin_email="admin@funkysys.org",
            admin_password="boot-secret",
        ), run_worker=False)

    def test_running_scan_is_failed_at_startup(self):
        app = self._boot()
        self.addCleanup(app.state.store.close)
        scan = app.state.store.scan(self.tid, self.running)
        self.assertEqual(scan["status"], "failed")
        self.assertIn("restart", scan["error"].lower())
        self.assertIsNotNone(scan["finished_at"])

    def test_queued_and_done_scans_are_untouched(self):
        app = self._boot()
        self.addCleanup(app.state.store.close)
        self.assertEqual(
            app.state.store.scan(self.tid, self.queued)["status"], "queued")
        self.assertEqual(
            app.state.store.scan(self.tid, self.done)["status"], "done")

    def test_schedule_history_records_recovery(self):
        app = self._boot()
        self.addCleanup(app.state.store.close)
        sched = app.state.store.schedule_for_target(self.tid, self.target)
        self.assertEqual(sched["last_status"], "failed")
        events = app.state.store.schedule_events(self.tid, self.target)
        self.assertEqual(events[0]["event"], "scan_failed")
        self.assertIn("restart", events[0]["detail"].lower())


if __name__ == "__main__":
    unittest.main()