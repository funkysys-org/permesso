"""Scheduled monitoring: time math, plan cadences, store, worker, UI."""
import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from panel.app import mailer, plans, schedules, security
from panel.app.store import Store
from panel.app.worker import Worker
from fastapi.testclient import TestClient

from panel.app import security
from panel.app.main import Settings, create_app


class ScheduleTimeTests(unittest.TestCase):
    AFTER = dt.datetime(2026, 12, 7, 12, 0, tzinfo=dt.timezone.utc)  # Monday

    def test_daily_next_run_uses_rome_time(self):
        self.assertEqual(
            schedules.compute_next_run("daily", 3, 0, after=self.AFTER),
            "2026-12-08T02:00:00+00:00")

    def test_weekly_next_run_picks_weekday(self):
        self.assertEqual(
            schedules.compute_next_run("weekly", 3, 0, weekday=2,
                                       after=self.AFTER),
            "2026-12-09T02:00:00+00:00")

    def test_monthly_next_run_rolls_year(self):
        self.assertEqual(
            schedules.compute_next_run("monthly", 3, 0, day_of_month=1,
                                       after=self.AFTER),
            "2027-01-01T02:00:00+00:00")

    def test_summer_time_is_cest(self):
        after = dt.datetime(2026, 7, 1, 12, 0, tzinfo=dt.timezone.utc)
        self.assertEqual(
            schedules.compute_next_run("daily", 3, 0, after=after),
            "2026-07-02T01:00:00+00:00")

    def test_estimate_and_bad_cadence(self):
        self.assertEqual(schedules.estimate_monthly("daily"), 30)
        self.assertEqual(schedules.estimate_monthly("weekly"), 4)
        self.assertEqual(schedules.estimate_monthly("monthly"), 1)
        with self.assertRaises(ValueError):
            schedules.compute_next_run("hourly", after=self.AFTER)


class ScheduleStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.store = Store(str(self.tmp / "p.db"))
        self.addCleanup(self.store.close)
        self.tid = self.store.create_tenant("Sched Srl", plan="pro")
        self.target = self.store.create_target(
            self.tid, "sched.example.com", "", "80,443", "passive")

    def test_save_update_and_delete(self):
        sid = self.store.save_schedule(
            self.tid, self.target, "weekly", 3, 0, 2, 1,
            "2026-12-09T02:00:00+00:00")
        row = self.store.schedule_for_target(self.tid, self.target)
        self.assertEqual(row["id"], sid)
        self.assertEqual(row["cadence"], "weekly")
        self.assertEqual(row["enabled"], 1)
        sid2 = self.store.save_schedule(
            self.tid, self.target, "daily", 4, 30, 0, 1,
            "2026-12-08T03:30:00+00:00")
        self.assertEqual(sid2, sid)
        rows = self.store.schedules_for_tenant(self.tid)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["cadence"], "daily")
        self.store.delete_schedule(self.tid, self.target)
        self.assertIsNone(
            self.store.schedule_for_target(self.tid, self.target))

    def test_events_are_logged_and_listed(self):
        sid = self.store.save_schedule(
            self.tid, self.target, "weekly", 3, 0, 2, 1,
            "2026-12-09T02:00:00+00:00")
        self.store.log_schedule_event(
            self.tid, self.target, "saved", "weekly 03:00", sid)
        self.store.log_schedule_event(
            self.tid, self.target, "queued", "scan abc", sid)
        events = self.store.schedule_events(self.tid, self.target)
        self.assertEqual([e["event"] for e in events],
                         ["queued", "saved"])
        self.assertEqual(events[0]["detail"], "scan abc")
        self.assertEqual(len(self.store.schedule_events(
            self.tid, self.target, limit=1)), 1)

    def test_due_and_claim(self):
        self.store.save_schedule(
            self.tid, self.target, "daily", 3, 0, 0, 1,
            "2026-01-01T02:00:00+00:00")
        due = self.store.due_schedules("2026-01-02T00:00:00+00:00")
        self.assertEqual(len(due), 1)
        sid = due[0]["id"]
        self.assertTrue(self.store.claim_schedule(
            sid, "2026-01-01T02:00:00+00:00",
            "2026-01-02T02:00:00+00:00"))
        self.assertFalse(self.store.claim_schedule(
            sid, "2026-01-01T02:00:00+00:00",
            "2026-01-03T02:00:00+00:00"))

    def test_target_and_tenant_delete_cascade(self):
        self.store.save_schedule(
            self.tid, self.target, "daily", 3, 0, 0, 1,
            "2026-01-01T02:00:00+00:00")
        self.assertEqual(self.store.delete_target(self.tid, self.target),
                         "deleted")
        self.assertIsNone(
            self.store.schedule_for_target(self.tid, self.target))
        self.assertEqual(
            self.store.schedule_events(self.tid, self.target), [])
        target2 = self.store.create_target(
            self.tid, "two.example.com", "", "80,443", "passive")
        self.store.save_schedule(
            self.tid, target2, "daily", 3, 0, 0, 1,
            "2026-01-01T02:00:00+00:00")
        self.store.log_schedule_event(
            self.tid, target2, "saved", "daily")
        self.assertEqual(self.store.delete_tenant(self.tid), "deleted")
        self.assertEqual(self.store.schedules_for_tenant(self.tid), [])
        self.assertEqual(self.store.schedule_events(self.tid, target2), [])

    def test_active_scan_lookup(self):
        self.assertIsNone(
            self.store.active_scan_for_target(self.tid, self.target))
        sid = self.store.create_scan(self.tid, self.target)
        self.assertEqual(
            self.store.active_scan_for_target(self.tid, self.target)["id"],
            sid)


class ScheduleWorkerTests(unittest.TestCase):
    NOW = "2026-12-07T12:00:00+00:00"
    PAST = "2026-12-07T02:00:00+00:00"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.store = Store(str(self.tmp / "p.db"))
        self.addCleanup(self.store.close)
        self.tid = self.store.create_tenant("Worker Srl", plan="pro")
        self.target = self.store.create_target(
            self.tid, "worker.example.com", "", "80,443", "passive")
        cid = self.store.create_consent(
            self.tid, self.target, "req", "http://consent/tok", "sec",
            None, None)
        self.store.mark_consent_authorized(
            self.tid, cid, '{"authorization": {}}')
        self.store.create_user("ops@worker.it",
                               security.hash_password("pw-segreta-1"),
                               "admin", self.tid)
        self.worker = Worker(self.store, b"k", "http://panel.test")

    def _schedule(self, cadence="daily", next_run=None):
        return self.store.save_schedule(
            self.tid, self.target, cadence, 3, 0, 0, 1,
            next_run or self.PAST)

    def test_due_schedule_enqueues_and_advances(self):
        sid = self._schedule()
        with mock.patch(
                "panel.app.worker.mailer.send_schedule_notice") as notice:
            self.worker._schedule_tick(self.NOW)
        notice.assert_not_called()
        scans = self.store.scans_of_target(self.tid, self.target)
        self.assertEqual(len(scans), 1)
        self.assertEqual(scans[0]["status"], "queued")
        row = self.store.schedule_for_target(self.tid, self.target)
        self.assertEqual(row["id"], sid)
        self.assertEqual(row["last_status"], "queued")
        self.assertEqual(row["last_run_at"], self.NOW)
        self.assertGreater(row["next_run_at"], self.NOW)
        self.assertEqual(
            self.store.schedule_events(self.tid, self.target)[0]["event"],
            "queued")
        self.worker._schedule_tick(self.NOW)
        self.assertEqual(
            len(self.store.scans_of_target(self.tid, self.target)), 1)

    def test_active_scan_is_skipped(self):
        self._schedule()
        self.store.create_scan(self.tid, self.target)
        with mock.patch(
                "panel.app.worker.mailer.send_schedule_notice") as notice:
            self.worker._schedule_tick(self.NOW)
        notice.assert_not_called()
        self.assertEqual(
            len(self.store.scans_of_target(self.tid, self.target)), 1)
        row = self.store.schedule_for_target(self.tid, self.target)
        self.assertEqual(row["last_status"], "skipped_active")
        self.assertEqual(row["next_run_at"],
                         "2026-12-07T12:05:00+00:00")
        self.assertEqual(
            self.store.schedule_events(self.tid, self.target)[0]["event"],
            "retry_active")
        # when the active scan finishes, the retry enqueues the scan
        active = self.store.active_scan_for_target(self.tid, self.target)
        self.store.x("UPDATE scans SET status='done' WHERE id=?",
                     (active["id"],))
        self.worker._schedule_tick("2026-12-07T12:05:00+00:00")
        self.assertEqual(
            len(self.store.scans_of_target(self.tid, self.target)), 2)
        row = self.store.schedule_for_target(self.tid, self.target)
        self.assertEqual(row["last_status"], "queued")

    def test_quota_is_skipped(self):
        self.store.set_tenant_plan(self.tid, "base")
        self._schedule(cadence="weekly")
        for _ in range(50):
            self.store.create_scan(self.tid, self.target)
        with mock.patch(
                "panel.app.worker.mailer.send_schedule_notice") as notice:
            self.worker._schedule_tick(self.NOW)
        self.assertEqual(
            len(self.store.scans_of_target(self.tid, self.target)), 50)
        row = self.store.schedule_for_target(self.tid, self.target)
        self.assertEqual(row["enabled"], 0)
        self.assertEqual(row["last_status"], "paused_quota")
        notice.assert_called_once()
        self.assertEqual(notice.call_args[0][0], "ops@worker.it")
        self.assertEqual(notice.call_args[0][3], "paused_quota")
        events = [e["event"] for e in
                  self.store.schedule_events(self.tid, self.target)]
        self.assertIn("paused_quota", events)
        self.assertIn("notified", events)

    def test_missing_consent_pauses(self):
        target = self.store.create_target(
            self.tid, "noconsent.example.com", "", "80,443", "passive")
        self.store.save_schedule(
            self.tid, target, "daily", 3, 0, 0, 1, self.PAST)
        with mock.patch(
                "panel.app.worker.mailer.send_schedule_notice") as notice:
            self.worker._schedule_tick(self.NOW)
        row = self.store.schedule_for_target(self.tid, target)
        self.assertEqual(row["enabled"], 0)
        self.assertEqual(row["last_status"], "paused_consent")
        self.assertEqual(self.store.scans_of_target(self.tid, target), [])
        notice.assert_called_once()
        self.assertEqual(notice.call_args[0][3], "paused_consent")
        self.assertEqual(
            self.store.schedule_events(self.tid, target)[0]["event"],
            "notified")

    def test_plan_downgrade_pauses_cadence(self):
        self.store.set_tenant_plan(self.tid, "free")
        self._schedule(cadence="weekly")
        with mock.patch(
                "panel.app.worker.mailer.send_schedule_notice") as notice:
            self.worker._schedule_tick(self.NOW)
        row = self.store.schedule_for_target(self.tid, self.target)
        self.assertEqual(row["enabled"], 0)
        self.assertEqual(row["last_status"], "paused_plan")
        self.assertEqual(
            self.store.scans_of_target(self.tid, self.target), [])
        notice.assert_called_once()
        self.assertEqual(notice.call_args[0][3], "paused_plan")

    def test_catch_up_runs_once_not_backfills(self):
        self._schedule(next_run="2026-12-04T02:00:00+00:00")
        self.worker._schedule_tick(self.NOW)
        self.assertEqual(
            len(self.store.scans_of_target(self.tid, self.target)), 1)
        self.worker._schedule_tick(self.NOW)
        self.assertEqual(
            len(self.store.scans_of_target(self.tid, self.target)), 1)

    def test_finished_scan_updates_schedule_status(self):
        self._schedule()
        self.worker._schedule_tick(self.NOW)
        scan = self.store.scans_of_target(self.tid, self.target)[0]
        self.worker._mark_schedule_for_scan(scan, "done")
        row = self.store.schedule_for_target(self.tid, self.target)
        self.assertEqual(row["last_status"], "done")

    def test_expired_consent_pauses(self):
        target = self.store.create_target(
            self.tid, "expired.example.com", "", "80,443", "passive")
        cid = self.store.create_consent(
            self.tid, target, "req", "http://consent/tok", "sec",
            None, None)
        self.store.mark_consent_authorized(
            self.tid, cid,
            json.dumps({"authorization": {
                "expires_at": "2020-01-01T00:00:00+00:00"}}))
        self.store.save_schedule(
            self.tid, target, "daily", 3, 0, 0, 1, self.PAST)
        self.worker._schedule_tick(self.NOW)
        row = self.store.schedule_for_target(self.tid, target)
        self.assertEqual(row["enabled"], 0)
        self.assertEqual(row["last_status"], "paused_consent")


class ScheduleWebTests(unittest.TestCase):
    PW = "pw-segreta-1"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.app = create_app(Settings(
            base_url="http://platform.test",
            data_dir=str(self.tmp / "p"),
            nullaosta_url="http://nullaosta.test",
            nullaosta_admin_token="",
            admin_email="admin@funkysys.org",
            admin_password="boot-secret",
        ), run_worker=False)
        self.store = self.app.state.store
        self.addCleanup(self.store.close)
        self.client = TestClient(self.app)
        self.pro_tid = self.store.create_tenant("Pro Srl", plan="pro")
        self.pro_target = self.store.create_target(
            self.pro_tid, "pro.example.com", "", "80,443", "passive")
        self.store.create_user("pro@example.com",
                               security.hash_password(self.PW),
                               "admin", self.pro_tid)
        self.base_tid = self.store.create_tenant("Base Srl", plan="base")
        self.base_target = self.store.create_target(
            self.base_tid, "base.example.com", "", "80,443", "passive")
        self.store.create_user("base@example.com",
                               security.hash_password(self.PW),
                               "admin", self.base_tid)
        self.free_tid = self.store.create_tenant("Free Srl", plan="free")
        self.free_target = self.store.create_target(
            self.free_tid, "free.example.com", "", "80,443", "passive")
        self.store.create_user("free@example.com",
                               security.hash_password(self.PW),
                               "admin", self.free_tid)

    def _login(self, email):
        self.client.post("/login",
                         data={"email": email, "password": self.PW},
                         follow_redirects=True)

    def test_target_page_shows_monitoring_card(self):
        self._login("pro@example.com")
        html = self.client.get(f"/targets/{self.pro_target}").text
        self.assertIn("Monitoraggio", html)
        self.assertIn("Giornaliera", html)
        self.assertIn("Scansioni/mese", html)

    def test_free_plan_has_no_scheduling_form(self):
        self._login("free@example.com")
        html = self.client.get(f"/targets/{self.free_target}").text
        self.assertIn("non include schedulazioni", html)
        self.assertNotIn('name="cadence"', html)

    def test_pro_can_save_daily_schedule(self):
        self._login("pro@example.com")
        r = self.client.post(
            f"/targets/{self.pro_target}/schedule",
            data={"cadence": "daily", "run_time": "03:15",
                  "weekday": 0, "day": 1},
            follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertIn("Schedulazione+salvata", r.headers["location"])
        row = self.store.schedule_for_target(self.pro_tid,
                                             self.pro_target)
        self.assertEqual(row["cadence"], "daily")
        self.assertEqual(row["hour"], 3)
        self.assertEqual(row["minute"], 15)
        self.assertEqual(row["enabled"], 1)
        self.assertIsNotNone(row["next_run_at"])
        events = self.store.schedule_events(self.pro_tid,
                                            self.pro_target)
        self.assertEqual(events[0]["event"], "saved")
        html = self.client.get(f"/targets/{self.pro_target}").text
        self.assertIn("03:15", html)
        self.assertIn("Storico esecuzioni", html)
        self.assertIn("Schedulazione salvata", html)

    def test_base_rejects_daily_but_accepts_weekly(self):
        self._login("base@example.com")
        r = self.client.post(
            f"/targets/{self.base_target}/schedule",
            data={"cadence": "daily", "run_time": "03:00",
                  "weekday": 0, "day": 1},
            follow_redirects=False)
        self.assertIn("non+inclusa", r.headers["location"])
        self.assertIsNone(
            self.store.schedule_for_target(self.base_tid,
                                           self.base_target))
        r = self.client.post(
            f"/targets/{self.base_target}/schedule",
            data={"cadence": "weekly", "run_time": "04:00",
                  "weekday": 2, "day": 1},
            follow_redirects=False)
        self.assertIn("Schedulazione+salvata", r.headers["location"])
        self.assertEqual(
            self.store.schedule_for_target(
                self.base_tid, self.base_target)["cadence"], "weekly")

    def test_off_deletes_schedule(self):
        self._login("pro@example.com")
        self.store.save_schedule(
            self.pro_tid, self.pro_target, "daily", 3, 0, 0, 1,
            "2026-12-08T02:00:00+00:00")
        r = self.client.post(
            f"/targets/{self.pro_target}/schedule",
            data={"cadence": "off", "run_time": "03:00",
                  "weekday": 0, "day": 1},
            follow_redirects=False)
        self.assertIn("Schedulazione+disattivata", r.headers["location"])
        self.assertIsNone(
            self.store.schedule_for_target(self.pro_tid,
                                           self.pro_target))
        self.assertEqual(
            self.store.schedule_events(
                self.pro_tid, self.pro_target)[0]["event"], "disabled")

    def test_invalid_time_is_rejected(self):
        self._login("pro@example.com")
        r = self.client.post(
            f"/targets/{self.pro_target}/schedule",
            data={"cadence": "daily", "run_time": "25:99",
                  "weekday": 0, "day": 1},
            follow_redirects=False)
        self.assertIn("Orario+non+valido", r.headers["location"])
        self.assertIsNone(
            self.store.schedule_for_target(self.pro_tid,
                                           self.pro_target))

    def test_home_shows_next_run(self):
        self._login("pro@example.com")
        nxt = schedules.compute_next_run("daily", 3, 0)
        self.store.save_schedule(
            self.pro_tid, self.pro_target, "daily", 3, 0, 0, 1, nxt)
        html = self.client.get("/").text
        self.assertIn("Prossima", html)
        self.assertIn(schedules.format_local(nxt), html)


if __name__ == "__main__":
    unittest.main()