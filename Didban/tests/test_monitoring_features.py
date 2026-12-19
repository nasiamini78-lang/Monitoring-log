import sqlite3
import unittest

from monitoring_features import (
    collapse_repeated_events,
    ensure_monitoring_schema,
    normalize_browser_upload,
    record_browser_upload,
    list_browser_uploads,
)


class MonitoringFeaturesTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        ensure_monitoring_schema(self.db)

    def tearDown(self):
        self.db.close()

    def test_duplicate_events_are_grouped_without_mutating_input(self):
        rows = [
            {"ts": 100, "host": "PC1", "user": "u", "id": 5145, "kind": "SMB", "path": r"\\server\IPC$", "detail": "read"},
            {"ts": 105, "host": "PC1", "user": "u", "id": 5145, "kind": "SMB", "path": r"\\server\IPC$", "detail": "read"},
            {"ts": 106, "host": "PC1", "user": "u", "id": 5140, "kind": "SMB", "path": r"\\server\IPC$", "detail": "read"},
        ]
        groups = collapse_repeated_events(rows, 120)
        self.assertEqual(len(groups), 2)
        self.assertEqual(sorted(g["count"] for g in groups), [1, 2])
        self.assertEqual(len(rows), 3)

    def test_browser_upload_deduplicates_and_redacts_query(self):
        payload = {
            "event_key": "evt-1", "host": "PC1", "user": "alice",
            "browser": "Chrome", "file_name": "report.xlsx",
            "file_size": 1024, "destination_url": "https://example.test/upload?token=secret",
            "page_url": "https://example.test/form?session=secret",
            "status": "confirmed",
        }
        self.assertTrue(record_browser_upload(self.db, payload))
        self.assertFalse(record_browser_upload(self.db, payload))
        row = list_browser_uploads(self.db)[0]
        self.assertEqual(row["status"], "observed")
        self.assertNotIn("secret", row["destination_url"])
        self.assertNotIn("secret", row["page_url"])
        self.assertEqual(row["browser"], "chrome")

    def test_only_trusted_server_can_confirm_upload(self):
        payload = {"host": "PC1", "browser": "Firefox", "status": "confirmed"}
        self.assertEqual(normalize_browser_upload(payload)["status"], "observed")
        self.assertEqual(
            normalize_browser_upload(payload, trusted_confirmation=True)["status"],
            "confirmed",
        )

    def test_rejects_invalid_host_and_negative_size(self):
        with self.assertRaises(ValueError):
            normalize_browser_upload({"host": "../PC1"})
        with self.assertRaises(ValueError):
            normalize_browser_upload({"host": "PC1", "file_size": -1})


if __name__ == "__main__":
    unittest.main()
