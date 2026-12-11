"""Tests for OPSEC isolation, URL normalization, deduplication, file moves, and disk reindexing."""

from __future__ import annotations

from pathlib import Path
import shutil
import tempfile
import unittest
import urllib.error

from archiver.clerical import (
    ArchiveService,
    is_safe_public_url,
    normalize_url,
    parse_message_directives,
    sanitize_filename,
)
from archiver.config import Config
from archiver.db import ArchiveDB


class ClericalAndOpsecTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="archiver_test_"))
        self.cfg = Config(
            data_dir=self.tmp_dir / "data",
            web_username="editor",
            web_password="strong-lan-password",
            gemini_api_key="fake-gemini-key",
            disk_warn_free_mb=10,
            disk_min_free_mb=1,
        )
        self.cfg.validate()
        self.db = ArchiveDB(self.cfg.data_dir / "index.db")

        self.fetched_urls: list[str] = []
        self.gemini_calls: list[dict] = []

        def fake_url_fetcher(url: str, _max_b: int, _timeout: int) -> tuple[str, str]:
            self.fetched_urls.append(url)
            return "Exposed Telecom Subscriber Records", "Investigation into leaked CDR metadata."

        def fake_gemini_caller(**kwargs: dict) -> dict:
            self.gemini_calls.append(kwargs)
            return {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": '{"category":"breaches","tags":["telecom","cdr-leak"],"summary":"Telecom CDR exposure affecting subscribers."}'
                                }
                            ]
                        }
                    }
                ]
            }

        self.fake_url_fetcher = fake_url_fetcher
        self.fake_gemini_caller = fake_gemini_caller
        self.service = ArchiveService(
            self.cfg,
            self.db,
            url_fetcher=self.fake_url_fetcher,
            gemini_caller=self.fake_gemini_caller,
        )

    def tearDown(self) -> None:
        self.db.close()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_opsec_local_flag_bypasses_gemini_and_url_probe(self) -> None:
        res = self.service.ingest_text_or_url(
            "Source canary link https://canary.example.org/secret-drop #local #breaches #whistleblower",
            source="telegram",
        )
        self.assertEqual(len(self.gemini_calls), 0, "Gemini must NEVER be called for #local")
        self.assertEqual(len(self.fetched_urls), 0, "Canary URL must NEVER be fetched for #local")
        self.assertTrue(res.item["is_sensitive"])
        self.assertEqual(res.item["ai_status"], "local_opsec")
        self.assertEqual(res.item["category"], "breaches")
        self.assertIn("whistleblower", res.item["tags"])

        # Attempting to reclassify a sensitive item must raise PermissionError
        with self.assertRaises(PermissionError):
            self.service.reclassify_item(res.item["id"])
        self.assertEqual(len(self.gemini_calls), 0)

    def test_normal_url_bookmark_uses_64k_fetcher_and_gemini(self) -> None:
        res = self.service.ingest_text_or_url(
            "Check this report https://news.example.com/story?utm_source=twitter&id=42",
            source="telegram",
        )
        self.assertEqual(len(self.fetched_urls), 1)
        self.assertEqual(len(self.gemini_calls), 1)
        self.assertFalse(res.deduplicated)
        self.assertEqual(res.item["category"], "breaches")
        self.assertEqual(res.item["title"], "Exposed Telecom Subscriber Records")
        self.assertIn("telecom", res.item["tags"])

        md_file = self.cfg.data_dir / res.item["md_rel_path"]
        self.assertTrue(md_file.is_file())

        # Sending same URL with different tracking params deduplicates and appends note
        dup = self.service.ingest_text_or_url(
            "Follow-up: regional subsidiary also affected https://news.example.com/story/?id=42&fbclid=xyz123",
            source="web",
        )
        self.assertTrue(dup.deduplicated)
        self.assertEqual(dup.item["id"], res.item["id"])
        self.assertIn("regional subsidiary also affected", dup.item["note"])

    def test_gemini_failure_falls_back_to_local_rules(self) -> None:
        def failing_gemini(**_kwargs: dict) -> dict:
            raise urllib.error.HTTPError(
                url="https://generativelanguage.googleapis.com",
                code=429,
                msg="Too Many Requests",
                hdrs=None,  # type: ignore[arg-type]
                fp=None,
            )

        self.service.gemini_caller = failing_gemini
        res = self.service.ingest_text_or_url(
            "New Pegasus spyware zero-day IOC list for iOS devices",
            source="telegram",
        )
        self.assertEqual(res.item["ai_status"], "fallback")
        self.assertEqual(res.item["category"], "malware")
        self.assertTrue((self.cfg.data_dir / res.item["md_rel_path"]).is_file())

    def test_file_ingest_dedup_category_move_and_reindex(self) -> None:
        tmp_upload = self.service.create_temp_path(".pdf")
        payload = b"%PDF-1.4 sample leaked compliance audit bytes"
        tmp_upload.write_bytes(payload)

        res = self.service.ingest_file(
            tmp_upload,
            original_filename="../../leaked_audit_2026.pdf",
            mime_type="application/pdf",
            caption="GDPR regulator audit draft #local #data-rights",
            source="telegram",
        )
        self.assertEqual(res.item["file_name"], "leaked_audit_2026.pdf")
        self.assertEqual(res.item["category"], "data-rights")
        self.assertTrue(res.item["is_sensitive"])
        old_md = self.cfg.data_dir / res.item["md_rel_path"]
        old_bin = self.cfg.data_dir / res.item["file_rel_path"]
        self.assertTrue(old_md.is_file())
        self.assertTrue(old_bin.is_file())

        # Re-uploading identical binary deduplicates by SHA-256
        tmp_dup = self.service.create_temp_path(".pdf")
        tmp_dup.write_bytes(payload)
        dup = self.service.ingest_file(
            tmp_dup,
            original_filename="copy.pdf",
            caption="Second note on same PDF #local",
            source="web",
        )
        self.assertTrue(dup.deduplicated)
        self.assertEqual(dup.item["id"], res.item["id"])
        self.assertIn("Second note on same PDF", dup.item["note"])

        # Moving category relocates both .md and binary attachment on disk
        moved = self.service.update_item(res.item["id"], category="privacy")
        assert moved is not None
        self.assertEqual(moved["category"], "privacy")
        self.assertFalse(old_md.exists())
        self.assertFalse(old_bin.exists())
        new_md = self.cfg.data_dir / moved["md_rel_path"]
        new_bin = self.cfg.data_dir / moved["file_rel_path"]
        self.assertTrue(new_md.is_file())
        self.assertTrue(new_bin.is_file())

        # Simulate manual SSH edit to the Markdown note and verify reindex_from_disk
        edited_text = new_md.read_text(encoding="utf-8") + "\nSSH manual annotation."
        new_md.write_text(edited_text, encoding="utf-8")
        summary = self.service.reindex_from_disk()
        self.assertEqual(summary["updated"], 1)
        reloaded = self.db.get_item(res.item["id"])
        assert reloaded is not None
        self.assertIn("SSH manual annotation.", reloaded["note"])

        # Search via FTS5 finds the SSH edit
        hits, total = self.db.search_items(query="annotation")
        self.assertEqual(total, 1)
        self.assertEqual(hits[0]["id"], res.item["id"])

    def test_helpers_sanitize_and_normalize(self) -> None:
        self.assertEqual(sanitize_filename("../../etc/passwd"), "passwd")
        self.assertEqual(
            normalize_url("HTTPS://Example.com:443/a/b/?utm_medium=social&id=1#top"),
            "https://example.com/a/b?id=1",
        )
        parsed = parse_message_directives(
            "/vault Check source tip #journalism-safety #burner",
            self.cfg.categories,
            self.cfg.opsec_markers,
        )
        self.assertTrue(parsed.is_sensitive)
        self.assertEqual(parsed.explicit_category, "journalism-safety")
        self.assertIn("burner", parsed.user_tags)

    def test_ssrf_block_and_low_disk_guard(self) -> None:
        self.assertFalse(is_safe_public_url("http://127.0.0.1:8080/api/bootstrap"))
        self.assertFalse(is_safe_public_url("http://192.168.1.1/router"))
        self.assertFalse(is_safe_public_url("http://raspberrypi.local:8080"))
        self.assertFalse(is_safe_public_url("file:///etc/passwd"))

        # Setting disk_min_free_mb impossibly high must trigger SD protection OSError
        self.cfg.disk_min_free_mb = 999_999_999
        with self.assertRaises(OSError):
            self.service.ingest_text_or_url("Should refuse write when SD card is full")


if __name__ == "__main__":
    unittest.main()
