"""Tests for archive bundle export/import (.zip & .json), corner cases, Web API, and CLI."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile

from archiver.clerical import ArchiveService
from archiver.config import Config
from archiver.db import ArchiveDB
from archiver.web import ArchiverHTTPServer
import main as cli_main


class ArchiveExportImportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="archiver_bundle_"))

        # Source instance (with an extra custom category 'recipes' to test cross-instance mapping)
        self.src_cfg = Config(
            data_dir=self.tmp_dir / "src_data",
            categories=["notes", "articles", "documents", "tech", "recipes", "inbox"],
            web_username="admin",
            web_password="src-secret-password",
            gemini_api_key="",
            disk_warn_free_mb=10,
            disk_min_free_mb=1,
        )
        self.src_cfg.validate()
        self.src_db = ArchiveDB(self.src_cfg.data_dir / "index.db")
        self.src_svc = ArchiveService(
            self.src_cfg,
            self.src_db,
            url_fetcher=lambda _u, _m, _t: ("Pi Power Saving Guide", "Underclocking notes"),
        )

        # Target instance (standard default categories; tracks any unexpected external calls)
        self.dest_fetched_urls: list[str] = []
        self.dest_gemini_calls: list[dict] = []
        self.dest_cfg = Config(
            data_dir=self.tmp_dir / "dest_data",
            web_username="admin",
            web_password="dest-secret-password",
            gemini_api_key="fake-key-must-never-be-called-on-import",
            disk_warn_free_mb=10,
            disk_min_free_mb=1,
        )
        self.dest_cfg.validate()
        self.dest_db = ArchiveDB(self.dest_cfg.data_dir / "index.db")
        self.dest_svc = ArchiveService(
            self.dest_cfg,
            self.dest_db,
            url_fetcher=lambda u, _m, _t: (self.dest_fetched_urls.append(u) or ("", "")),
            gemini_caller=lambda **kw: (self.dest_gemini_calls.append(kw) or {}),
        )

    def tearDown(self) -> None:
        self.src_db.close()
        self.dest_db.close()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _seed_source_archive(self) -> dict[str, dict]:
        url_res = self.src_svc.ingest_text_or_url(
            "https://example.org/pi-power-guide #articles #homelab",
            source="web",
        )
        vault_res = self.src_svc.ingest_text_or_url(
            "Router recovery passphrase hint #local #notes #opsec",
            source="telegram",
        )
        recipe_res = self.src_svc.ingest_text_or_url(
            "Sourdough starter hydration ratios #recipes",
            source="web",
        )
        pdf_tmp = self.src_svc.create_temp_path(".pdf")
        pdf_bytes = b"%PDF-1.4\nRaspberry Pi 2 schematic diagram binary payload\n%%EOF"
        pdf_tmp.write_bytes(pdf_bytes)
        file_res = self.src_svc.ingest_file(
            pdf_tmp,
            original_filename="rpi2_schematic.pdf",
            mime_type="application/pdf",
            caption="Official RPi 2 schematic #documents #hardware",
            source="web",
        )
        return {
            "url": url_res.item,
            "vault": vault_res.item,
            "recipe": recipe_res.item,
            "file": file_res.item,
            "pdf_bytes": {"raw": pdf_bytes},
        }

    def test_full_roundtrip_opsec_isolation_category_remap_and_conflicts(self) -> None:
        seeded = self._seed_source_archive()
        zip_path = self.tmp_dir / "full_export.zip"

        exp = self.src_svc.export_archive(dest_zip_path=zip_path, include_sensitive=True)
        self.assertEqual(exp["item_count"], 4)
        self.assertEqual(exp["attachment_count"], 1)
        self.assertEqual(exp["warnings"], [])
        self.assertTrue(zip_path.is_file())

        # Import into destination instance
        imp1 = self.dest_svc.import_archive(zip_path, conflict_mode="skip")
        self.assertEqual(imp1["added"], 4)
        self.assertEqual(imp1["updated"], 0)
        self.assertEqual(imp1["skipped"], 0)
        self.assertTrue(
            any("recipes" in w for w in imp1["warnings"]),
            "Should warn that unconfigured 'recipes' folder mapped to inbox",
        )

        # OPSEC invariant: Import must NEVER call Gemini or probe URLs
        self.assertEqual(len(self.dest_gemini_calls), 0)
        self.assertEqual(len(self.dest_fetched_urls), 0)

        # Verify sensitive vault item preserved & reclassify still blocked
        dest_vault = self.dest_db.get_by_uuid(seeded["vault"]["uuid"])
        assert dest_vault is not None
        self.assertTrue(dest_vault["is_sensitive"])
        self.assertEqual(dest_vault["ai_status"], "local_opsec")
        with self.assertRaises(PermissionError):
            self.dest_svc.reclassify_item(dest_vault["id"])

        # Verify unconfigured category mapped to 'inbox' with 'recipes' tag preserved
        dest_recipe = self.dest_db.get_by_uuid(seeded["recipe"]["uuid"])
        assert dest_recipe is not None
        self.assertEqual(dest_recipe["category"], "inbox")
        self.assertIn("recipes", dest_recipe["tags"])

        # Verify binary attachment bytes & SHA-256 match identically on disk
        dest_file = self.dest_db.get_by_uuid(seeded["file"]["uuid"])
        assert dest_file is not None
        dest_pdf_abs = self.dest_cfg.data_dir / dest_file["file_rel_path"]
        self.assertTrue(dest_pdf_abs.is_file())
        self.assertEqual(dest_pdf_abs.read_bytes(), seeded["pdf_bytes"]["raw"])
        self.assertEqual(dest_file["sha256"], seeded["file"]["sha256"])

        # Verify lossless Dual-Storage sync with reindex_from_disk()
        reindex_res = self.dest_svc.reindex_from_disk()
        self.assertEqual(reindex_res["added"], 0)
        self.assertEqual(reindex_res["removed"], 0)

        # Re-importing with conflict_mode='skip' skips all 4 duplicates
        imp_skip = self.dest_svc.import_archive(zip_path, conflict_mode="skip")
        self.assertEqual(imp_skip["added"], 0)
        self.assertEqual(imp_skip["updated"], 0)
        self.assertEqual(imp_skip["skipped"], 4)

        # Update source item, re-export, and import with conflict_mode='overwrite'
        self.src_svc.update_item(
            seeded["url"]["id"],
            title="Updated Pi Power Guide v2",
            category="tech",
            note="Updated underclocking measurements",
        )
        zip_v2 = self.tmp_dir / "export_v2.zip"
        self.src_svc.export_archive(dest_zip_path=zip_v2)
        imp_over = self.dest_svc.import_archive(zip_v2, conflict_mode="overwrite")
        self.assertEqual(imp_over["updated"], 4)
        dest_url = self.dest_db.get_by_uuid(seeded["url"]["uuid"])
        assert dest_url is not None
        self.assertEqual(dest_url["title"], "Updated Pi Power Guide v2")
        self.assertEqual(dest_url["category"], "tech")
        self.assertTrue((self.dest_cfg.data_dir / dest_url["md_rel_path"]).is_file())

        # Importing with conflict_mode='duplicate' creates fresh UUID copies
        imp_dup = self.dest_svc.import_archive(zip_v2, conflict_mode="duplicate")
        self.assertEqual(imp_dup["added"], 4)
        _, total_after_dup = self.dest_db.search_items(limit=50)
        self.assertEqual(total_after_dup, 8)

    def test_export_excludes_sensitive_and_filters_by_category(self) -> None:
        seeded = self._seed_source_archive()

        public_zip = self.tmp_dir / "public_only.zip"
        exp = self.src_svc.export_archive(
            dest_zip_path=public_zip,
            include_sensitive=False,
        )
        self.assertEqual(exp["item_count"], 3)

        with zipfile.ZipFile(public_zip, "r") as zf:
            names = zf.namelist()
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            exported_uuids = {it["uuid"] for it in manifest["items"]}
            self.assertNotIn(seeded["vault"]["uuid"], exported_uuids)
            for name in names:
                if name.endswith(".md"):
                    self.assertNotIn(
                        "passphrase",
                        zf.read(name).decode("utf-8"),
                        "Sensitive vault text must NEVER appear in public export",
                    )

        # Category filter export
        doc_zip = self.tmp_dir / "docs_only.zip"
        doc_exp = self.src_svc.export_archive(
            dest_zip_path=doc_zip,
            category="documents",
        )
        self.assertEqual(doc_exp["item_count"], 1)
        self.assertEqual(doc_exp["attachment_count"], 1)

    def test_corner_cases_missing_attachment_tampered_sha_zipslip_and_raw_folder_zip(self) -> None:
        seeded = self._seed_source_archive()

        # 1. Delete attachment manually on disk before export -> graceful warning, no crash
        missing_pdf_path = self.src_cfg.data_dir / seeded["file"]["file_rel_path"]
        missing_pdf_path.unlink()
        warn_zip = self.tmp_dir / "missing_att.zip"
        exp = self.src_svc.export_archive(dest_zip_path=warn_zip)
        self.assertEqual(exp["item_count"], 4)
        self.assertEqual(exp["attachment_count"], 0)
        self.assertEqual(len(exp["warnings"]), 1)

        imp = self.dest_svc.import_archive(warn_zip)
        self.assertEqual(imp["added"], 4)
        degraded = self.dest_db.get_by_uuid(seeded["file"]["uuid"])
        assert degraded is not None
        self.assertEqual(degraded["item_type"], "note")
        self.assertIsNone(degraded["file_rel_path"])

        # 2. Zip-slip path traversal archive MUST be rejected
        evil_zip = self.tmp_dir / "evil_traversal.zip"
        with zipfile.ZipFile(evil_zip, "w") as zf:
            zf.writestr("../../outside.txt", b"pwned")
        with self.assertRaises(ValueError):
            self.dest_svc.import_archive(evil_zip)

        # 3. Symlink entry in ZIP MUST be rejected
        symlink_zip = self.tmp_dir / "evil_symlink.zip"
        with zipfile.ZipFile(symlink_zip, "w") as zf:
            sinfo = zipfile.ZipInfo("notes/2026-12/link.md")
            sinfo.external_attr = 0o120777 << 16  # S_IFLNK
            zf.writestr(sinfo, "/etc/passwd")
        with self.assertRaises(ValueError):
            self.dest_svc.import_archive(symlink_zip)

        # 4. Tampered attachment SHA-256 inside ZIP is skipped cleanly
        tampered_zip = self.tmp_dir / "tampered.zip"
        with zipfile.ZipFile(tampered_zip, "w") as zf:
            zf.writestr("documents/2026-12/files/bad.pdf", b"corrupted-bytes")
            zf.writestr(
                "manifest.json",
                json.dumps(
                    {
                        "format": "pi-archiver-bundle",
                        "version": 1,
                        "items": [
                            {
                                "uuid": "badsha001",
                                "item_type": "file",
                                "category": "documents",
                                "title": "Tampered PDF",
                                "file_name": "bad.pdf",
                                "file_rel_path": "documents/2026-12/files/bad.pdf",
                                "sha256": "0" * 64,
                            }
                        ],
                    }
                ),
            )
        tampered_res = self.dest_svc.import_archive(tampered_zip)
        self.assertEqual(tampered_res["added"], 0)
        self.assertEqual(tampered_res["skipped"], 1)
        self.assertTrue(any("SHA-256" in w for w in tampered_res["warnings"]))

        # 5. Folder-only ZIP (no manifest.json, wrapped in 'my-backup/' dir, CRLF line endings)
        folder_only_zip = self.tmp_dir / "folder_only.zip"
        crlf_md = (
            '---\r\n'
            'uuid: "crlf998877"\r\n'
            'type: "note"\r\n'
            'category: "tech"\r\n'
            'title: "Windows Edited Note"\r\n'
            'tags: ["ssh", "portable"]\r\n'
            'sensitive: true\r\n'
            'created_at: "2026-12-16T10:00:00Z"\r\n'
            'updated_at: "2026-12-16T10:00:00Z"\r\n'
            '---\r\n\r\n'
            '# Windows Edited Note\r\n\r\n'
            '## Notes\r\n\r\n'
            'Restored from raw zipped folder without manifest.json.\r\n'
        )
        with zipfile.ZipFile(folder_only_zip, "w") as zf:
            zf.writestr("my-backup/tech/2026-12/win-note.md", crlf_md.encode("utf-8"))

        raw_imp = self.dest_svc.import_archive(folder_only_zip)
        self.assertEqual(raw_imp["added"], 1)
        win_item = self.dest_db.get_by_uuid("crlf998877")
        assert win_item is not None
        self.assertEqual(win_item["category"], "tech")
        self.assertTrue(win_item["is_sensitive"])
        self.assertIn("Restored from raw zipped folder", win_item["note"])

        # 6. Standalone JSON manifest import & Low SD card space protection
        json_manifest = self.tmp_dir / "notes_only.json"
        json_manifest.write_text(
            json.dumps(
                {
                    "format": "pi-archiver-bundle",
                    "version": 1,
                    "items": [
                        {
                            "uuid": "jsononly123",
                            "item_type": "note",
                            "category": "notes",
                            "title": "Standalone JSON Note",
                            "note": "Imported directly from manifest.json",
                            "tags": ["json"],
                            "is_sensitive": False,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        json_imp = self.dest_svc.import_archive(json_manifest)
        self.assertEqual(json_imp["added"], 1)
        self.assertIsNotNone(self.dest_db.get_by_uuid("jsononly123"))

        self.dest_cfg.disk_min_free_mb = 999_999_999
        with self.assertRaises(OSError):
            self.dest_svc.export_archive(dest_zip_path=self.tmp_dir / "blocked.zip")
        with self.assertRaises(OSError):
            self.dest_svc.import_archive(json_manifest)

    def test_web_api_streaming_export_and_import_plus_cli(self) -> None:
        self._seed_source_archive()

        src_httpd = ArchiverHTTPServer(("127.0.0.1", 0), self.src_cfg, self.src_svc)
        dest_httpd = ArchiverHTTPServer(("127.0.0.1", 0), self.dest_cfg, self.dest_svc)
        t1 = threading.Thread(target=src_httpd.serve_forever, daemon=True)
        t2 = threading.Thread(target=dest_httpd.serve_forever, daemon=True)
        t1.start()
        t2.start()

        try:
            src_url = f"http://127.0.0.1:{src_httpd.server_address[1]}"
            dest_url = f"http://127.0.0.1:{dest_httpd.server_address[1]}"
            src_auth = "Basic " + base64.b64encode(b"admin:src-secret-password").decode("ascii")
            dest_auth = "Basic " + base64.b64encode(b"admin:dest-secret-password").decode("ascii")

            # 1. GET /api/archive/export?include_sensitive=0 from source server
            req_exp = urllib.request.Request(
                f"{src_url}/api/archive/export?include_sensitive=0",
                method="GET",
                headers={"Authorization": src_auth},
            )
            with urllib.request.urlopen(req_exp, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get("Content-Type"), "application/zip")
                self.assertIn("attachment;", resp.headers.get("Content-Disposition", ""))
                self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
                self.assertEqual(resp.headers.get("X-Archive-Item-Count"), "3")
                zip_bytes = resp.read()

            # Ensure temp export zip was cleaned up from src_data/.tmp
            leftover_src_tmps = list((self.src_cfg.data_dir / ".tmp").glob("*"))
            self.assertEqual(leftover_src_tmps, [])

            # Validate zip in memory
            with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                self.assertEqual(manifest["item_count"], 3)

            # 2. POST /api/archive/import?conflict=skip to destination server
            req_imp = urllib.request.Request(
                f"{dest_url}/api/archive/import?conflict=skip",
                data=zip_bytes,
                method="POST",
                headers={
                    "Authorization": dest_auth,
                    "Content-Type": "application/zip",
                },
            )
            with urllib.request.urlopen(req_imp, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                imp_payload = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(imp_payload["ok"])
                self.assertEqual(imp_payload["summary"]["added"], 3)

            leftover_dest_tmps = list((self.dest_cfg.data_dir / ".tmp").glob("*"))
            self.assertEqual(leftover_dest_tmps, [])

            # Verify attachment imported over HTTP is downloadable via /files/<id>
            docs, _ = self.dest_db.search_items(item_type="file")
            self.assertEqual(len(docs), 1)
            req_dl = urllib.request.Request(
                f"{dest_url}/files/{docs[0]['id']}",
                method="GET",
                headers={"Authorization": dest_auth},
            )
            with urllib.request.urlopen(req_dl, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertTrue(resp.read().startswith(b"%PDF-1.4"))
        finally:
            src_httpd.shutdown()
            src_httpd.server_close()
            dest_httpd.shutdown()
            dest_httpd.server_close()

        # 3. Verify CLI --export and --import via main.py
        cli_src_toml = self.tmp_dir / "src.toml"
        cli_src_toml.write_text(
            f'[storage]\ndata_dir = "{self.src_cfg.data_dir.as_posix()}"\n'
            f'categories = ["notes", "articles", "documents", "tech", "recipes", "inbox"]\n'
            f'[web]\nusername = "admin"\npassword = "src-secret-password"\n',
            encoding="utf-8",
        )
        cli_dest_data = self.tmp_dir / "cli_dest_data"
        cli_dest_toml = self.tmp_dir / "dest.toml"
        cli_dest_toml.write_text(
            f'[storage]\ndata_dir = "{cli_dest_data.as_posix()}"\n'
            f'[web]\nusername = "admin"\npassword = "dest-secret-password"\n',
            encoding="utf-8",
        )
        cli_zip = self.tmp_dir / "cli_bundle.zip"

        rc_exp = cli_main.main(["-c", str(cli_src_toml), "--export", str(cli_zip)])
        self.assertEqual(rc_exp, 0)
        self.assertTrue(cli_zip.is_file())

        rc_imp = cli_main.main(
            ["-c", str(cli_dest_toml), "--import", str(cli_zip), "--conflict", "skip"]
        )
        self.assertEqual(rc_imp, 0)

        check_db = ArchiveDB(cli_dest_data / "index.db")
        try:
            _, cli_total = check_db.search_items(limit=50)
            self.assertEqual(cli_total, 4)
        finally:
            check_db.close()


if __name__ == "__main__":
    unittest.main()
