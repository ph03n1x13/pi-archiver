"""Tests for HTTP Basic Auth Web UI/API and Telegram Bot whitelist & commands."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from archiver.clerical import ArchiveService
from archiver.config import Config
from archiver.db import ArchiveDB
from archiver.telegram_bot import TELEGRAM_MAX_DOWNLOAD_BYTES, TelegramBotWorker
from archiver.web import ArchiverHTTPServer


class WebAndTelegramTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="archiver_web_tg_"))
        self.cfg = Config(
            data_dir=self.tmp_dir / "data",
            web_host="127.0.0.1",
            web_port=0,  # Ephemeral free port
            web_username="admin",
            web_password="secret-desk-password",
            telegram_enabled=True,
            telegram_bot_token="123456:TESTTOKEN",
            telegram_allowed_user_ids=[9001],
            gemini_api_key="",  # Test clean local-rules mode
            disk_warn_free_mb=10,
            disk_min_free_mb=1,
        )
        self.cfg.validate()
        self.db = ArchiveDB(self.cfg.data_dir / "index.db")
        self.service = ArchiveService(
            self.cfg,
            self.db,
            url_fetcher=lambda _u, _m, _t: ("Fetched Linux Guide", "Setup details"),
        )

        # Start ephemeral HTTP server
        self.httpd = ArchiverHTTPServer(("127.0.0.1", 0), self.cfg, self.service)
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.server_thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.server_thread.start()

        token = base64.b64encode(b"admin:secret-desk-password").decode("ascii")
        self.auth_header = f"Basic {token}"

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.db.close()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _http(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        authenticated: bool = True,
    ) -> tuple[int, dict[str, str], bytes]:
        hdrs = dict(headers or {})
        if authenticated:
            hdrs["Authorization"] = self.auth_header
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            method=method,
            headers=hdrs,
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers.items()), resp.read()
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers.items()), err.read()

    def test_basic_auth_enforced_on_all_routes(self) -> None:
        for route in (
            "/",
            "/static/app.js",
            "/static/logo.svg",
            "/api/bootstrap",
            "/api/items",
            "/api/archive/export",
        ):
            code, hdrs, _ = self._http("GET", route, authenticated=False)
            self.assertEqual(code, 401, f"Route {route} must require Basic Auth")
            self.assertIn('realm="Pi Archiver"', hdrs.get("WWW-Authenticate", ""))

        code, _, _ = self._http(
            "POST",
            "/api/archive/import",
            body=b"PK\x03\x04",
            authenticated=False,
        )
        self.assertEqual(code, 401, "POST /api/archive/import must require Basic Auth")

        code, logo_hdrs, logo_raw = self._http("GET", "/static/logo.svg")
        self.assertEqual(code, 200)
        self.assertEqual(logo_hdrs.get("Content-Type"), "image/svg+xml")
        self.assertIn(b"<svg", logo_raw)

        # Wrong password also rejected
        bad = base64.b64encode(b"admin:wrong").decode("ascii")
        code, _, _ = self._http(
            "GET",
            "/api/bootstrap",
            authenticated=False,
            headers={"Authorization": f"Basic {bad}"},
        )
        self.assertEqual(code, 401)

    def test_web_lifecycle_create_upload_search_patch_download_delete(self) -> None:
        # 1. Create note via JSON API
        code, _, raw = self._http(
            "POST",
            "/api/items",
            body=json.dumps(
                {
                    "text": "Weekend hardware soldering checklist #notes",
                    "is_sensitive": True,
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 201)
        note_item = json.loads(raw)["item"]
        self.assertEqual(note_item["category"], "notes")
        self.assertTrue(note_item["is_sensitive"])

        # 2. Reclassify on sensitive item returns 403 Forbidden
        code, _, _ = self._http("POST", f"/api/items/{note_item['id']}/reclassify")
        self.assertEqual(code, 403)

        # 3. Streaming binary upload (.docx -> forced attachment disposition on download)
        docx_bytes = b"PK\x03\x04fake-docx-content-for-testing"
        code, _, raw = self._http(
            "POST",
            "/api/upload",
            body=docx_bytes,
            headers={
                "Content-Type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "X-File-Name": "annual_statement.docx",
                "X-Caption": "Utility statement document",
            },
        )
        self.assertEqual(code, 201)
        file_item = json.loads(raw)["item"]
        self.assertEqual(file_item["category"], "documents")

        # 4. Download verifies safe attachment disposition + nosniff + no-referrer
        code, dl_hdrs, dl_bytes = self._http("GET", f"/files/{file_item['id']}")
        self.assertEqual(code, 200)
        self.assertEqual(dl_bytes, docx_bytes)
        self.assertIn("attachment;", dl_hdrs.get("Content-Disposition", ""))
        self.assertEqual(dl_hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(dl_hdrs.get("Referrer-Policy"), "no-referrer")

        # 5. Full-text search via API
        code, _, raw = self._http("GET", "/api/items?q=soldering")
        self.assertEqual(code, 200)
        listing = json.loads(raw)
        self.assertEqual(listing["total"], 1)
        self.assertEqual(listing["items"][0]["id"], note_item["id"])

        # 6. PATCH category & verify move
        code, _, raw = self._http(
            "PATCH",
            f"/api/items/{file_item['id']}",
            body=json.dumps({"category": "reference", "tags": "archive, utility"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 200)
        patched = json.loads(raw)["item"]
        self.assertEqual(patched["category"], "reference")
        self.assertTrue(patched["file_rel_path"].startswith("reference/"))

        # 7. DELETE removes item & files
        code, _, _ = self._http("DELETE", f"/api/items/{file_item['id']}")
        self.assertEqual(code, 200)
        self.assertFalse((self.cfg.data_dir / patched["file_rel_path"]).exists())

    def test_telegram_whitelist_commands_and_attachments(self) -> None:
        sent_messages: list[tuple[int, str]] = []

        def fake_tg_api(_token: str, method: str, payload: dict, _timeout: int) -> dict:
            if method == "sendMessage":
                sent_messages.append((int(payload["chat_id"]), str(payload["text"])))
                return {"ok": True}
            if method == "getFile":
                return {"ok": True, "result": {"file_path": "documents/sample.png"}}
            return {"ok": True, "result": []}

        def fake_tg_download(_token: str, _remote: str, dest: Path, _timeout: int) -> str:
            import hashlib

            content = b"\x89PNG\r\n\x1a\nfake-png-screenshot"
            dest.write_bytes(content)
            return hashlib.sha256(content).hexdigest()

        bot = TelegramBotWorker(
            self.cfg,
            self.service,
            api_caller=fake_tg_api,
            file_downloader=fake_tg_download,
        )

        # 1. Unauthorized user is completely ignored
        reply = bot.handle_update(
            {
                "update_id": 1,
                "message": {
                    "from": {"id": 999999},
                    "chat": {"id": 999999},
                    "text": "Trying to dump unauthorized note",
                },
            }
        )
        self.assertIsNone(reply)
        self.assertEqual(len(sent_messages), 0)

        # 2. Authorized /vault command
        reply = bot.handle_update(
            {
                "update_id": 2,
                "message": {
                    "from": {"id": 9001},
                    "chat": {"id": 9001},
                    "text": "/vault Home router backup notes #notes",
                },
            }
        )
        assert reply is not None
        self.assertIn("LOCAL VAULT", reply)
        self.assertIn("[notes]", reply)

        # 3. Authorized >20 MiB document triggers friendly Web UI guidance
        reply = bot.handle_update(
            {
                "update_id": 3,
                "message": {
                    "from": {"id": 9001},
                    "chat": {"id": 9001},
                    "document": {
                        "file_id": "big1",
                        "file_name": "huge_archive.pdf",
                        "file_size": TELEGRAM_MAX_DOWNLOAD_BYTES + 5000,
                    },
                },
            }
        )
        assert reply is not None
        self.assertIn("20 MiB", reply)
        self.assertIn("Web UI", reply)

        # 4. Authorized PNG upload succeeds
        reply = bot.handle_update(
            {
                "update_id": 4,
                "message": {
                    "from": {"id": 9001},
                    "chat": {"id": 9001},
                    "caption": "GPIO pinout diagram #tech",
                    "document": {
                        "file_id": "png1",
                        "file_name": "gpio_pinout.png",
                        "mime_type": "image/png",
                        "file_size": 31,
                    },
                },
            }
        )
        assert reply is not None
        self.assertIn("[tech]", reply)

        # 5. /search command finds the archived items
        reply = bot.handle_update(
            {
                "update_id": 5,
                "message": {
                    "from": {"id": 9001},
                    "chat": {"id": 9001},
                    "text": "/search router",
                },
            }
        )
        assert reply is not None
        self.assertIn("Home router backup", reply)


if __name__ == "__main__":
    unittest.main()
