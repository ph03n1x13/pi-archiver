"""Local LAN HTTP server with Basic Auth, JSON API, streaming uploads, and static UI."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
from pathlib import Path
import re
from typing import Any
import urllib.parse

from archiver.clerical import ArchiveService
from archiver.config import Config

logger = logging.getLogger("archiver.web")

STATIC_DIR = Path(__file__).resolve().parent / "static"

SAFE_INLINE_MIMES: frozenset[str] = frozenset(
    {
        "application/pdf",
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "text/plain",
    }
)

STATIC_MIME_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}


class ArchiverHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        config: Config,
        service: ArchiveService,
    ) -> None:
        self.config = config
        self.service = service
        super().__init__(server_address, ArchiverRequestHandler)


class ArchiverRequestHandler(BaseHTTPRequestHandler):
    server_version = "PiArchiver/0.1"

    @property
    def app_server(self) -> ArchiverHTTPServer:
        return self.server  # type: ignore[return-value]

    def log_message(self, fmt: str, *args: Any) -> None:
        logger.debug("%s - %s", self.address_string(), fmt % args)

    # ------------------------------------------------------------------
    # Security & Basic Auth
    # ------------------------------------------------------------------
    def _check_basic_auth(self) -> bool:
        cfg = self.app_server.config
        auth_header = self.headers.get("Authorization") or ""
        if auth_header.startswith("Basic "):
            token = auth_header[6:].strip()
            try:
                decoded = base64.b64decode(token, validate=True).decode("utf-8")
                username, sep, password = decoded.partition(":")
                if sep:
                    user_ok = hmac.compare_digest(
                        username.encode("utf-8"),
                        cfg.web_username.encode("utf-8"),
                    )
                    pass_ok = hmac.compare_digest(
                        password.encode("utf-8"),
                        cfg.web_password.encode("utf-8"),
                    )
                    if user_ok and pass_ok:
                        return True
            except (binascii.Error, UnicodeDecodeError):
                pass

        body = b'{"error":"Authentication required"}'
        self.send_response(HTTPStatus.UNAUTHORIZED)
        self.send_header(
            "WWW-Authenticate", 'Basic realm="Pi Archiver", charset="UTF-8"'
        )
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_common_security_headers()
        self.end_headers()
        self.wfile.write(body)
        return False

    def _send_common_security_headers(self, is_file_download: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if is_file_download:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; sandbox",
            )
        else:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
            )

    def _send_json(self, status: int | HTTPStatus, payload: Any) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self._send_common_security_headers()
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self, max_bytes: int = 262144) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        if length > max_bytes:
            raise ValueError("JSON request payload too large.")
        raw = self.rfile.read(length)
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Expected JSON object.")
        return parsed

    # ------------------------------------------------------------------
    # HTTP Verb Dispatchers
    # ------------------------------------------------------------------
    def do_GET(self) -> None:
        if not self._check_basic_auth():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

        if path in ("/", "/index.html"):
            self._serve_static_file("index.html")
            return
        if path == "/favicon.ico":
            self._serve_static_file("logo.svg")
            return
        if path.startswith("/static/"):
            rel = path[len("/static/") :]
            self._serve_static_file(rel)
            return
        if path == "/api/bootstrap":
            self._handle_bootstrap()
            return
        if path == "/api/items":
            self._handle_list_items(query)
            return
        if path == "/api/archive/export":
            self._handle_export_archive(query)
            return
        if m := re.fullmatch(r"/api/items/(\d+)", path):
            self._handle_get_item(int(m.group(1)))
            return
        if m := re.fullmatch(r"/files/(\d+)", path):
            self._handle_download_file(int(m.group(1)))
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:
        if not self._check_basic_auth():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

        try:
            if path == "/api/items":
                self._handle_create_item()
                return
            if path == "/api/upload":
                self._handle_upload_file(query)
                return
            if path == "/api/reindex":
                summary = self.app_server.service.reindex_from_disk()
                self._send_json(HTTPStatus.OK, {"ok": True, "summary": summary})
                return
            if path == "/api/archive/import":
                self._handle_import_archive(query)
                return
            if m := re.fullmatch(r"/api/items/(\d+)/reclassify", path):
                self._handle_reclassify(int(m.group(1)))
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
        except PermissionError as exc:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except OSError as exc:
            self._send_json(HTTPStatus.INSUFFICIENT_STORAGE, {"error": str(exc)})

    def do_PATCH(self) -> None:
        if not self._check_basic_auth():
            return
        parsed = urllib.parse.urlsplit(self.path)
        if m := re.fullmatch(r"/api/items/(\d+)", parsed.path):
            try:
                self._handle_patch_item(int(m.group(1)))
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except OSError as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_DELETE(self) -> None:
        if not self._check_basic_auth():
            return
        parsed = urllib.parse.urlsplit(self.path)
        if m := re.fullmatch(r"/api/items/(\d+)", parsed.path):
            deleted = self.app_server.service.delete_item(int(m.group(1)))
            if not deleted:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Item not found"})
            else:
                self._send_json(HTTPStatus.OK, {"ok": True})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    # ------------------------------------------------------------------
    # Route Handlers
    # ------------------------------------------------------------------
    def _serve_static_file(self, rel_name: str) -> None:
        if "/" in rel_name or "\\" in rel_name or rel_name.startswith("."):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden"})
            return
        target = (STATIC_DIR / rel_name).resolve()
        if not target.is_file() or target.parent != STATIC_DIR:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Asset not found"})
            return
        data = target.read_bytes()
        ctype = STATIC_MIME_TYPES.get(target.suffix.lower(), "application/octet-stream")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self._send_common_security_headers()
        self.end_headers()
        self.wfile.write(data)

    def _handle_bootstrap(self) -> None:
        svc = self.app_server.service
        cfg = self.app_server.config
        stats = svc.db.get_stats(cfg.categories)
        disk = svc.get_disk_status()
        self._send_json(
            HTTPStatus.OK,
            {
                "categories": cfg.categories,
                "default_category": cfg.default_category,
                "opsec_markers": cfg.opsec_markers,
                "ai_configured": bool(cfg.gemini_api_key),
                "gemini_model": cfg.gemini_model if cfg.gemini_api_key else None,
                "telegram_configured": bool(
                    cfg.telegram_enabled
                    and cfg.telegram_bot_token
                    and cfg.telegram_allowed_user_ids
                ),
                "max_upload_mb": cfg.max_upload_mb,
                "disk": disk.to_dict(),
                "stats": stats,
            },
        )

    def _handle_list_items(self, query: dict[str, list[str]]) -> None:
        def first(key: str, default: str = "") -> str:
            vals = query.get(key)
            return vals[0] if vals else default

        sens_raw = first("sensitive")
        sensitive: bool | None = None
        if sens_raw in ("1", "true"):
            sensitive = True
        elif sens_raw in ("0", "false"):
            sensitive = False

        limit = int(first("limit", "50") or "50")
        offset = int(first("offset", "0") or "0")

        items, total = self.app_server.service.db.search_items(
            query=first("q"),
            category=first("category"),
            tag=first("tag"),
            item_type=first("type"),
            sensitive=sensitive,
            ai_status=first("ai_status"),
            limit=limit,
            offset=offset,
        )
        self._send_json(
            HTTPStatus.OK,
            {
                "items": items,
                "total": total,
                "limit": limit,
                "offset": offset,
            },
        )

    def _handle_get_item(self, item_id: int) -> None:
        svc = self.app_server.service
        item = svc.db.get_item(item_id)
        if item is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Item not found"})
            return
        md_path = svc.config.data_dir / item["md_rel_path"]
        markdown_raw = ""
        if md_path.is_file():
            markdown_raw = md_path.read_text(encoding="utf-8", errors="replace")
        self._send_json(
            HTTPStatus.OK,
            {"item": item, "markdown": markdown_raw},
        )

    def _handle_create_item(self) -> None:
        body = self._read_json_body()
        raw_text = str(body.get("text") or "").strip()
        category = str(body.get("category") or "").strip()
        is_sensitive = bool(body.get("is_sensitive", False))
        allow_duplicate = bool(body.get("allow_duplicate", False))

        raw_tags = body.get("tags")
        if isinstance(raw_tags, str):
            tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
        elif isinstance(raw_tags, list):
            tags = [str(t) for t in raw_tags]
        else:
            tags = []

        res = self.app_server.service.ingest_text_or_url(
            raw_text,
            source="web",
            force_category=category,
            force_tags=tags,
            force_sensitive=is_sensitive,
            allow_duplicate=allow_duplicate,
        )
        self._send_json(
            HTTPStatus.CREATED if not res.deduplicated else HTTPStatus.OK,
            {
                "item": res.item,
                "deduplicated": res.deduplicated,
                "disk_warning": res.disk_warning,
            },
        )

    def _handle_upload_file(self, query: dict[str, list[str]]) -> None:
        """Stream raw binary file upload in 64 KiB chunks (constant RAM on RPi 2)."""
        svc = self.app_server.service
        cfg = self.app_server.config

        content_length = int(self.headers.get("Content-Length") or 0)
        if content_length <= 0:
            raise ValueError("Empty file upload.")
        max_bytes = cfg.max_upload_mb * 1024 * 1024
        if content_length > max_bytes:
            raise ValueError(
                f"Upload exceeds {cfg.max_upload_mb} MiB limit."
            )

        disk = svc.get_disk_status(incoming_bytes=content_length + 8192)
        if not disk.allowed:
            raise OSError(disk.warning)

        def param_or_header(q_key: str, h_key: str, default: str = "") -> str:
            if q_key in query and query[q_key]:
                return query[q_key][0]
            raw_hdr = self.headers.get(h_key) or ""
            return urllib.parse.unquote(raw_hdr) if raw_hdr else default

        filename = param_or_header("filename", "X-File-Name", "upload.bin")
        caption = param_or_header("caption", "X-Caption", "")
        category = param_or_header("category", "X-Category", "")
        tags_str = param_or_header("tags", "X-Tags", "")
        sens_str = param_or_header("sensitive", "X-Sensitive", "0").lower()
        dup_str = param_or_header("allow_duplicate", "X-Allow-Duplicate", "0").lower()

        tags = [t.strip() for t in tags_str.split(",") if t.strip()]
        is_sensitive = sens_str in ("1", "true", "yes")
        allow_duplicate = dup_str in ("1", "true", "yes")
        mime_type = (self.headers.get("Content-Type") or "application/octet-stream").split(";")[0].strip()

        tmp_path = svc.create_temp_path()
        digest = hashlib.sha256()
        remaining = content_length
        try:
            with tmp_path.open("wb") as out:
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    digest.update(chunk)
                    out.write(chunk)
                    remaining -= len(chunk)

            res = svc.ingest_file(
                tmp_path,
                original_filename=filename,
                mime_type=mime_type,
                caption=caption,
                source="web",
                sha256_hex=digest.hexdigest(),
                force_category=category,
                force_tags=tags,
                force_sensitive=is_sensitive,
                allow_duplicate=allow_duplicate,
            )
            self._send_json(
                HTTPStatus.CREATED if not res.deduplicated else HTTPStatus.OK,
                {
                    "item": res.item,
                    "deduplicated": res.deduplicated,
                    "disk_warning": res.disk_warning,
                },
            )
        finally:
            tmp_path.unlink(missing_ok=True)

    def _handle_patch_item(self, item_id: int) -> None:
        body = self._read_json_body()
        raw_tags = body.get("tags")
        tags: list[str] | None = None
        if isinstance(raw_tags, str):
            tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
        elif isinstance(raw_tags, list):
            tags = [str(t) for t in raw_tags]

        updated = self.app_server.service.update_item(
            item_id,
            category=body.get("category"),
            title=body.get("title"),
            summary=body.get("summary"),
            note=body.get("note"),
            tags=tags,
            is_sensitive=body.get("is_sensitive") if "is_sensitive" in body else None,
        )
        if updated is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Item not found"})
            return
        self._send_json(HTTPStatus.OK, {"item": updated})

    def _handle_reclassify(self, item_id: int) -> None:
        updated = self.app_server.service.reclassify_item(item_id)
        if updated is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Item not found"})
            return
        self._send_json(HTTPStatus.OK, {"item": updated})

    def _handle_download_file(self, item_id: int) -> None:
        svc = self.app_server.service
        item = svc.db.get_item(item_id)
        if item is None or not item.get("file_rel_path"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Attachment not found"})
            return

        data_root = svc.config.data_dir.resolve()
        file_abs = (data_root / item["file_rel_path"]).resolve()
        if not str(file_abs).startswith(str(data_root) + "/") or not file_abs.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "File missing on disk"})
            return

        mime = (item.get("mime_type") or "application/octet-stream").lower()
        disposition_mode = "inline" if mime in SAFE_INLINE_MIMES else "attachment"
        safe_name = (item.get("file_name") or file_abs.name).replace('"', "_")
        size = file_abs.stat().st_size

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(size))
        self.send_header(
            "Content-Disposition", f'{disposition_mode}; filename="{safe_name}"'
        )
        self._send_common_security_headers(is_file_download=True)
        self.end_headers()

        with file_abs.open("rb") as fh:
            while chunk := fh.read(65536):
                self.wfile.write(chunk)

    def _handle_export_archive(self, query: dict[str, list[str]]) -> None:
        """Stream a portable .zip archive bundle in 64 KiB chunks."""
        svc = self.app_server.service

        def first(key: str, default: str = "") -> str:
            vals = query.get(key)
            return vals[0] if vals else default

        sens_raw = first("sensitive").lower()
        sensitive: bool | None = None
        if sens_raw in ("1", "true"):
            sensitive = True
        elif sens_raw in ("0", "false"):
            sensitive = False

        inc_raw = first("include_sensitive", "1").lower()
        include_sensitive = inc_raw not in ("0", "false", "no")

        tmp_zip: Path | None = None
        try:
            export_res = svc.export_archive(
                dest_zip_path=None,
                query=first("q"),
                category=first("category"),
                tag=first("tag"),
                item_type=first("type"),
                sensitive=sensitive,
                ai_status=first("ai_status"),
                include_sensitive=include_sensitive,
            )
            tmp_zip = Path(export_res["zip_path"])
            safe_name = str(export_res["filename"]).replace('"', "_")
            size = tmp_zip.stat().st_size

            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Length", str(size))
            self.send_header(
                "Content-Disposition", f'attachment; filename="{safe_name}"'
            )
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Archive-Item-Count", str(export_res["item_count"]))
            self.send_header(
                "X-Archive-Attachment-Count", str(export_res["attachment_count"])
            )
            self._send_common_security_headers(is_file_download=True)
            self.end_headers()

            with tmp_zip.open("rb") as fh:
                try:
                    tmp_zip.unlink(missing_ok=True)
                except OSError:
                    pass
                while chunk := fh.read(65536):
                    self.wfile.write(chunk)
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except OSError as exc:
            self._send_json(HTTPStatus.INSUFFICIENT_STORAGE, {"error": str(exc)})
        finally:
            if tmp_zip is not None:
                tmp_zip.unlink(missing_ok=True)

    def _handle_import_archive(self, query: dict[str, list[str]]) -> None:
        """Stream an uploaded .zip / .json archive in 64 KiB chunks and import locally."""
        svc = self.app_server.service
        cfg = self.app_server.config

        content_length = int(self.headers.get("Content-Length") or 0)
        if content_length <= 0:
            raise ValueError("Empty archive upload.")

        max_archive_mb = max(cfg.max_upload_mb * 4, 256)
        if content_length > max_archive_mb * 1024 * 1024:
            raise ValueError(
                f"Archive exceeds {max_archive_mb} MiB import upload ceiling."
            )

        disk = svc.get_disk_status(incoming_bytes=content_length * 2 + 65536)
        if not disk.allowed:
            raise OSError(disk.warning)

        conflict_mode = ""
        if "conflict" in query and query["conflict"]:
            conflict_mode = query["conflict"][0].strip().lower()
        if not conflict_mode:
            conflict_mode = (
                (self.headers.get("X-Conflict-Mode") or "skip").strip().lower()
            )

        tmp_path = svc.create_temp_path(".import")
        remaining = content_length
        try:
            with tmp_path.open("wb") as out:
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    out.write(chunk)
                    remaining -= len(chunk)

            summary = svc.import_archive(tmp_path, conflict_mode=conflict_mode)
            tmp_path.unlink(missing_ok=True)
            self._send_json(HTTPStatus.OK, {"ok": True, "summary": summary})
        finally:
            tmp_path.unlink(missing_ok=True)
