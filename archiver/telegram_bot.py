"""Outbound long-polling Telegram bot worker (no inbound ports or webhooks needed)."""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.request

from archiver.clerical import ArchiveService, IngestResult
from archiver.config import Config

logger = logging.getLogger("archiver.telegram")

TELEGRAM_MAX_DOWNLOAD_BYTES = 20 * 1024 * 1024  # Telegram Bot API 20 MiB getFile ceiling
STATE_OFFSET_KEY = "telegram_update_offset"


def default_telegram_api_caller(
    token: str, method: str, payload: dict[str, Any], timeout_sec: int = 35
) -> dict[str, Any]:
    url = f"https://api.telegram.org/bot{token}/{method}"
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "PiSecArchiver/0.1",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        raw = resp.read(524288).decode("utf-8", errors="replace")
    return json.loads(raw)


def default_telegram_file_downloader(
    token: str, remote_file_path: str, dest_path: Path, timeout_sec: int = 60
) -> str:
    """Stream Telegram file to disk in 64 KiB chunks while calculating SHA-256."""
    url = f"https://api.telegram.org/file/bot{token}/{remote_file_path.lstrip('/')}"
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "PiSecArchiver/0.1"},
    )
    digest = hashlib.sha256()
    total = 0
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp, dest_path.open("wb") as out:
        while chunk := resp.read(65536):
            total += len(chunk)
            if total > TELEGRAM_MAX_DOWNLOAD_BYTES + 1024:
                raise ValueError("File exceeds Telegram 20 MiB bot download limit.")
            digest.update(chunk)
            out.write(chunk)
    return digest.hexdigest()


class TelegramBotWorker:
    """Single-threaded Telegram update poller and message dispatcher."""

    def __init__(
        self,
        config: Config,
        service: ArchiveService,
        *,
        api_caller: Callable[[str, str, dict[str, Any], int], dict[str, Any]] | None = None,
        file_downloader: Callable[[str, str, Path, int], str] | None = None,
    ) -> None:
        self.config = config
        self.service = service
        self.api_caller = api_caller or default_telegram_api_caller
        self.file_downloader = file_downloader or default_telegram_file_downloader
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._started_at = time.monotonic()

    @property
    def is_configured(self) -> bool:
        return bool(
            self.config.telegram_enabled
            and self.config.telegram_bot_token
            and self.config.telegram_allowed_user_ids
        )

    def start(self) -> None:
        if not self.config.telegram_enabled or not self.config.telegram_bot_token:
            logger.info("Telegram bot polling disabled or token missing.")
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._poll_loop,
            name="telegram-poller",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Telegram long-polling worker started (allowed users: %d).",
            len(self.config.telegram_allowed_user_ids),
        )

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def _poll_loop(self) -> None:
        backoff = 2.0
        while not self._stop_event.is_set():
            try:
                offset_raw = self.service.db.get_state(STATE_OFFSET_KEY, "0")
                offset = int(offset_raw or "0")
                resp = self.api_caller(
                    self.config.telegram_bot_token,
                    "getUpdates",
                    {
                        "offset": offset,
                        "timeout": self.config.telegram_poll_timeout,
                        "allowed_updates": ["message"],
                    },
                    self.config.telegram_poll_timeout + 10,
                )
                if not resp.get("ok"):
                    logger.warning("Telegram getUpdates returned non-ok response.")
                    self._stop_event.wait(backoff)
                    backoff = min(backoff * 2, 30.0)
                    continue

                backoff = 2.0
                for upd in resp.get("result") or []:
                    upd_id = int(upd.get("update_id", 0))
                    try:
                        self.handle_update(upd)
                    except Exception:
                        logger.exception("Error processing Telegram update %s", upd_id)
                    finally:
                        if upd_id >= offset:
                            offset = upd_id + 1
                            self.service.db.set_state(STATE_OFFSET_KEY, str(offset))
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                if not self._stop_event.is_set():
                    logger.warning("Telegram poll network transient (%s); retrying in %.0fs", exc, backoff)
                    self._stop_event.wait(backoff)
                    backoff = min(backoff * 2, 30.0)
            except Exception:
                logger.exception("Unexpected Telegram polling error")
                self._stop_event.wait(5.0)

    def handle_update(self, update: dict[str, Any]) -> str | None:
        """Process a single Telegram update dict; returns reply text sent (if any)."""
        msg = update.get("message")
        if not isinstance(msg, dict):
            return None

        sender = msg.get("from") or {}
        user_id = sender.get("id")
        chat_id = (msg.get("chat") or {}).get("id")
        if user_id is None or chat_id is None:
            return None

        if int(user_id) not in self.config.telegram_allowed_user_ids:
            logger.warning("Dropped unauthorized Telegram message from user_id=%s", user_id)
            return None

        reply = self._dispatch_authorized_message(msg)
        if reply:
            self._send_message(int(chat_id), reply)
        return reply

    def _dispatch_authorized_message(self, msg: dict[str, Any]) -> str:
        text = (msg.get("text") or "").strip()
        caption = (msg.get("caption") or "").strip()

        # Check attachment types first
        attachment_info = self._extract_attachment_meta(msg)
        if attachment_info is not None:
            return self._handle_attachment(attachment_info, caption)

        if not text:
            return "Unsupported message type. Send a note, URL, document, or photo."

        # Slash commands
        if text.startswith("/"):
            cmd_parts = text.split(maxsplit=1)
            cmd = cmd_parts[0].split("@")[0].lower()
            arg = cmd_parts[1].strip() if len(cmd_parts) > 1 else ""

            if cmd in ("/start", "/help"):
                return self._format_help()
            if cmd == "/status":
                return self._format_status()
            if cmd == "/recent":
                return self._format_recent()
            if cmd == "/search":
                return self._handle_search(arg)
            if cmd in ("/vault", "/local"):
                if not arg:
                    return (
                        "OPSEC Vault usage: `/vault <sensitive note or URL>` or "
                        "add `#local` to any note/file caption to bypass Gemini & outbound URL probes."
                    )
                try:
                    res = self.service.ingest_text_or_url(
                        arg,
                        source="telegram",
                        force_sensitive=True,
                    )
                    return self._format_ingest_reply(res)
                except Exception as exc:
                    return f"Failed to archive vault note: {exc}"

        # Regular note or URL bookmark
        try:
            res = self.service.ingest_text_or_url(text, source="telegram")
            return self._format_ingest_reply(res)
        except Exception as exc:
            return f"Failed to archive item: {exc}"

    @staticmethod
    def _extract_attachment_meta(msg: dict[str, Any]) -> dict[str, Any] | None:
        if doc := msg.get("document"):
            return {
                "file_id": doc["file_id"],
                "file_name": doc.get("file_name") or "document.bin",
                "mime_type": doc.get("mime_type") or "application/octet-stream",
                "file_size": int(doc.get("file_size") or 0),
            }
        if photos := msg.get("photo"):
            if isinstance(photos, list) and photos:
                best = photos[-1]
                uid = best.get("file_unique_id") or "photo"
                return {
                    "file_id": best["file_id"],
                    "file_name": f"photo-{uid}.jpg",
                    "mime_type": "image/jpeg",
                    "file_size": int(best.get("file_size") or 0),
                }
        for media_key, ext, default_mime in (
            ("audio", "mp3", "audio/mpeg"),
            ("voice", "ogg", "audio/ogg"),
            ("video", "mp4", "video/mp4"),
        ):
            if media := msg.get(media_key):
                uid = media.get("file_unique_id") or media_key
                return {
                    "file_id": media["file_id"],
                    "file_name": media.get("file_name") or f"{media_key}-{uid}.{ext}",
                    "mime_type": media.get("mime_type") or default_mime,
                    "file_size": int(media.get("file_size") or 0),
                }
        return None

    def _handle_attachment(self, meta: dict[str, Any], caption: str) -> str:
        file_size = meta["file_size"]
        if file_size > TELEGRAM_MAX_DOWNLOAD_BYTES:
            mb = file_size / (1024 * 1024)
            return (
                f"⚠️ File is {mb:.1f} MiB. Telegram bots cannot download files over 20 MiB. "
                "Please upload this file via the Local LAN Web UI instead."
            )

        disk = self.service.get_disk_status(incoming_bytes=file_size + 8192)
        if not disk.allowed:
            return f"🛑 {disk.warning}"

        tmp_path = self.service.create_temp_path()
        try:
            file_resp = self.api_caller(
                self.config.telegram_bot_token,
                "getFile",
                {"file_id": meta["file_id"]},
                20,
            )
            remote_path = (file_resp.get("result") or {}).get("file_path")
            if not file_resp.get("ok") or not remote_path:
                return "⚠️ Telegram getFile failed (file may be expired or >20 MiB)."

            sha256_hex = self.file_downloader(
                self.config.telegram_bot_token,
                str(remote_path),
                tmp_path,
                60,
            )
            res = self.service.ingest_file(
                tmp_path,
                original_filename=meta["file_name"],
                mime_type=meta["mime_type"],
                caption=caption,
                source="telegram",
                sha256_hex=sha256_hex,
            )
            return self._format_ingest_reply(res)
        except Exception as exc:
            logger.warning("Attachment archive error: %s", exc)
            return f"Failed to archive attachment: {exc}"
        finally:
            tmp_path.unlink(missing_ok=True)

    def _format_ingest_reply(self, res: IngestResult) -> str:
        item = res.item
        opsec_badge = "🔒 LOCAL VAULT" if item["is_sensitive"] else f"🤖 {item['ai_status']}"
        action = "Updated existing entry" if res.deduplicated else "Archived"
        tags_str = " ".join(f"#{t}" for t in (item.get("tags") or [])) or "(no tags)"
        lines = [
            f"✅ {action} [{item['category']}] ({opsec_badge})",
            f"Title: {item['title']}",
            f"Tags: {tags_str}",
        ]
        if item.get("summary") and item["summary"] != item["title"]:
            lines.append(f"Summary: {item['summary']}")
        if res.disk_warning:
            lines.append(f"⚠️ {res.disk_warning}")
        return "\n".join(lines)

    def _format_help(self) -> str:
        cats = ", ".join(self.config.categories)
        return (
            "🗂 Pi Sec Archiver\n\n"
            "• Send any note, news link, PDF, DOC/DOCX, or PNG to file & index it.\n"
            "• OPSEC mode: add `#local` or start with `/vault ...` to bypass Gemini & URL fetching.\n"
            "• Manual category override: include `#<category>` (e.g. `#breaches` or `#malware`).\n"
            f"• Categories: {cats}\n\n"
            "Commands:\n"
            "/status — SD card free space & archive counts\n"
            "/recent — Last 5 archived items\n"
            "/search <terms> — Full-text search your archive\n"
            "/vault <note> — Save sensitive note strictly locally"
        )

    def _format_status(self) -> str:
        disk = self.service.get_disk_status()
        stats = self.service.db.get_stats(self.config.categories)
        uptime_min = int((time.monotonic() - self._started_at) // 60)
        ai_mode = (
            f"Gemini ({self.config.gemini_model})"
            if self.config.gemini_api_key
            else "Local rules only (no API key)"
        )
        cat_lines = [
            f"  - {cat}: {stats['by_category'].get(cat, 0)}"
            for cat in self.config.categories
        ]
        lines = [
            "📊 Pi Sec Archiver Status",
            f"SD Free: {disk.free_mb:.1f} MiB / {disk.total_mb:.1f} MiB ({disk.used_pct:.1f}% used)",
            f"Total Items: {stats['total_items']} (🔒 Vault: {stats['sensitive_items']}, Fallback: {stats['fallback_items']})",
            f"Classifier: {ai_mode}",
            f"Uptime: {uptime_min}m",
            "Categories:",
            *cat_lines,
        ]
        if disk.warning:
            lines.append(f"⚠️ {disk.warning}")
        return "\n".join(lines)

    def _format_recent(self) -> str:
        items, _ = self.service.db.search_items(limit=5)
        if not items:
            return "Archive is empty."
        lines = ["🕒 Recent Items:"]
        for it in items:
            lock = "🔒 " if it["is_sensitive"] else ""
            lines.append(f"• #{it['id']} [{it['category']}] {lock}{it['title']}")
        return "\n".join(lines)

    def _handle_search(self, query: str) -> str:
        if not query:
            return "Usage: `/search <keywords>`"
        items, total = self.service.db.search_items(query=query, limit=5)
        if not items:
            return f"No matches for: {query}"
        lines = [f"🔎 Matches ({len(items)} of {total}):"]
        for it in items:
            lock = "🔒 " if it["is_sensitive"] else ""
            extra = f" — {it['url']}" if it.get("url") else (
                f" — 📎 {it['file_name']}" if it.get("file_name") else ""
            )
            lines.append(f"• #{it['id']} [{it['category']}] {lock}{it['title']}{extra}")
        return "\n".join(lines)

    def _send_message(self, chat_id: int, text: str) -> None:
        try:
            self.api_caller(
                self.config.telegram_bot_token,
                "sendMessage",
                {
                    "chat_id": chat_id,
                    "text": text[:4000],
                    "disable_web_page_preview": True,
                },
                15,
            )
        except Exception as exc:
            logger.warning("Failed to send Telegram reply: %s", exc)
