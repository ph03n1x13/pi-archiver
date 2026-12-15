"""Local clerical scripts: URL parsing, 64 KB title grabber, Markdown & file storage, disk guard, and reindexer."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from html.parser import HTMLParser
import ipaddress
import json
import logging
import mimetypes
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

from archiver.classifier import classify_item, normalize_tag, normalize_tags
from archiver.config import Config
from archiver.db import ArchiveDB, utc_now_iso

logger = logging.getLogger("archiver.clerical")

URL_REGEX = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
HASHTAG_REGEX = re.compile(r"(?:^|\s)#([a-zA-Z0-9][a-zA-Z0-9_\-]{1,31})\b")

TRACKING_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "utm_id",
        "fbclid",
        "gclid",
        "dclid",
        "igshid",
        "mc_cid",
        "mc_eid",
        "mkt_tok",
        "ref_src",
        "ref_url",
        "s",
        "si",
    }
)


@dataclass(slots=True)
class ParsedDirectives:
    clean_text: str
    urls: list[str]
    is_sensitive: bool
    explicit_category: str
    user_tags: list[str]


@dataclass(slots=True)
class DiskStatus:
    free_mb: float
    total_mb: float
    used_pct: float
    warning: str
    allowed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "free_mb": round(self.free_mb, 1),
            "total_mb": round(self.total_mb, 1),
            "used_pct": round(self.used_pct, 1),
            "warning": self.warning,
            "allowed": self.allowed,
        }


@dataclass(slots=True)
class IngestResult:
    item: dict[str, Any]
    deduplicated: bool
    disk_warning: str


class _HeadMetaParser(HTMLParser):
    """Lightweight streaming HTML parser capturing <title> and meta descriptions."""

    def __init__(self) -> None:
        super().__init__()
        self._in_title = False
        self._title_parts: list[str] = []
        self.og_title: str = ""
        self.description: str = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if tag_l == "title":
            self._in_title = True
            return
        if tag_l == "meta":
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            name = (attr_map.get("name") or attr_map.get("property") or "").lower()
            content = attr_map.get("content", "").strip()
            if not content:
                return
            if name in ("og:title", "twitter:title") and not self.og_title:
                self.og_title = content
            elif (
                name in ("description", "og:description", "twitter:description")
                and not self.description
            ):
                self.description = content

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title and len(self._title_parts) < 30:
            self._title_parts.append(data)

    @property
    def title(self) -> str:
        raw = " ".join("".join(self._title_parts).split()).strip()
        return raw or " ".join(self.og_title.split()).strip()


def extract_urls(text: str) -> list[str]:
    found: list[str] = []
    for match in URL_REGEX.finditer(text or ""):
        candidate = match.group(0).rstrip(".,;:!?\"'")
        if candidate and candidate not in found:
            found.append(candidate)
    return found


def normalize_url(url: str) -> str:
    """Canonicalize URL for duplicate checking while removing common tracking clutter."""
    try:
        parts = urllib.parse.urlsplit(url.strip())
    except ValueError:
        return url.strip()

    scheme = (parts.scheme or "https").lower()
    hostname = (parts.hostname or "").lower()
    if not hostname:
        return url.strip()

    port = parts.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        netloc = hostname
    elif port:
        netloc = f"{hostname}:{port}"
    else:
        netloc = hostname

    path = parts.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")

    filtered_q = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=False)
        if k.lower() not in TRACKING_QUERY_PARAMS and not k.lower().startswith("utm_")
    ]
    filtered_q.sort()
    query = urllib.parse.urlencode(filtered_q, doseq=True)

    # Preserve fragment only for SPA hash routes like #/article/123
    fragment = parts.fragment if parts.fragment.startswith("/") else ""
    return urllib.parse.urlunsplit((scheme, netloc, path, query, fragment))


def parse_message_directives(
    raw_text: str,
    categories: list[str],
    opsec_markers: list[str],
) -> ParsedDirectives:
    """Extract OPSEC markers (#local, /vault), URLs, category overrides, and hashtags."""
    text = raw_text or ""
    urls = extract_urls(text)

    # Mask URLs temporarily so URL fragments (#section) aren't parsed as hashtags
    masked = text
    for u in urls:
        masked = masked.replace(u, " ")

    is_sensitive = False
    working = text
    for marker in opsec_markers:
        pattern = re.compile(
            r"(?:^|(?<=\s))" + re.escape(marker) + r"(?=\s|$)",
            flags=re.IGNORECASE,
        )
        if pattern.search(masked):
            is_sensitive = True
            working = pattern.sub(" ", working)
            masked = pattern.sub(" ", masked)

    explicit_category = ""
    user_tags: list[str] = []
    for match in HASHTAG_REGEX.finditer(masked):
        tag_norm = normalize_tag(match.group(1))
        if not tag_norm:
            continue
        if tag_norm in categories and not explicit_category:
            explicit_category = tag_norm
        else:
            if tag_norm not in user_tags:
                user_tags.append(tag_norm)

    clean_lines = [line.strip() for line in working.splitlines()]
    clean_text = "\n".join(clean_lines).strip()
    return ParsedDirectives(
        clean_text=clean_text,
        urls=urls,
        is_sensitive=is_sensitive,
        explicit_category=explicit_category,
        user_tags=user_tags,
    )


def is_safe_public_url(url: str) -> bool:
    """Block SSRF / local LAN probing when fetching URL titles."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https"):
        return False
    host = (parts.hostname or "").strip().lower()
    if not host or host == "localhost" or host.endswith((".local", ".lan", ".internal", ".onion")):
        return False

    try:
        infos = socket.getaddrinfo(host, parts.port or 80, proto=socket.IPPROTO_TCP)
    except OSError:
        return False

    for info in infos:
        addr_str = info[4][0]
        try:
            ip = ipaddress.ip_address(addr_str)
        except ValueError:
            return False
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return False
    return True


def default_url_fetcher(
    url: str, max_bytes: int = 65536, timeout_sec: int = 5
) -> tuple[str, str]:
    """Stream at most `max_bytes` (64 KB) to extract <title> & meta description."""
    if not is_safe_public_url(url):
        return "", ""

    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; PiArchiver/0.1; +bookmark)",
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
            "Accept-Encoding": "identity",
            "Range": f"bytes=0-{max_bytes - 1}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if ctype and not any(
                t in ctype for t in ("text/html", "application/xhtml", "text/plain")
            ):
                return "", ""
            chunk = resp.read(max_bytes)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return "", ""

    html_text = chunk.decode("utf-8", errors="replace")
    parser = _HeadMetaParser()
    try:
        parser.feed(html_text)
    except Exception:
        pass
    return parser.title[:280], " ".join(parser.description.split())[:400]


def sanitize_filename(name: str) -> str:
    base = os.path.basename(name.replace("\\", "/")).strip()
    base = re.sub(r"[^\w.\- ()]", "_", base, flags=re.ASCII)
    base = re.sub(r"_{2,}", "_", base).strip(" ._")
    if not base:
        base = "attachment.bin"
    if len(base) > 110:
        stem, dot, ext = base.rpartition(".")
        if dot and len(ext) <= 10:
            base = f"{stem[:96]}.{ext}"
        else:
            base = base[:110]
    return base


def slugify(text: str, max_len: int = 48) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug[:max_len].strip("-") or "entry"


def check_disk_space(
    data_dir: Path,
    incoming_bytes: int,
    warn_free_mb: int,
    min_free_mb: int,
) -> DiskStatus:
    target = data_dir if data_dir.exists() else data_dir.parent
    target.mkdir(parents=True, exist_ok=True)
    usage = shutil.disk_usage(target)
    free_after_mb = (usage.free - max(0, incoming_bytes)) / (1024 * 1024)
    free_now_mb = usage.free / (1024 * 1024)
    total_mb = usage.total / (1024 * 1024)
    used_pct = ((usage.total - usage.free) / usage.total * 100.0) if usage.total else 0.0

    if free_after_mb < min_free_mb:
        return DiskStatus(
            free_mb=free_now_mb,
            total_mb=total_mb,
            used_pct=used_pct,
            warning=(
                f"SD card protection triggered: only {free_now_mb:.1f} MiB free "
                f"(minimum {min_free_mb} MiB required)."
            ),
            allowed=False,
        )
    warning = ""
    if free_after_mb < warn_free_mb:
        warning = (
            f"Low SD storage warning: {free_now_mb:.1f} MiB remaining "
            f"(threshold: {warn_free_mb} MiB)."
        )
    return DiskStatus(
        free_mb=free_now_mb,
        total_mb=total_mb,
        used_pct=used_pct,
        warning=warning,
        allowed=True,
    )


def render_markdown(item: dict[str, Any]) -> str:
    """Render deterministic YAML-compatible Markdown file for human reading & SSH editing."""
    tags = item.get("tags") or []
    frontmatter_lines = [
        "---",
        f"uuid: {json.dumps(item['uuid'])}",
        f"type: {json.dumps(item['item_type'])}",
        f"category: {json.dumps(item['category'])}",
        f"title: {json.dumps(item['title'], ensure_ascii=False)}",
        f"summary: {json.dumps(item.get('summary') or '', ensure_ascii=False)}",
        f"url: {json.dumps(item.get('url') or '', ensure_ascii=False)}",
        f"file_name: {json.dumps(item.get('file_name') or '', ensure_ascii=False)}",
        f"file_rel_path: {json.dumps(item.get('file_rel_path') or '', ensure_ascii=False)}",
        f"mime_type: {json.dumps(item.get('mime_type') or '')}",
        f"file_size: {int(item.get('file_size') or 0)}",
        f"sha256: {json.dumps(item.get('sha256') or '')}",
        f"tags: {json.dumps(tags, ensure_ascii=False)}",
        f"sensitive: {'true' if item.get('is_sensitive') else 'false'}",
        f"ai_status: {json.dumps(item.get('ai_status') or 'skipped')}",
        f"source: {json.dumps(item.get('source') or 'web')}",
        f"created_at: {json.dumps(item['created_at'])}",
        f"updated_at: {json.dumps(item['updated_at'])}",
        "---",
        "",
        f"# {item['title']}",
        "",
    ]
    if item.get("summary"):
        frontmatter_lines.extend([f"> {item['summary']}", ""])

    meta_bullets = [f"- **Category:** `{item['category']}`"]
    if item.get("is_sensitive"):
        meta_bullets.append("- **OPSEC:** `LOCAL VAULT (External AI Bypassed)`")
    if item.get("url"):
        meta_bullets.append(f"- **URL:** {item['url']}")
    if item.get("file_rel_path"):
        meta_bullets.append(
            f"- **Attachment:** `{item['file_rel_path']}` ({int(item.get('file_size') or 0)} bytes)"
        )
    if tags:
        formatted_tags = " ".join(f"`#{t}`" for t in tags)
        meta_bullets.append(f"- **Tags:** {formatted_tags}")
    meta_bullets.append(f"- **Archived:** {item['created_at']}")

    frontmatter_lines.extend(meta_bullets)
    frontmatter_lines.extend(["", "## Notes", "", (item.get("note") or "").strip(), ""])
    return "\n".join(frontmatter_lines)


def parse_markdown_text(content: str) -> dict[str, Any] | None:
    """Parse frontmatter + ## Notes section from Markdown text (tolerates UTF-8 BOM & CRLF)."""
    content = content.lstrip("\ufeff").replace("\r\n", "\n")
    if not content.startswith("---\n"):
        return None
    end_idx = content.find("\n---\n", 4)
    if end_idx == -1:
        return None

    fm_block = content[4:end_idx]
    body = content[end_idx + 5 :]
    meta: dict[str, Any] = {}
    for line in fm_block.splitlines():
        if ":" not in line:
            continue
        key, raw_val = line.split(":", 1)
        key = key.strip()
        raw_val = raw_val.strip()
        if not key:
            continue
        try:
            meta[key] = json.loads(raw_val)
        except json.JSONDecodeError:
            if raw_val.lower() in ("true", "false"):
                meta[key] = raw_val.lower() == "true"
            else:
                meta[key] = raw_val.strip("\"'")

    note = ""
    notes_marker = "\n## Notes\n"
    m_idx = body.find(notes_marker)
    if m_idx != -1:
        note = body[m_idx + len(notes_marker) :].strip()
    elif body.startswith("## Notes\n"):
        note = body[len("## Notes\n") :].strip()

    meta["note"] = note
    return meta


def parse_markdown_file(md_path: Path) -> dict[str, Any] | None:
    """Parse frontmatter + ## Notes section back from an on-disk Markdown entry."""
    try:
        content = md_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return parse_markdown_text(content)


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp")
    tmp_path.write_text(text, encoding="utf-8")
    os.replace(tmp_path, path)


def _cleanup_empty_dirs(path: Path, stop_at: Path) -> None:
    cur = path
    stop_resolved = stop_at.resolve()
    while cur.exists():
        try:
            if cur.resolve() == stop_resolved:
                break
            cur.rmdir()  # Only succeeds if directory is completely empty
        except OSError:
            break
        cur = cur.parent


class ArchiveService:
    """Tightly coupled orchestrator uniting clerical scripts, SQLite, and classification."""

    def __init__(
        self,
        config: Config,
        db: ArchiveDB,
        *,
        url_fetcher: Callable[[str, int, int], tuple[str, str]] | None = None,
        gemini_caller: Callable[..., dict[str, Any]] | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.url_fetcher = url_fetcher or default_url_fetcher
        self.gemini_caller = gemini_caller
        self._ensure_directories()

    def _ensure_directories(self) -> None:
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        (self.config.data_dir / ".tmp").mkdir(parents=True, exist_ok=True)
        for cat in self.config.categories:
            (self.config.data_dir / cat).mkdir(parents=True, exist_ok=True)

    def get_disk_status(self, incoming_bytes: int = 0) -> DiskStatus:
        return check_disk_space(
            self.config.data_dir,
            incoming_bytes=incoming_bytes,
            warn_free_mb=self.config.disk_warn_free_mb,
            min_free_mb=self.config.disk_min_free_mb,
        )

    def create_temp_path(self, suffix: str = ".upload") -> Path:
        tmp_dir = self.config.data_dir / ".tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        return tmp_dir / f"tmp-{secrets.token_hex(8)}{suffix}"

    def _month_bucket(self, iso_ts: str) -> tuple[str, str]:
        dt = datetime.strptime(iso_ts, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
        return dt.strftime("%Y-%m"), dt.strftime("%Y%m%d-%H%M%S")

    def _append_duplicate_note(
        self,
        existing: dict[str, Any],
        extra_note: str,
        extra_tags: list[str],
        source: str,
        disk_warning: str,
    ) -> IngestResult:
        now = utc_now_iso()
        merged_tags = normalize_tags([*(existing.get("tags") or []), *extra_tags])
        updated_note = existing.get("note") or ""
        addition = extra_note.strip()
        if addition and addition not in updated_note:
            stamp = f"[Added {now} via {source}]"
            updated_note = (
                f"{updated_note}\n\n---\n{stamp}\n{addition}".strip()
                if updated_note
                else f"{stamp}\n{addition}"
            )

        updated = self.db.update_item(
            int(existing["id"]),
            {
                "note": updated_note,
                "tags": merged_tags,
                "updated_at": now,
            },
        )
        assert updated is not None
        md_abs = self.config.data_dir / updated["md_rel_path"]
        _atomic_write_text(md_abs, render_markdown(updated))
        return IngestResult(item=updated, deduplicated=True, disk_warning=disk_warning)

    def ingest_text_or_url(
        self,
        raw_text: str,
        *,
        source: str = "web",
        force_category: str = "",
        force_tags: list[str] | None = None,
        force_sensitive: bool = False,
        allow_duplicate: bool = False,
    ) -> IngestResult:
        raw_text = (raw_text or "").strip()
        if not raw_text:
            raise ValueError("Cannot archive an empty note.")

        disk = self.get_disk_status(incoming_bytes=len(raw_text.encode("utf-8")) + 4096)
        if not disk.allowed:
            raise OSError(disk.warning)

        directives = parse_message_directives(
            raw_text, self.config.categories, self.config.opsec_markers
        )
        is_sensitive = bool(force_sensitive or directives.is_sensitive)
        explicit_cat = (
            force_category
            if force_category in self.config.categories
            else directives.explicit_category
        )
        user_tags = normalize_tags([*(force_tags or []), *directives.user_tags])

        primary_url = directives.urls[0] if directives.urls else ""
        item_type = "url" if primary_url else "note"
        norm_url = normalize_url(primary_url) if primary_url else None

        # Deduplicate bookmarks by canonical URL unless allow_duplicate is set
        if norm_url and not allow_duplicate:
            existing = self.db.find_by_normalized_url(norm_url)
            if existing is not None:
                note_without_url = directives.clean_text.replace(primary_url, "").strip()
                return self._append_duplicate_note(
                    existing,
                    extra_note=note_without_url,
                    extra_tags=user_tags,
                    source=source,
                    disk_warning=disk.warning,
                )

        fetched_title = ""
        meta_desc = ""
        # OPSEC invariant: NEVER probe external URLs when marked #local / sensitive
        if primary_url and not is_sensitive:
            fetched_title, meta_desc = self.url_fetcher(
                primary_url,
                self.config.url_fetch_max_bytes,
                self.config.url_fetch_timeout_sec,
            )

        note_body = directives.clean_text
        if primary_url:
            title = fetched_title or self._fallback_url_title(primary_url, note_body)
        else:
            first_line = note_body.splitlines()[0].strip() if note_body else "Note"
            title = first_line[:110] if first_line else "Untitled Note"

        cls = classify_item(
            self.config,
            item_type=item_type,
            title=title,
            note=note_body,
            meta_desc=meta_desc,
            url=primary_url,
            is_sensitive=is_sensitive,
            explicit_category=explicit_cat,
            user_tags=user_tags,
            gemini_caller=self.gemini_caller,
        )

        now = utc_now_iso()
        month_dir, ts_prefix = self._month_bucket(now)
        item_uuid = secrets.token_hex(6)
        md_name = f"{ts_prefix}-{slugify(title)}-{item_uuid[:6]}.md"
        md_rel_path = f"{cls.category}/{month_dir}/{md_name}"

        payload: dict[str, Any] = {
            "uuid": item_uuid,
            "item_type": item_type,
            "category": cls.category,
            "title": title,
            "summary": cls.summary,
            "note": note_body,
            "url": primary_url or None,
            "normalized_url": norm_url,
            "file_name": None,
            "file_rel_path": None,
            "md_rel_path": md_rel_path,
            "mime_type": None,
            "file_size": 0,
            "sha256": None,
            "tags": cls.tags,
            "is_sensitive": is_sensitive,
            "ai_status": cls.ai_status,
            "source": source,
            "created_at": now,
            "updated_at": now,
        }
        _atomic_write_text(self.config.data_dir / md_rel_path, render_markdown(payload))
        saved = self.db.insert_item(payload)
        return IngestResult(item=saved, deduplicated=False, disk_warning=disk.warning)

    def ingest_file(
        self,
        temp_file_path: Path,
        *,
        original_filename: str,
        mime_type: str = "",
        caption: str = "",
        source: str = "web",
        sha256_hex: str = "",
        force_category: str = "",
        force_tags: list[str] | None = None,
        force_sensitive: bool = False,
        allow_duplicate: bool = False,
    ) -> IngestResult:
        """Archive an uploaded file as-is using only filename + caption for classification."""
        temp_file_path = Path(temp_file_path)
        if not temp_file_path.is_file():
            raise FileNotFoundError("Uploaded temporary file is missing.")

        try:
            file_size = temp_file_path.stat().st_size
            max_bytes = self.config.max_upload_mb * 1024 * 1024
            if file_size > max_bytes:
                raise ValueError(
                    f"File exceeds {self.config.max_upload_mb} MiB limit "
                    f"({file_size / (1024 * 1024):.1f} MiB)."
                )

            disk = self.get_disk_status(incoming_bytes=file_size + 8192)
            if not disk.allowed:
                raise OSError(disk.warning)

            if not sha256_hex:
                sha256_hex = self._compute_sha256(temp_file_path)

            safe_name = sanitize_filename(original_filename)
            guessed_mime, _ = mimetypes.guess_type(safe_name)
            final_mime = (mime_type or guessed_mime or "application/octet-stream").split(";")[0].strip()

            directives = parse_message_directives(
                caption, self.config.categories, self.config.opsec_markers
            )
            is_sensitive = bool(force_sensitive or directives.is_sensitive)
            explicit_cat = (
                force_category
                if force_category in self.config.categories
                else directives.explicit_category
            )
            user_tags = normalize_tags([*(force_tags or []), *directives.user_tags])

            # SHA-256 deduplication prevents wasting precious 8 GiB SD card blocks
            if not allow_duplicate:
                existing = self.db.find_by_sha256(sha256_hex)
                if existing is not None:
                    temp_file_path.unlink(missing_ok=True)
                    return self._append_duplicate_note(
                        existing,
                        extra_note=directives.clean_text or f"Re-uploaded as {safe_name}",
                        extra_tags=user_tags,
                        source=source,
                        disk_warning=disk.warning,
                    )

            first_caption_line = (
                directives.clean_text.splitlines()[0].strip()
                if directives.clean_text
                else ""
            )
            title = (first_caption_line[:110] if first_caption_line else safe_name)
            primary_url = directives.urls[0] if directives.urls else ""

            cls = classify_item(
                self.config,
                item_type="file",
                title=title,
                note=directives.clean_text,
                url=primary_url,
                file_name=safe_name,
                mime_type=final_mime,
                is_sensitive=is_sensitive,
                explicit_category=explicit_cat,
                user_tags=user_tags,
                gemini_caller=self.gemini_caller,
            )

            now = utc_now_iso()
            month_dir, ts_prefix = self._month_bucket(now)
            item_uuid = secrets.token_hex(6)

            files_dir_rel = Path(cls.category) / month_dir / "files"
            files_dir_abs = self.config.data_dir / files_dir_rel
            files_dir_abs.mkdir(parents=True, exist_ok=True)

            stored_file_name = f"{ts_prefix}-{item_uuid[:6]}-{safe_name}"
            file_rel_path = f"{cls.category}/{month_dir}/files/{stored_file_name}"
            os.replace(temp_file_path, self.config.data_dir / file_rel_path)

            md_name = f"{ts_prefix}-{slugify(title)}-{item_uuid[:6]}.md"
            md_rel_path = f"{cls.category}/{month_dir}/{md_name}"

            payload: dict[str, Any] = {
                "uuid": item_uuid,
                "item_type": "file",
                "category": cls.category,
                "title": title,
                "summary": cls.summary,
                "note": directives.clean_text,
                "url": primary_url or None,
                "normalized_url": normalize_url(primary_url) if primary_url else None,
                "file_name": safe_name,
                "file_rel_path": file_rel_path,
                "md_rel_path": md_rel_path,
                "mime_type": final_mime,
                "file_size": file_size,
                "sha256": sha256_hex,
                "tags": cls.tags,
                "is_sensitive": is_sensitive,
                "ai_status": cls.ai_status,
                "source": source,
                "created_at": now,
                "updated_at": now,
            }
            _atomic_write_text(self.config.data_dir / md_rel_path, render_markdown(payload))
            saved = self.db.insert_item(payload)
            return IngestResult(item=saved, deduplicated=False, disk_warning=disk.warning)
        finally:
            if temp_file_path.exists():
                temp_file_path.unlink(missing_ok=True)

    def update_item(
        self,
        item_id: int,
        *,
        category: str | None = None,
        title: str | None = None,
        summary: str | None = None,
        note: str | None = None,
        tags: list[str] | None = None,
        is_sensitive: bool | None = None,
    ) -> dict[str, Any] | None:
        """Update item metadata and physically move on-disk files if category changes."""
        with self.db.lock:
            existing = self.db.get_item(item_id)
            if existing is None:
                return None

            new_cat = existing["category"]
            if category is not None:
                if category not in self.config.categories:
                    raise ValueError(f"Unknown category: {category}")
                new_cat = category

            new_title = (title.strip()[:200] if title and title.strip() else existing["title"])
            new_summary = (
                summary.strip()[:300] if summary is not None else existing["summary"]
            )
            new_note = note.strip() if note is not None else existing["note"]
            new_tags = normalize_tags(tags) if tags is not None else existing["tags"]
            new_sensitive = (
                bool(is_sensitive)
                if is_sensitive is not None
                else bool(existing["is_sensitive"])
            )

            old_md_rel = existing["md_rel_path"]
            old_file_rel = existing.get("file_rel_path")
            new_md_rel = old_md_rel
            new_file_rel = old_file_rel

            if new_cat != existing["category"]:
                month_dir, _ = self._month_bucket(existing["created_at"])
                old_md_abs = self.config.data_dir / old_md_rel
                new_md_rel = f"{new_cat}/{month_dir}/{Path(old_md_rel).name}"
                new_md_abs = self.config.data_dir / new_md_rel
                new_md_abs.parent.mkdir(parents=True, exist_ok=True)
                if old_md_abs.is_file():
                    os.replace(old_md_abs, new_md_abs)
                    _cleanup_empty_dirs(old_md_abs.parent, self.config.data_dir / existing["category"])

                if old_file_rel:
                    old_file_abs = self.config.data_dir / old_file_rel
                    new_file_rel = f"{new_cat}/{month_dir}/files/{Path(old_file_rel).name}"
                    new_file_abs = self.config.data_dir / new_file_rel
                    new_file_abs.parent.mkdir(parents=True, exist_ok=True)
                    if old_file_abs.is_file():
                        os.replace(old_file_abs, new_file_abs)
                        _cleanup_empty_dirs(
                            old_file_abs.parent,
                            self.config.data_dir / existing["category"],
                        )

            now = utc_now_iso()
            ai_status = "local_opsec" if new_sensitive else (
                "manual" if category is not None else existing["ai_status"]
            )
            updated = self.db.update_item(
                item_id,
                {
                    "category": new_cat,
                    "title": new_title,
                    "summary": new_summary,
                    "note": new_note,
                    "tags": new_tags,
                    "is_sensitive": new_sensitive,
                    "md_rel_path": new_md_rel,
                    "file_rel_path": new_file_rel,
                    "ai_status": ai_status,
                    "updated_at": now,
                },
            )
            assert updated is not None
            _atomic_write_text(self.config.data_dir / new_md_rel, render_markdown(updated))
            return updated

    def reclassify_item(self, item_id: int) -> dict[str, Any] | None:
        """Re-run Gemini classification on a non-sensitive item."""
        existing = self.db.get_item(item_id)
        if existing is None:
            return None
        if existing["is_sensitive"]:
            raise PermissionError(
                "OPSEC block: Sensitive (#local) items cannot be sent to Gemini. "
                "Unmark Sensitive first if you intentionally want AI classification."
            )

        meta_desc = ""
        if existing.get("url"):
            _, meta_desc = self.url_fetcher(
                existing["url"],
                self.config.url_fetch_max_bytes,
                self.config.url_fetch_timeout_sec,
            )

        cls = classify_item(
            self.config,
            item_type=existing["item_type"],
            title=existing["title"],
            note=existing.get("note") or "",
            meta_desc=meta_desc,
            url=existing.get("url") or "",
            file_name=existing.get("file_name") or "",
            mime_type=existing.get("mime_type") or "",
            is_sensitive=False,
            user_tags=existing.get("tags") or [],
            gemini_caller=self.gemini_caller,
        )
        moved = self.update_item(
            item_id,
            category=cls.category,
            summary=cls.summary,
            tags=cls.tags,
        )
        if moved is not None:
            moved = self.db.update_item(item_id, {"ai_status": cls.ai_status})
            if moved is not None:
                _atomic_write_text(
                    self.config.data_dir / moved["md_rel_path"],
                    render_markdown(moved),
                )
        return moved

    def delete_item(self, item_id: int) -> bool:
        with self.db.lock:
            removed = self.db.delete_item(item_id)
            if removed is None:
                return False

            md_abs = self.config.data_dir / removed["md_rel_path"]
            md_abs.unlink(missing_ok=True)
            _cleanup_empty_dirs(md_abs.parent, self.config.data_dir / removed["category"])

            if removed.get("file_rel_path"):
                file_abs = self.config.data_dir / removed["file_rel_path"]
                file_abs.unlink(missing_ok=True)
                _cleanup_empty_dirs(
                    file_abs.parent, self.config.data_dir / removed["category"]
                )
            return True

    def reindex_from_disk(self) -> dict[str, int]:
        """Reconcile human-edited or SSH-moved Markdown files on disk with SQLite."""
        added = 0
        updated = 0
        removed = 0
        seen_uuids: set[str] = set()

        with self.db.lock:
            for cat in self.config.categories:
                cat_dir = self.config.data_dir / cat
                if not cat_dir.is_dir():
                    continue
                for md_path in sorted(cat_dir.rglob("*.md")):
                    if md_path.name.startswith("."):
                        continue
                    parsed = parse_markdown_file(md_path)
                    if not parsed or not parsed.get("uuid"):
                        continue

                    item_uuid = str(parsed["uuid"])
                    seen_uuids.add(item_uuid)
                    md_rel = md_path.relative_to(self.config.data_dir).as_posix()

                    file_rel = str(parsed.get("file_rel_path") or "") or None
                    if file_rel and not (self.config.data_dir / file_rel).is_file():
                        # Check if file moved alongside the markdown into ./files/
                        candidate = md_path.parent / "files" / Path(file_rel).name
                        if candidate.is_file():
                            file_rel = candidate.relative_to(self.config.data_dir).as_posix()

                    url = str(parsed.get("url") or "") or None
                    tags_raw = parsed.get("tags")
                    tags = (
                        normalize_tags([str(t) for t in tags_raw])
                        if isinstance(tags_raw, list)
                        else []
                    )

                    existing = self.db.get_by_uuid(item_uuid)
                    if existing is None:
                        self.db.insert_item(
                            {
                                "uuid": item_uuid,
                                "item_type": str(parsed.get("type") or "note"),
                                "category": cat,
                                "title": str(parsed.get("title") or md_path.stem),
                                "summary": str(parsed.get("summary") or ""),
                                "note": str(parsed.get("note") or ""),
                                "url": url,
                                "normalized_url": normalize_url(url) if url else None,
                                "file_name": str(parsed.get("file_name") or "") or None,
                                "file_rel_path": file_rel,
                                "md_rel_path": md_rel,
                                "mime_type": str(parsed.get("mime_type") or "") or None,
                                "file_size": int(parsed.get("file_size") or 0),
                                "sha256": str(parsed.get("sha256") or "") or None,
                                "tags": tags,
                                "is_sensitive": bool(parsed.get("sensitive")),
                                "ai_status": str(parsed.get("ai_status") or "manual"),
                                "source": str(parsed.get("source") or "disk_reindex"),
                                "created_at": str(parsed.get("created_at") or utc_now_iso()),
                                "updated_at": str(parsed.get("updated_at") or utc_now_iso()),
                            }
                        )
                        added += 1
                    else:
                        self.db.update_item(
                            int(existing["id"]),
                            {
                                "category": cat,
                                "title": str(parsed.get("title") or existing["title"]),
                                "summary": str(parsed.get("summary") or ""),
                                "note": str(parsed.get("note") or ""),
                                "url": url,
                                "normalized_url": normalize_url(url) if url else None,
                                "file_rel_path": file_rel,
                                "md_rel_path": md_rel,
                                "tags": tags,
                                "is_sensitive": bool(parsed.get("sensitive")),
                                "updated_at": utc_now_iso(),
                            },
                        )
                        updated += 1

            for row in self.db.list_all_uuids_and_paths():
                md_exists = (self.config.data_dir / row["md_rel_path"]).is_file()
                if row["uuid"] not in seen_uuids and not md_exists:
                    self.db.delete_item(int(row["id"]))
                    removed += 1

        return {"added": added, "updated": updated, "removed": removed}

    def export_archive(
        self,
        dest_zip_path: Path | None = None,
        *,
        query: str = "",
        category: str = "",
        tag: str = "",
        item_type: str = "",
        sensitive: bool | None = None,
        ai_status: str = "",
        include_sensitive: bool = True,
    ) -> dict[str, Any]:
        """Stream matching items, Markdown files, and attachments into a portable .zip bundle."""
        from archiver.bundle import export_archive_bundle

        return export_archive_bundle(
            self,
            dest_zip_path=dest_zip_path,
            query=query,
            category=category,
            tag=tag,
            item_type=item_type,
            sensitive=sensitive,
            ai_status=ai_status,
            include_sensitive=include_sensitive,
        )

    def import_archive(
        self,
        archive_path: Path,
        *,
        conflict_mode: str = "skip",
    ) -> dict[str, Any]:
        """Import a .zip bundle (or .json manifest) strictly locally with 64 KiB streaming."""
        from archiver.bundle import import_archive_bundle

        return import_archive_bundle(
            self,
            archive_path=archive_path,
            conflict_mode=conflict_mode,
        )

    @staticmethod
    def _fallback_url_title(url: str, note_body: str) -> str:
        note_clean = note_body.replace(url, "").strip()
        if note_clean:
            first_line = note_clean.splitlines()[0].strip()
            if first_line:
                return first_line[:110]
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or "link"
        tail = parts.path.strip("/").split("/")[-1] if parts.path.strip("/") else ""
        return f"{host} / {tail}"[:110] if tail else host

    @staticmethod
    def _compute_sha256(file_path: Path) -> str:
        digest = hashlib.sha256()
        with file_path.open("rb") as fh:
            while chunk := fh.read(65536):
                digest.update(chunk)
        return digest.hexdigest()
