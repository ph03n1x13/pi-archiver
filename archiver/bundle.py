"""Streaming archive export (.zip) and import (.zip / .json) for Pi Archiver.

Designed for Raspberry Pi 2 constraints (1 GB RAM, 8 GiB SD card, zero external
dependencies): all binary reads/writes stream in 64 KiB chunks via DATA_DIR/.tmp/,
OPSEC (#local) boundaries are strictly preserved without external API/URL calls,
and on-disk Markdown folders stay atomically synchronized with SQLite FTS5.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import mimetypes
import os
from pathlib import Path
import re
import secrets
from typing import TYPE_CHECKING, Any
import zipfile

from archiver.classifier import normalize_tag, normalize_tags
from archiver.clerical import (
    _atomic_write_text,
    _cleanup_empty_dirs,
    check_disk_space,
    normalize_url,
    parse_markdown_text,
    parse_message_directives,
    render_markdown,
    sanitize_filename,
    slugify,
)
from archiver.config import _normalize_slug
from archiver.db import utc_now_iso

if TYPE_CHECKING:
    from archiver.clerical import ArchiveService

BUNDLE_FORMAT = "pi-archiver-bundle"
BUNDLE_VERSION = 1
STREAM_CHUNK_BYTES = 65536
MAX_ARCHIVE_ENTRIES = 25000
MAX_MANIFEST_BYTES = 16 * 1024 * 1024  # 16 MiB metadata cap
MAX_MARKDOWN_BYTES = 1 * 1024 * 1024  # 1 MiB per .md cap

VALID_CONFLICT_MODES: tuple[str, ...] = ("skip", "overwrite", "duplicate")
VALID_ITEM_TYPES: frozenset[str] = frozenset({"note", "url", "file"})
VALID_AI_STATUSES: frozenset[str] = frozenset(
    {"classified", "fallback", "manual", "skipped", "local_opsec", "imported"}
)

# Skip CPU-expensive DEFLATE re-compression on Cortex-A7 for already-compressed formats
PRECOMPRESSED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pdf",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".mp3",
        ".ogg",
        ".mp4",
        ".m4a",
        ".zip",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".docx",
        ".xlsx",
        ".pptx",
        ".epub",
    }
)

_UUID_SAFE_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{3,35}$")
_WIN_DRIVE_RE = re.compile(r"^[a-zA-Z]:")


def _sanitize_uuid(raw: Any) -> str:
    candidate = str(raw or "").strip().lower()
    if _UUID_SAFE_RE.match(candidate):
        return candidate
    return secrets.token_hex(6)


def _normalize_iso_utc(raw: Any, fallback: str) -> str:
    val = str(raw or "").strip()
    if not val:
        return fallback
    try:
        dt = datetime.strptime(val, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass
    try:
        iso_candidate = val[:-1] + "+00:00" if val.endswith("Z") else val
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return fallback


def _zip_datetime_tuple(iso_ts: str) -> tuple[int, int, int, int, int, int]:
    try:
        dt = datetime.strptime(iso_ts, "%Y-%m-%dT%H:%M:%SZ")
        year = max(1980, min(2107, dt.year))
        return (year, dt.month, dt.day, dt.hour, dt.minute, dt.second)
    except ValueError:
        return (2026, 1, 1, 0, 0, 0)


def _read_bounded_bytes(stream: Any, max_bytes: int, label: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(min(STREAM_CHUNK_BYTES, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes // (1024 * 1024)} MiB safety limit.")
        chunks.append(chunk)
    return b"".join(chunks)


def _validate_and_normalize_zip_entry(info: zipfile.ZipInfo) -> str | None:
    """Validate a ZipInfo against zip-slip, symlinks, and encryption.

    Returns normalized POSIX relative path, or None for directory / harmless OS metadata entries.
    """
    if info.flag_bits & 0x1:
        raise ValueError(
            "Password-encrypted ZIP archives are not supported. Decrypt the archive first."
        )

    unix_mode = (info.external_attr >> 16) & 0o170000
    if unix_mode == 0o120000:
        raise ValueError(f"Archive contains disallowed symbolic link: {info.filename}")

    raw_name = info.filename
    if "\x00" in raw_name:
        raise ValueError("Archive entry contains null byte.")

    norm = raw_name.replace("\\", "/").strip()
    if not norm or info.is_dir() or norm.endswith("/"):
        return None

    if norm.startswith("/") or _WIN_DRIVE_RE.match(norm):
        raise ValueError(f"Archive contains unsafe absolute path: {raw_name}")

    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"Archive contains unsafe traversal path: {raw_name}")

    if parts[0] == "__MACOSX" or parts[-1] in (".DS_Store", "Thumbs.db"):
        return None

    return "/".join(parts)


def _detect_zip_root_prefix(
    member_map: dict[str, zipfile.ZipInfo],
    known_categories: list[str],
) -> str:
    """Detect optional single-folder wrapper inside a user-rezipped archive."""
    if not member_map or "manifest.json" in member_map:
        return ""

    manifest_candidates = [
        p for p in member_map if p.count("/") == 1 and p.endswith("/manifest.json")
    ]
    if len(manifest_candidates) == 1:
        candidate_prefix = manifest_candidates[0][: -len("manifest.json")]
        if all(p.startswith(candidate_prefix) for p in member_map):
            return candidate_prefix

    top_dirs = {p.split("/", 1)[0] for p in member_map if "/" in p}
    if (
        len(top_dirs) == 1
        and all("/" in p for p in member_map)
    ):
        only_top = next(iter(top_dirs))
        if _normalize_slug(only_top) not in known_categories:
            return f"{only_top}/"

    return ""


def export_archive_bundle(
    service: ArchiveService,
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
    """Stream archive items, Markdown files, and attachments into a portable .zip file."""
    items = service.db.list_items_for_export(
        query=query,
        category=category,
        tag=tag,
        item_type=item_type,
        sensitive=sensitive,
        ai_status=ai_status,
        include_sensitive=include_sensitive,
    )

    data_root = service.config.data_dir.resolve()
    estimated_bytes = (
        sum(max(0, int(it.get("file_size") or 0)) for it in items)
        + len(items) * 4096
        + 32768
    )

    if dest_zip_path is not None:
        final_dest = Path(dest_zip_path).expanduser().resolve()
        if final_dest == (data_root / "index.db").resolve():
            raise ValueError("Refusing to overwrite SQLite index.db with export.")
        if final_dest.is_dir():
            raise ValueError(f"Export destination is a directory: {final_dest}")
        final_dest.parent.mkdir(parents=True, exist_ok=True)
        disk = check_disk_space(
            final_dest.parent,
            incoming_bytes=estimated_bytes,
            warn_free_mb=service.config.disk_warn_free_mb,
            min_free_mb=service.config.disk_min_free_mb,
        )
        if not disk.allowed:
            raise OSError(disk.warning)
        tmp_zip = final_dest.parent / f".{final_dest.name}.{secrets.token_hex(4)}.tmp"
    else:
        disk = service.get_disk_status(incoming_bytes=estimated_bytes)
        if not disk.allowed:
            raise OSError(disk.warning)
        final_dest = None
        tmp_zip = service.create_temp_path(".zip")

    exported_at = utc_now_iso()
    ts_slug = exported_at.replace("-", "").replace(":", "").replace("T", "-").rstrip("Z")
    cat_part = f"-{_normalize_slug(category)}" if category else ""
    download_name = f"pi-archiver{cat_part}-{ts_slug}.zip"

    used_arcnames: set[str] = {"manifest.json"}
    written_attachments: set[str] = set()
    manifest_items: list[dict[str, Any]] = []
    warnings: list[str] = []
    attachment_count = 0

    try:
        with zipfile.ZipFile(tmp_zip, mode="w", allowZip64=True) as zf:
            for item in items:
                # Hard OPSEC guard: never include #local items when excluded
                if not include_sensitive and item.get("is_sensitive"):
                    continue

                item_copy: dict[str, Any] = {
                    "uuid": item["uuid"],
                    "item_type": item["item_type"],
                    "category": item["category"],
                    "title": item["title"],
                    "summary": item.get("summary") or "",
                    "note": item.get("note") or "",
                    "url": item.get("url"),
                    "file_name": item.get("file_name"),
                    "file_rel_path": item.get("file_rel_path"),
                    "md_rel_path": item["md_rel_path"],
                    "mime_type": item.get("mime_type"),
                    "file_size": int(item.get("file_size") or 0),
                    "sha256": item.get("sha256"),
                    "tags": list(item.get("tags") or []),
                    "is_sensitive": bool(item.get("is_sensitive")),
                    "ai_status": item.get("ai_status") or "skipped",
                    "source": item.get("source") or "web",
                    "created_at": item["created_at"],
                    "updated_at": item["updated_at"],
                }

                # 1. Stream binary attachment if present on disk
                raw_file_rel = item_copy.get("file_rel_path")
                if raw_file_rel:
                    file_arc = Path(str(raw_file_rel)).as_posix().lstrip("/")
                    file_abs = (data_root / file_arc).resolve()
                    if file_abs.is_relative_to(data_root) and file_abs.is_file():
                        actual_size = file_abs.stat().st_size
                        item_copy["file_rel_path"] = file_arc
                        item_copy["file_size"] = actual_size
                        if file_arc not in written_attachments:
                            comp = (
                                zipfile.ZIP_STORED
                                if file_abs.suffix.lower() in PRECOMPRESSED_EXTENSIONS
                                else zipfile.ZIP_DEFLATED
                            )
                            zinfo = zipfile.ZipInfo(
                                filename=file_arc,
                                date_time=_zip_datetime_tuple(item_copy["updated_at"]),
                            )
                            zinfo.compress_type = comp
                            zinfo.external_attr = 0o100644 << 16
                            with file_abs.open("rb") as src, zf.open(zinfo, "w") as dst:
                                while chunk := src.read(STREAM_CHUNK_BYTES):
                                    dst.write(chunk)
                            written_attachments.add(file_arc)
                            used_arcnames.add(file_arc)
                        attachment_count += 1
                    else:
                        warnings.append(
                            f"Missing attachment on disk for '{item_copy['title']}': {raw_file_rel}"
                        )
                        item_copy["attachment_missing"] = True
                        item_copy["file_rel_path"] = None
                        item_copy["file_size"] = 0

                # 2. Render & write deterministic Markdown entry
                md_arc = Path(str(item_copy["md_rel_path"])).as_posix().lstrip("/")
                if not md_arc.endswith(".md") or md_arc in used_arcnames:
                    stem = md_arc[:-3] if md_arc.endswith(".md") else md_arc
                    md_arc = f"{stem}-{item_copy['uuid'][:6]}.md"
                used_arcnames.add(md_arc)
                item_copy["md_rel_path"] = md_arc

                md_bytes = render_markdown(item_copy).encode("utf-8")
                md_info = zipfile.ZipInfo(
                    filename=md_arc,
                    date_time=_zip_datetime_tuple(item_copy["updated_at"]),
                )
                md_info.compress_type = zipfile.ZIP_DEFLATED
                md_info.external_attr = 0o100644 << 16
                zf.writestr(md_info, md_bytes, compresslevel=6)

                manifest_items.append(item_copy)

            active_filters = {
                k: v
                for k, v in {
                    "query": query,
                    "category": category,
                    "tag": tag,
                    "item_type": item_type,
                    "sensitive": sensitive,
                    "ai_status": ai_status,
                }.items()
                if v not in ("", None)
            }
            manifest = {
                "format": BUNDLE_FORMAT,
                "version": BUNDLE_VERSION,
                "exported_at": exported_at,
                "include_sensitive": bool(include_sensitive),
                "filters": active_filters,
                "categories": list(service.config.categories),
                "item_count": len(manifest_items),
                "attachment_count": attachment_count,
                "warnings": warnings,
                "items": manifest_items,
            }
            manifest_info = zipfile.ZipInfo(
                filename="manifest.json",
                date_time=_zip_datetime_tuple(exported_at),
            )
            manifest_info.compress_type = zipfile.ZIP_DEFLATED
            manifest_info.external_attr = 0o100644 << 16
            zf.writestr(
                manifest_info,
                json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8"),
                compresslevel=6,
            )

        if final_dest is not None:
            os.replace(tmp_zip, final_dest)
            out_path = final_dest
        else:
            out_path = tmp_zip

        return {
            "zip_path": out_path,
            "filename": download_name,
            "item_count": len(manifest_items),
            "attachment_count": attachment_count,
            "warnings": warnings,
        }
    except Exception:
        tmp_zip.unlink(missing_ok=True)
        raise


def _parse_json_manifest_bytes(raw_bytes: bytes) -> list[dict[str, Any]]:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            "Invalid archive file: expected a Pi Archiver .zip bundle or .json manifest."
        ) from exc

    if isinstance(parsed, list):
        if not all(isinstance(x, dict) for x in parsed):
            raise ValueError("Invalid JSON archive: all list items must be JSON objects.")
        return parsed

    if not isinstance(parsed, dict):
        raise ValueError("Invalid JSON archive: top-level value must be an object or array.")

    if "version" in parsed:
        try:
            ver = int(parsed["version"])
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid manifest version.") from exc
        if ver > BUNDLE_VERSION:
            raise ValueError(
                f"Archive bundle version {ver} is newer than supported version {BUNDLE_VERSION}."
            )

    items = parsed.get("items")
    if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
        raise ValueError("Invalid archive manifest: missing or malformed 'items' list.")
    return items


def _collect_items_from_markdown_zip(
    zf: zipfile.ZipFile,
    member_map: dict[str, zipfile.ZipInfo],
    prefix: str,
) -> list[dict[str, Any]]:
    """Fallback loader for raw zipped DATA_DIR / Markdown folders without manifest.json."""
    entries: list[dict[str, Any]] = []
    for norm_path in sorted(member_map):
        if not norm_path.startswith(prefix) or not norm_path.lower().endswith(".md"):
            continue
        rel_inside = norm_path[len(prefix) :]
        parts = rel_inside.split("/")
        if any(p.startswith(".") for p in parts):
            continue

        info = member_map[norm_path]
        with zf.open(info, "r") as fp:
            raw_md = _read_bounded_bytes(fp, MAX_MARKDOWN_BYTES, f"Markdown file {rel_inside}")
        parsed = parse_markdown_text(raw_md.decode("utf-8", errors="replace"))
        if not parsed:
            continue

        inferred_cat = parts[0] if len(parts) >= 2 else ""
        file_rel = str(parsed.get("file_rel_path") or "").strip().lstrip("/")
        if file_rel and f"{prefix}{file_rel}" not in member_map:
            # Check sibling ./files/<basename> just like reindex_from_disk()
            md_parent = "/".join(parts[:-1])
            sibling_rel = (
                f"{md_parent}/files/{Path(file_rel).name}"
                if md_parent
                else f"files/{Path(file_rel).name}"
            )
            if f"{prefix}{sibling_rel}" in member_map:
                file_rel = sibling_rel

        entries.append(
            {
                "uuid": parsed.get("uuid") or secrets.token_hex(6),
                "item_type": parsed.get("type") or ("file" if file_rel else "note"),
                "category": parsed.get("category") or inferred_cat or "inbox",
                "title": parsed.get("title") or Path(rel_inside).stem,
                "summary": parsed.get("summary") or "",
                "note": parsed.get("note") or "",
                "url": parsed.get("url") or None,
                "file_name": parsed.get("file_name") or (Path(file_rel).name if file_rel else None),
                "file_rel_path": file_rel or None,
                "mime_type": parsed.get("mime_type") or None,
                "file_size": parsed.get("file_size") or 0,
                "sha256": parsed.get("sha256") or None,
                "tags": parsed.get("tags") if isinstance(parsed.get("tags"), list) else [],
                "is_sensitive": bool(parsed.get("sensitive") or parsed.get("is_sensitive")),
                "ai_status": parsed.get("ai_status") or "imported",
                "source": parsed.get("source") or "archive_import",
                "created_at": parsed.get("created_at") or "",
                "updated_at": parsed.get("updated_at") or "",
            }
        )
    return entries


def _stream_zip_attachment_to_temp(
    service: ArchiveService,
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    max_entry_bytes: int,
) -> tuple[Path, int, str]:
    """Extract one zip entry in 64 KiB chunks to DATA_DIR/.tmp/ while computing SHA-256."""
    tmp_att = service.create_temp_path(".importbin")
    digest = hashlib.sha256()
    total = 0
    try:
        with zf.open(info, "r") as src, tmp_att.open("wb") as dst:
            while chunk := src.read(STREAM_CHUNK_BYTES):
                total += len(chunk)
                if total > max_entry_bytes:
                    raise ValueError(
                        f"Attachment '{info.filename}' exceeds {max_entry_bytes // (1024 * 1024)} MiB limit."
                    )
                # Guard against spoofed zip-bomb headers mid-stream every ~4 MiB
                if total % (4 * 1024 * 1024) < STREAM_CHUNK_BYTES:
                    disk = service.get_disk_status(incoming_bytes=65536)
                    if not disk.allowed:
                        raise OSError(disk.warning)
                digest.update(chunk)
                dst.write(chunk)
        return tmp_att, total, digest.hexdigest()
    except Exception:
        tmp_att.unlink(missing_ok=True)
        raise


def import_archive_bundle(
    service: ArchiveService,
    archive_path: Path,
    *,
    conflict_mode: str = "skip",
) -> dict[str, Any]:
    """Import items & attachments from a .zip bundle or .json manifest strictly locally."""
    if conflict_mode not in VALID_CONFLICT_MODES:
        raise ValueError(
            f"Invalid conflict_mode '{conflict_mode}'. Expected one of: {', '.join(VALID_CONFLICT_MODES)}."
        )

    archive_path = Path(archive_path)
    if not archive_path.is_file() or archive_path.stat().st_size <= 0:
        raise ValueError("Archive file is missing or empty.")

    max_entry_bytes = max(service.config.max_upload_mb, 100) * 1024 * 1024
    warnings: list[str] = []
    remapped_categories: set[str] = set()

    if zipfile.is_zipfile(archive_path):
        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                infos = zf.infolist()
                if len(infos) > MAX_ARCHIVE_ENTRIES:
                    raise ValueError(
                        f"Archive contains too many entries ({len(infos)} > {MAX_ARCHIVE_ENTRIES})."
                    )

                member_map: dict[str, zipfile.ZipInfo] = {}
                declared_uncompressed = 0
                for info in infos:
                    norm_name = _validate_and_normalize_zip_entry(info)
                    if norm_name is None:
                        continue
                    member_map[norm_name] = info
                    declared_uncompressed += max(0, int(info.file_size))

                disk = service.get_disk_status(incoming_bytes=declared_uncompressed + 65536)
                if not disk.allowed:
                    raise OSError(disk.warning)

                prefix = _detect_zip_root_prefix(member_map, service.config.categories)
                manifest_key = f"{prefix}manifest.json"
                if manifest_key in member_map:
                    with zf.open(member_map[manifest_key], "r") as mfp:
                        raw_manifest = _read_bounded_bytes(
                            mfp, MAX_MANIFEST_BYTES, "manifest.json"
                        )
                    raw_items = _parse_json_manifest_bytes(raw_manifest)
                else:
                    raw_items = _collect_items_from_markdown_zip(zf, member_map, prefix)
                    if not raw_items:
                        raise ValueError(
                            "ZIP archive contains neither manifest.json nor valid frontmatter Markdown entries."
                        )

                result = _import_items_loop(
                    service,
                    raw_items,
                    zf=zf,
                    member_map=member_map,
                    zip_prefix=prefix,
                    conflict_mode=conflict_mode,
                    max_entry_bytes=max_entry_bytes,
                    warnings=warnings,
                    remapped_categories=remapped_categories,
                )
        except zipfile.BadZipFile as exc:
            raise ValueError("Corrupted ZIP archive file.") from exc
    else:
        file_size = archive_path.stat().st_size
        if file_size > MAX_MANIFEST_BYTES:
            raise ValueError(
                "Invalid archive file: non-ZIP file exceeds maximum JSON manifest size."
            )
        disk = service.get_disk_status(incoming_bytes=file_size * 2 + 65536)
        if not disk.allowed:
            raise OSError(disk.warning)
        with archive_path.open("rb") as jfp:
            raw_json = _read_bounded_bytes(jfp, MAX_MANIFEST_BYTES, "JSON archive")
        raw_items = _parse_json_manifest_bytes(raw_json)
        result = _import_items_loop(
            service,
            raw_items,
            zf=None,
            member_map={},
            zip_prefix="",
            conflict_mode=conflict_mode,
            max_entry_bytes=max_entry_bytes,
            warnings=warnings,
            remapped_categories=remapped_categories,
        )

    if remapped_categories:
        cats_str = ", ".join(sorted(remapped_categories))
        warnings.insert(
            0,
            f"Mapped unconfigured folder(s) [{cats_str}] to '{service.config.default_category}' (preserved as tags).",
        )
    result["warnings"] = warnings
    return result


def _import_items_loop(
    service: ArchiveService,
    raw_items: list[dict[str, Any]],
    *,
    zf: zipfile.ZipFile | None,
    member_map: dict[str, zipfile.ZipInfo],
    zip_prefix: str,
    conflict_mode: str,
    max_entry_bytes: int,
    warnings: list[str],
    remapped_categories: set[str],
) -> dict[str, Any]:
    added = 0
    updated = 0
    skipped = 0
    now = utc_now_iso()
    data_root = service.config.data_dir.resolve()

    for idx, raw in enumerate(raw_items, start=1):
        disk = service.get_disk_status(incoming_bytes=16384)
        if not disk.allowed:
            raise OSError(disk.warning)

        item_uuid = _sanitize_uuid(raw.get("uuid"))
        raw_title = str(raw.get("title") or "").strip()
        note = str(raw.get("note") or "").strip()
        url_raw = str(raw.get("url") or "").strip()
        url = url_raw or None
        norm_url = normalize_url(url) if url else None

        raw_type = str(raw.get("item_type") or raw.get("type") or "").strip().lower()
        if raw_type not in VALID_ITEM_TYPES:
            raw_type = "file" if raw.get("file_rel_path") else ("url" if url else "note")

        title = (
            raw_title[:200]
            if raw_title
            else (
                sanitize_filename(str(raw.get("file_name") or ""))
                if raw.get("file_name")
                else (url[:110] if url else f"Imported Entry {idx}")
            )
        )
        summary = str(raw.get("summary") or "").strip()[:300]

        raw_tags = raw.get("tags")
        if isinstance(raw_tags, list):
            tag_list = [str(t) for t in raw_tags]
        elif isinstance(raw_tags, str):
            tag_list = [t.strip() for t in raw_tags.split(",") if t.strip()]
        else:
            tag_list = []

        raw_cat_slug = _normalize_slug(str(raw.get("category") or ""))
        if raw_cat_slug in service.config.categories:
            target_cat = raw_cat_slug
        else:
            target_cat = service.config.default_category
            if raw_cat_slug:
                remapped_categories.add(raw_cat_slug)
                extra_tag = normalize_tag(raw_cat_slug)
                if extra_tag:
                    tag_list.append(extra_tag)

        tags = normalize_tags(tag_list)

        # OPSEC invariant: preserve sensitive status strictly locally (zero external calls)
        directives = parse_message_directives(
            note, service.config.categories, service.config.opsec_markers
        )
        is_sensitive = bool(
            raw.get("is_sensitive") or raw.get("sensitive") or directives.is_sensitive
        )
        raw_ai_status = str(raw.get("ai_status") or "imported").strip().lower()
        if is_sensitive:
            ai_status = "local_opsec"
        else:
            ai_status = raw_ai_status if raw_ai_status in VALID_AI_STATUSES else "imported"

        source = str(raw.get("source") or "archive_import").strip()[:48] or "archive_import"
        created_at = _normalize_iso_utc(raw.get("created_at"), now)
        updated_at = _normalize_iso_utc(raw.get("updated_at"), created_at)

        # Locate attachment inside ZIP if referenced
        raw_file_rel = str(raw.get("file_rel_path") or "").strip().replace("\\", "/").lstrip("/")
        zip_att_info: zipfile.ZipInfo | None = None
        if zf is not None and raw_file_rel:
            candidate_key = f"{zip_prefix}{raw_file_rel}"
            zip_att_info = member_map.get(candidate_key)

        expected_sha = str(raw.get("sha256") or "").strip().lower() or None

        # Pre-check fast duplicate skip before extracting large binary stream if possible
        with service.db.lock:
            existing = service.db.get_by_uuid(item_uuid)
            if existing is None and conflict_mode != "duplicate":
                if expected_sha:
                    existing = service.db.find_by_sha256(expected_sha)
                if existing is None and norm_url:
                    existing = service.db.find_by_normalized_url(norm_url)

            if existing is not None and conflict_mode == "skip":
                skipped += 1
                continue

        tmp_att: Path | None = None
        actual_size = 0
        computed_sha: str | None = None
        try:
            if zip_att_info is not None and zf is not None:
                tmp_att, actual_size, computed_sha = _stream_zip_attachment_to_temp(
                    service,
                    zf,
                    zip_att_info,
                    max_entry_bytes=max_entry_bytes,
                )
                if expected_sha and computed_sha != expected_sha:
                    warnings.append(
                        f"Skipped '{title}': attachment SHA-256 integrity mismatch."
                    )
                    skipped += 1
                    continue

            with service.db.lock:
                # Re-resolve existing under lock (including computed_sha if manifest lacked sha256)
                existing = service.db.get_by_uuid(item_uuid)
                if existing is None and conflict_mode != "duplicate":
                    lookup_sha = computed_sha or expected_sha
                    if lookup_sha:
                        existing = service.db.find_by_sha256(lookup_sha)
                    if existing is None and norm_url:
                        existing = service.db.find_by_normalized_url(norm_url)

                if existing is not None and conflict_mode == "skip":
                    skipped += 1
                    continue

                if existing is not None and conflict_mode == "overwrite":
                    keep_uuid = str(existing["uuid"])
                    month_dir, ts_prefix = service._month_bucket(created_at)

                    # Attachment handling for overwrite
                    new_file_name = existing.get("file_name")
                    new_file_rel = existing.get("file_rel_path")
                    new_mime = existing.get("mime_type")
                    new_size = int(existing.get("file_size") or 0)
                    new_sha = existing.get("sha256")
                    final_type = raw_type

                    if tmp_att is not None:
                        safe_name = sanitize_filename(
                            str(raw.get("file_name") or Path(raw_file_rel).name or "attachment.bin")
                        )
                        guessed_mime, _ = mimetypes.guess_type(safe_name)
                        new_mime = (
                            str(raw.get("mime_type") or guessed_mime or "application/octet-stream")
                            .split(";")[0]
                            .strip()
                        )
                        stored_file = f"{ts_prefix}-{keep_uuid[:6]}-{safe_name}"
                        new_file_rel = f"{target_cat}/{month_dir}/files/{stored_file}"
                        dest_file_abs = (data_root / new_file_rel).resolve()
                        dest_file_abs.parent.mkdir(parents=True, exist_ok=True)

                        old_file_rel = existing.get("file_rel_path")
                        os.replace(tmp_att, dest_file_abs)
                        if old_file_rel and old_file_rel != new_file_rel:
                            old_file_abs = data_root / old_file_rel
                            old_file_abs.unlink(missing_ok=True)
                            _cleanup_empty_dirs(
                                old_file_abs.parent,
                                data_root / existing["category"],
                            )
                        new_file_name = safe_name
                        new_size = actual_size
                        new_sha = computed_sha
                        final_type = "file"
                    elif new_file_rel:
                        # Relocate existing on-disk attachment if category changed
                        old_file_abs = data_root / new_file_rel
                        if not old_file_abs.is_file():
                            new_file_rel = None
                            new_file_name = None
                            new_mime = None
                            new_size = 0
                            new_sha = None
                            if final_type == "file":
                                final_type = "url" if url else "note"
                                warnings.append(
                                    f"Attachment missing for '{title}'; saved metadata as {final_type}."
                                )
                        elif target_cat != existing["category"]:
                            relocated_rel = (
                                f"{target_cat}/{month_dir}/files/{Path(new_file_rel).name}"
                            )
                            relocated_abs = data_root / relocated_rel
                            relocated_abs.parent.mkdir(parents=True, exist_ok=True)
                            os.replace(old_file_abs, relocated_abs)
                            _cleanup_empty_dirs(
                                old_file_abs.parent,
                                data_root / existing["category"],
                            )
                            new_file_rel = relocated_rel
                    elif final_type == "file":
                        final_type = "url" if url else "note"
                        warnings.append(
                            f"Attachment missing in archive for '{title}'; imported metadata as {final_type}."
                        )

                    old_md_rel = existing["md_rel_path"]
                    new_md_rel = (
                        f"{target_cat}/{month_dir}/{ts_prefix}-{slugify(title)}-{keep_uuid[:6]}.md"
                    )
                    if old_md_rel != new_md_rel:
                        old_md_abs = data_root / old_md_rel
                        old_md_abs.unlink(missing_ok=True)
                        _cleanup_empty_dirs(
                            old_md_abs.parent,
                            data_root / existing["category"],
                        )

                    saved = service.db.update_item(
                        int(existing["id"]),
                        {
                            "item_type": final_type,
                            "category": target_cat,
                            "title": title,
                            "summary": summary,
                            "note": note,
                            "url": url,
                            "normalized_url": norm_url,
                            "file_name": new_file_name,
                            "file_rel_path": new_file_rel,
                            "md_rel_path": new_md_rel,
                            "mime_type": new_mime,
                            "file_size": new_size,
                            "sha256": new_sha,
                            "tags": tags,
                            "is_sensitive": is_sensitive,
                            "ai_status": ai_status,
                            "source": source,
                            "created_at": created_at,
                            "updated_at": updated_at,
                        },
                    )
                    assert saved is not None
                    _atomic_write_text(data_root / new_md_rel, render_markdown(saved))
                    updated += 1
                    continue

                # Insert new item (either no collision, or conflict_mode == "duplicate")
                while service.db.get_by_uuid(item_uuid) is not None:
                    item_uuid = secrets.token_hex(6)

                month_dir, ts_prefix = service._month_bucket(created_at)
                final_type = raw_type
                file_name_val: str | None = None
                file_rel_val: str | None = None
                mime_val: str | None = None
                size_val = 0
                sha_val: str | None = None

                if tmp_att is not None:
                    safe_name = sanitize_filename(
                        str(raw.get("file_name") or Path(raw_file_rel).name or "attachment.bin")
                    )
                    guessed_mime, _ = mimetypes.guess_type(safe_name)
                    mime_val = (
                        str(raw.get("mime_type") or guessed_mime or "application/octet-stream")
                        .split(";")[0]
                        .strip()
                    )
                    stored_file = f"{ts_prefix}-{item_uuid[:6]}-{safe_name}"
                    file_rel_val = f"{target_cat}/{month_dir}/files/{stored_file}"
                    dest_file_abs = data_root / file_rel_val
                    if dest_file_abs.exists():
                        stored_file = f"{ts_prefix}-{secrets.token_hex(3)}-{safe_name}"
                        file_rel_val = f"{target_cat}/{month_dir}/files/{stored_file}"
                        dest_file_abs = data_root / file_rel_val
                    dest_file_abs.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(tmp_att, dest_file_abs)

                    file_name_val = safe_name
                    size_val = actual_size
                    sha_val = computed_sha
                    final_type = "file"
                elif final_type == "file":
                    final_type = "url" if url else "note"
                    warnings.append(
                        f"Attachment missing in archive for '{title}'; imported metadata as {final_type}."
                    )

                md_name = f"{ts_prefix}-{slugify(title)}-{item_uuid[:6]}.md"
                md_rel_val = f"{target_cat}/{month_dir}/{md_name}"
                if (data_root / md_rel_val).exists():
                    md_name = f"{ts_prefix}-{slugify(title)}-{secrets.token_hex(3)}.md"
                    md_rel_val = f"{target_cat}/{month_dir}/{md_name}"

                payload: dict[str, Any] = {
                    "uuid": item_uuid,
                    "item_type": final_type,
                    "category": target_cat,
                    "title": title,
                    "summary": summary,
                    "note": note,
                    "url": url,
                    "normalized_url": norm_url,
                    "file_name": file_name_val,
                    "file_rel_path": file_rel_val,
                    "md_rel_path": md_rel_val,
                    "mime_type": mime_val,
                    "file_size": size_val,
                    "sha256": sha_val,
                    "tags": tags,
                    "is_sensitive": is_sensitive,
                    "ai_status": ai_status,
                    "source": source,
                    "created_at": created_at,
                    "updated_at": updated_at,
                }
                _atomic_write_text(data_root / md_rel_val, render_markdown(payload))
                service.db.insert_item(payload)
                added += 1
        finally:
            if tmp_att is not None and tmp_att.exists():
                tmp_att.unlink(missing_ok=True)

    return {
        "added": added,
        "updated": updated,
        "skipped": skipped,
    }
