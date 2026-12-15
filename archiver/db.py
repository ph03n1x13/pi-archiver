"""SQLite WAL + FTS5 metadata index designed for low RAM and low SD card wear."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uuid TEXT UNIQUE NOT NULL,
    item_type TEXT NOT NULL CHECK (item_type IN ('note', 'url', 'file')),
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    url TEXT DEFAULT NULL,
    normalized_url TEXT DEFAULT NULL,
    file_name TEXT DEFAULT NULL,
    file_rel_path TEXT DEFAULT NULL,
    md_rel_path TEXT NOT NULL,
    mime_type TEXT DEFAULT NULL,
    file_size INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT DEFAULT NULL,
    tags TEXT NOT NULL DEFAULT '[]',
    is_sensitive INTEGER NOT NULL DEFAULT 0,
    ai_status TEXT NOT NULL DEFAULT 'skipped',
    source TEXT NOT NULL DEFAULT 'web',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_items_category ON items(category);
CREATE INDEX IF NOT EXISTS idx_items_norm_url ON items(normalized_url) WHERE normalized_url IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_items_sha256 ON items(sha256) WHERE sha256 IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_items_sensitive ON items(is_sensitive);
CREATE INDEX IF NOT EXISTS idx_items_created ON items(created_at DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(
    title,
    summary,
    note,
    url,
    file_name,
    tags,
    category,
    content='items',
    content_rowid='id',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS items_ai AFTER INSERT ON items BEGIN
    INSERT INTO items_fts(rowid, title, summary, note, url, file_name, tags, category)
    VALUES (new.id, new.title, new.summary, new.note, COALESCE(new.url, ''), COALESCE(new.file_name, ''), new.tags, new.category);
END;

CREATE TRIGGER IF NOT EXISTS items_ad AFTER DELETE ON items BEGIN
    INSERT INTO items_fts(items_fts, rowid, title, summary, note, url, file_name, tags, category)
    VALUES ('delete', old.id, old.title, old.summary, old.note, COALESCE(old.url, ''), COALESCE(old.file_name, ''), old.tags, old.category);
END;

CREATE TRIGGER IF NOT EXISTS items_au AFTER UPDATE ON items BEGIN
    INSERT INTO items_fts(items_fts, rowid, title, summary, note, url, file_name, tags, category)
    VALUES ('delete', old.id, old.title, old.summary, old.note, COALESCE(old.url, ''), COALESCE(old.file_name, ''), old.tags, old.category);
    INSERT INTO items_fts(rowid, title, summary, note, url, file_name, tags, category)
    VALUES (new.id, new.title, new.summary, new.note, COALESCE(new.url, ''), COALESCE(new.file_name, ''), new.tags, new.category);
END;

CREATE TABLE IF NOT EXISTS kv_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize_fts_query(raw_query: str) -> str:
    """Convert arbitrary user search input into a safe FTS5 prefix query."""
    tokens = re.findall(r"[\w\-./:@]+", raw_query, flags=re.UNICODE)
    safe_parts: list[str] = []
    for tok in tokens[:12]:
        escaped = tok.replace('"', '""')
        safe_parts.append(f'"{escaped}"*')
    return " AND ".join(safe_parts)


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    data = dict(row)
    try:
        data["tags"] = json.loads(data.get("tags") or "[]")
    except json.JSONDecodeError:
        data["tags"] = []
    data["is_sensitive"] = bool(data.get("is_sensitive"))
    return data


class ArchiveDB:
    """Thread-safe SQLite manager tuned for 1 GB RAM and SD card longevity."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=10.0,
        )
        self._conn.row_factory = sqlite3.Row
        self._configure_pragmas()
        self._init_schema()

    def _configure_pragmas(self) -> None:
        with self.lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA temp_store=MEMORY;")
            cur.execute("PRAGMA cache_size=-4000;")  # Cap SQLite page cache at ~4 MiB
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.close()

    def _init_schema(self) -> None:
        with self.lock:
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self.lock:
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.Error:
                pass
            self._conn.close()

    def get_state(self, key: str, default: str = "") -> str:
        with self.lock:
            row = self._conn.execute(
                "SELECT value FROM kv_state WHERE key = ?", (key,)
            ).fetchone()
            return str(row["value"]) if row else default

    def set_state(self, key: str, value: str) -> None:
        with self.lock:
            self._conn.execute(
                "INSERT INTO kv_state(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
            self._conn.commit()

    def insert_item(self, payload: dict[str, Any]) -> dict[str, Any]:
        now = payload.get("created_at") or utc_now_iso()
        updated = payload.get("updated_at") or now
        tags_json = json.dumps(payload.get("tags") or [], ensure_ascii=False)

        with self.lock:
            cur = self._conn.execute(
                """
                INSERT INTO items (
                    uuid, item_type, category, title, summary, note,
                    url, normalized_url, file_name, file_rel_path, md_rel_path,
                    mime_type, file_size, sha256, tags, is_sensitive,
                    ai_status, source, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["uuid"],
                    payload["item_type"],
                    payload["category"],
                    payload["title"],
                    payload.get("summary", ""),
                    payload.get("note", ""),
                    payload.get("url"),
                    payload.get("normalized_url"),
                    payload.get("file_name"),
                    payload.get("file_rel_path"),
                    payload["md_rel_path"],
                    payload.get("mime_type"),
                    int(payload.get("file_size") or 0),
                    payload.get("sha256"),
                    tags_json,
                    1 if payload.get("is_sensitive") else 0,
                    payload.get("ai_status", "skipped"),
                    payload.get("source", "web"),
                    now,
                    updated,
                ),
            )
            self._conn.commit()
            item_id = cur.lastrowid
            return self.get_item(int(item_id))  # type: ignore[return-value]

    def update_item(self, item_id: int, updates: dict[str, Any]) -> dict[str, Any] | None:
        allowed_cols = {
            "item_type",
            "category",
            "title",
            "summary",
            "note",
            "url",
            "normalized_url",
            "file_name",
            "file_rel_path",
            "md_rel_path",
            "mime_type",
            "file_size",
            "sha256",
            "tags",
            "is_sensitive",
            "ai_status",
            "source",
            "created_at",
            "updated_at",
        }
        assignments: list[str] = []
        params: list[Any] = []

        for key, val in updates.items():
            if key not in allowed_cols:
                continue
            if key == "tags":
                val = json.dumps(val or [], ensure_ascii=False)
            elif key == "is_sensitive":
                val = 1 if val else 0
            elif key == "file_size":
                val = int(val or 0)
            assignments.append(f"{key} = ?")
            params.append(val)

        if "updated_at" not in updates:
            assignments.append("updated_at = ?")
            params.append(utc_now_iso())

        if not assignments:
            return self.get_item(item_id)

        params.append(item_id)
        with self.lock:
            self._conn.execute(
                f"UPDATE items SET {', '.join(assignments)} WHERE id = ?",
                params,
            )
            self._conn.commit()
            return self.get_item(item_id)

    def delete_item(self, item_id: int) -> dict[str, Any] | None:
        with self.lock:
            existing = self.get_item(item_id)
            if not existing:
                return None
            self._conn.execute("DELETE FROM items WHERE id = ?", (item_id,))
            self._conn.commit()
            return existing

    def get_item(self, item_id: int) -> dict[str, Any] | None:
        with self.lock:
            row = self._conn.execute(
                "SELECT * FROM items WHERE id = ?", (item_id,)
            ).fetchone()
            return _row_to_dict(row)

    def get_by_uuid(self, item_uuid: str) -> dict[str, Any] | None:
        with self.lock:
            row = self._conn.execute(
                "SELECT * FROM items WHERE uuid = ?", (item_uuid,)
            ).fetchone()
            return _row_to_dict(row)

    def find_by_normalized_url(self, normalized_url: str) -> dict[str, Any] | None:
        if not normalized_url:
            return None
        with self.lock:
            row = self._conn.execute(
                "SELECT * FROM items WHERE normalized_url = ? ORDER BY id DESC LIMIT 1",
                (normalized_url,),
            ).fetchone()
            return _row_to_dict(row)

    def find_by_sha256(self, sha256_hex: str) -> dict[str, Any] | None:
        if not sha256_hex:
            return None
        with self.lock:
            row = self._conn.execute(
                "SELECT * FROM items WHERE sha256 = ? ORDER BY id DESC LIMIT 1",
                (sha256_hex,),
            ).fetchone()
            return _row_to_dict(row)

    def list_all_uuids_and_paths(self) -> list[dict[str, Any]]:
        with self.lock:
            rows = self._conn.execute(
                "SELECT id, uuid, md_rel_path FROM items"
            ).fetchall()
            return [dict(r) for r in rows]

    def _build_filter_sql(
        self,
        *,
        query: str = "",
        category: str = "",
        tag: str = "",
        item_type: str = "",
        sensitive: bool | None = None,
        ai_status: str = "",
        include_sensitive: bool = True,
    ) -> tuple[str, str, list[Any], bool]:
        where_clauses: list[str] = []
        params: list[Any] = []
        join_fts = False

        fts_expr = sanitize_fts_query(query.strip()) if query.strip() else ""
        if fts_expr:
            join_fts = True
            where_clauses.append("items_fts MATCH ?")
            params.append(fts_expr)

        if category:
            where_clauses.append("items.category = ?")
            params.append(category)
        if item_type:
            where_clauses.append("items.item_type = ?")
            params.append(item_type)
        if not include_sensitive:
            # Hard OPSEC filter when exporting non-sensitive archives
            if sensitive is True:
                where_clauses.append("1 = 0")
            else:
                where_clauses.append("items.is_sensitive = 0")
        elif sensitive is not None:
            where_clauses.append("items.is_sensitive = ?")
            params.append(1 if sensitive else 0)
        if ai_status:
            where_clauses.append("items.ai_status = ?")
            params.append(ai_status)
        if tag:
            # Exact JSON string element match without loading JSON extension edge cases
            escaped_tag = tag.strip().lower().replace('"', "")
            where_clauses.append("items.tags LIKE ?")
            params.append(f'%"{escaped_tag}"%')

        from_sql = (
            "FROM items JOIN items_fts ON items.id = items_fts.rowid"
            if join_fts
            else "FROM items"
        )
        where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        return from_sql, where_sql, params, join_fts

    def search_items(
        self,
        query: str = "",
        category: str = "",
        tag: str = "",
        item_type: str = "",
        sensitive: bool | None = None,
        ai_status: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))

        from_sql, where_sql, params, join_fts = self._build_filter_sql(
            query=query,
            category=category,
            tag=tag,
            item_type=item_type,
            sensitive=sensitive,
            ai_status=ai_status,
            include_sensitive=True,
        )
        order_sql = (
            "ORDER BY bm25(items_fts), items.created_at DESC"
            if join_fts
            else "ORDER BY items.created_at DESC, items.id DESC"
        )

        with self.lock:
            count_row = self._conn.execute(
                f"SELECT COUNT(*) AS cnt {from_sql} {where_sql}",
                params,
            ).fetchone()
            total = int(count_row["cnt"]) if count_row else 0

            rows = self._conn.execute(
                f"SELECT items.* {from_sql} {where_sql} {order_sql} LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            return [_row_to_dict(r) for r in rows if r is not None], total

    def list_items_for_export(
        self,
        *,
        query: str = "",
        category: str = "",
        tag: str = "",
        item_type: str = "",
        sensitive: bool | None = None,
        ai_status: str = "",
        include_sensitive: bool = True,
    ) -> list[dict[str, Any]]:
        from_sql, where_sql, params, _ = self._build_filter_sql(
            query=query,
            category=category,
            tag=tag,
            item_type=item_type,
            sensitive=sensitive,
            ai_status=ai_status,
            include_sensitive=include_sensitive,
        )
        with self.lock:
            rows = self._conn.execute(
                f"SELECT items.* {from_sql} {where_sql} ORDER BY items.created_at ASC, items.id ASC",
                params,
            ).fetchall()
            return [d for r in rows if (d := _row_to_dict(r)) is not None]

    def get_stats(self, categories: list[str]) -> dict[str, Any]:
        with self.lock:
            cat_counts = {c: 0 for c in categories}
            for row in self._conn.execute(
                "SELECT category, COUNT(*) AS cnt FROM items GROUP BY category"
            ):
                cat_counts[str(row["category"])] = int(row["cnt"])

            totals = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total_items,
                    COALESCE(SUM(CASE WHEN is_sensitive = 1 THEN 1 ELSE 0 END), 0) AS sensitive_items,
                    COALESCE(SUM(CASE WHEN ai_status = 'fallback' THEN 1 ELSE 0 END), 0) AS fallback_items,
                    COALESCE(SUM(file_size), 0) AS total_attachment_bytes
                FROM items
                """
            ).fetchone()

            tag_counter: dict[str, int] = {}
            for row in self._conn.execute(
                "SELECT tags FROM items ORDER BY id DESC LIMIT 300"
            ):
                try:
                    for t in json.loads(row["tags"] or "[]"):
                        tag_counter[t] = tag_counter.get(t, 0) + 1
                except json.JSONDecodeError:
                    continue
            top_tags = [
                {"tag": k, "count": v}
                for k, v in sorted(
                    tag_counter.items(), key=lambda kv: (-kv[1], kv[0])
                )[:25]
            ]

            return {
                "total_items": int(totals["total_items"]) if totals else 0,
                "sensitive_items": int(totals["sensitive_items"]) if totals else 0,
                "fallback_items": int(totals["fallback_items"]) if totals else 0,
                "total_attachment_bytes": int(totals["total_attachment_bytes"]) if totals else 0,
                "by_category": cat_counts,
                "top_tags": top_tags,
            }
