# Notes & Guardrails for Future AI Agents (`AGENTS.md`)

Read this file completely before modifying code, adding dependencies, or proposing architectural changes to **Pi Sec Archiver**.

---

## 1. Hard Target Hardware Constraints

This application runs 24/7 on a **Raspberry Pi 2 Model B**:
- **CPU:** 900 MHz quad-core ARM Cortex-A7 (`armv7l` 32-bit userland)
- **RAM:** 1 GB total (shared with OS & GPU)
- **Storage:** 8 GiB microSD card (~4–5 GiB usable after Raspberry Pi OS Lite; flash wear-sensitive)

### Strict Engineering Rules for This Hardware
1. **Keep Zero External Python / Node Dependencies:**
   - Do **not** introduce `pip` dependencies with compiled C/Rust extensions (`pydantic`, `cryptography`, `lxml`, `Pillow`, `pymupdf`, `numpy`, `grpcio`, `google-generativeai`) — wheel builds on 32-bit `armv7l` frequently fail or OOM `gcc`/`rustc`, and virtualenvs eat precious SD card space.
   - Do **not** add a Node.js / Vite / React build pipeline or external CDN `<script>`/`<link>` tags in `archiver/static/`. The Web UI must remain 100% offline/LAN self-contained Vanilla HTML/CSS/JS.
   - Maintain compatibility with **Python 3.11 through 3.13+** (note: stdlib `cgi` was removed in Python 3.13 — never import `cgi`).
2. **Never Buffer Whole Files in RAM:**
   - All file uploads, downloads, and SHA-256 hashing must stream in fixed chunks (`65536` bytes) to/from `DATA_DIR/.tmp/`.
   - Never add headless browsers (Playwright/Selenium/Chromium) or heavy local OCR (Tesseract) unless the user explicitly upgrades hardware and asks for it.
   - Keep outbound URL bookmark reads bounded by `config.url_fetch_max_bytes` (`64 KiB`) and `config.url_fetch_timeout_sec` (`5s`).
3. **Minimize SD Card Writes:**
   - Preserve SQLite `WAL`, `synchronous=NORMAL`, `temp_store=MEMORY`, and `cache_size=-4000` in `archiver/db.py`.
   - Never add tight polling loops that write state/heartbeat files to disk when idle. Telegram `update_id` offset in `kv_state` is written **only** when an update actually arrives.

---

## 2. Non-Negotiable OPSEC & Security Invariants

The user is an investigative/cybersecurity journalist covering privacy, data rights, breaches, and malware. **Never weaken these invariants:**

1. **The `#local` / `/vault` (`is_sensitive == True`) Isolation Boundary:**
   - When `is_sensitive` is `True`, the system must **NEVER** call Gemini (`classify_with_gemini` / `gemini_caller`) and must **NEVER** make outbound HTTP requests to shared URLs (`url_fetcher`), preventing canary URL leaks from the user's home IP.
   - `ArchiveService.reclassify_item()` must continue raising `PermissionError` (mapped to HTTP `403`) whenever `item["is_sensitive"]` is `True`.
   - Raw binary attachments (`PDF`, `DOC/DOCX`, `PNG`, etc.) are stored as-is and classified strictly from `{filename, mime_type, caption}` — never upload attachment bytes to third-party APIs unless explicitly redesigned by the user.
2. **LAN Web UI Hardening:**
   - Every route in `archiver/web.py` must check `_check_basic_auth()` using `hmac.compare_digest`.
   - Preserve `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and the `sandbox` Content-Security-Policy on `/files/<id>`.
   - Only `SAFE_INLINE_MIMES` may use `Content-Disposition: inline`; all other MIME types (especially `.docx`, `.html`, `.svg`, `.zip`, executables) must force `Content-Disposition: attachment`.
3. **SSRF & Path Traversal Protection:**
   - Keep `is_safe_public_url()` active before any outbound URL fetch so LAN/loopback/RFC1918 addresses cannot be probed.
   - Always sanitize uploaded filenames with `sanitize_filename()` and verify resolved `/files/<id>` paths remain strictly inside `config.data_dir.resolve()`.
4. **Telegram Whitelist:**
   - `TelegramBotWorker.handle_update()` must reject any `from.id` not explicitly listed in `config.telegram_allowed_user_ids` before running commands or calling `getFile`.

---

## 3. Dual-Storage Sync Contract (Disk Folders <-> SQLite FTS5)

SQLite (`index.db`) and the Markdown folder tree (`DATA_DIR/<category>/<YYYY-MM>/`) are dual representations of the same archive:
- Every create, edit, category move, deduplication note-append, or delete in `ArchiveService` **must** update both SQLite and the on-disk `.md` (and attachment path, if moved) atomically under `self.db.lock`.
- Database file paths (`md_rel_path`, `file_rel_path`) must remain **relative to `DATA_DIR`** so migrating `DATA_DIR` to an external USB drive requires zero database migrations.
- Frontmatter keys in `render_markdown()` and `parse_markdown_file()` must stay backward-compatible so `python3 main.py --reindex` remains lossless.

---

## 4. Verification Checklist Before Committing

Always run the stdlib test suite and CLI sanity check from the repo root:

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 main.py --help
```

Never commit `config.toml`, `data/`, `.env`, or real API tokens/user IDs.
