# Architecture Guide

This document explains how **Pi Archiver** operates under the hardware constraints of a **Raspberry Pi 2 Model B** (900 MHz 32-bit ARMv7 Cortex-A7, 1 GB shared RAM, 8 GiB microSD card) while preserving local privacy and plain-file portability.

---

## 1. High-Level System Topology

The Pi sits strictly inside the home LAN with **zero port forwarding** or public exposure.

```mermaid
flowchart LR
    subgraph Field["Outside / Field"]
        TGUser["User (Telegram App)"]
        TGCloud["Telegram Bot API"]
        TGUser <--> TGCloud
    end

    subgraph ExternalAI["External Cloud (Optional)"]
        Gemini["Google AI Studio REST API\n(JSON category/tags/summary only)"]
        PublicWeb["Target News URL\n(First 64 KiB GET only)"]
    end

    subgraph HomeLAN["Home LAN (Behind NAT — No Inbound WAN Ports)"]
        Browser["Laptop / Phone Browser\n(HTTP Basic Auth)"]

        subgraph RPi2["Raspberry Pi 2 (~25-30 MiB RSS RAM)"]
            WebSrv["web.py\nBasic-Auth HTTP Server + Static UI"]
            Poller["telegram_bot.py\nOutbound Long-Poller Thread"]
            Svc["clerical.py\nArchiveService + Disk Guard"]
            Gate["classifier.py\nOPSEC Gate + Local Rules + Gemini Client"]
            DB[("index.db\nSQLite WAL + FTS5")]
            FS[/"DATA_DIR/<category>/<YYYY-MM>/\n*.md + files/*"/]
        end

        Browser <-->|"LAN HTTP :8080"| WebSrv
        WebSrv --> Svc
        Poller <-->|"Outbound HTTPS getUpdates"| TGCloud
        Poller --> Svc
        Svc --> Gate
        Svc <--> DB
        Svc <--> FS
    end

    Gate -->|"Skipped if #local / /vault"| Gemini
    Svc -->|"Skipped if #local / /vault"| PublicWeb
```

---

## 2. Process, Threading, and Memory Budget

On 1 GB RAM (and an 8 GiB SD card where OS takes ~2.3 GiB), running Docker, Redis, Postgres, headless Chromium, or heavy Python async/ORM stacks wastes hundreds of megabytes of RAM and disk.

Pi Archiver runs as **one Python 3.11+ process using zero third-party packages**:

1. **Main Server (`archiver/web.py`):** Serves static HTML/CSS/JS assets, JSON API queries, and 64 KiB chunked file uploads/downloads on LAN.
2. **Background Poller (`archiver/telegram_bot.py`):** A single daemon thread maintaining one outbound HTTPS `getUpdates` long-poll (`timeout=25s`) to Telegram.
3. **Serialized SQLite Coordination (`archiver/db.py`):** A re-entrant `threading.RLock` serializes database transactions across the HTTP handler and Telegram worker, preventing `database is locked` errors while capping SQLite's page cache at **4 MiB** (`PRAGMA cache_size = -4000`).
4. **Streaming File I/O (`64 KiB` constant buffer):** Both LAN Web UI uploads (`POST /api/upload`) and Telegram attachment downloads stream directly to `DATA_DIR/.tmp/` in `65,536`-byte chunks while computing `SHA-256` incrementally. Uploading a 50 MiB PDF consumes **64 KiB of buffer RAM**, never 50+ MiB.

---

## 3. Ingestion & OPSEC Decision Pipeline

```mermaid
sequenceDiagram
    participant U as User (Telegram / Web UI)
    participant S as ArchiveService (clerical.py)
    participant C as Classifier (classifier.py)
    participant G as Gemini REST API
    participant D as Disk Folders + SQLite FTS5

    U->>S: Submit Note / URL / Attachment (+ optional #local or #category)
    S->>S: Disk Space Guard (check min_free_mb & warn_free_mb)
    S->>S: Parse Directives (#local, /vault, #category, #tags, URLs)
    S->>S: Deduplicate (canonical URL or attachment SHA-256)

    alt Marked Sensitive (#local or /vault)
        Note over S,G: ZERO outbound URL probe & ZERO Gemini call
        S->>C: classify_item(is_sensitive=True)
        C-->>S: Deterministic local rules (ai_status = "local_opsec")
    else Normal Research Item
        opt Is URL Bookmark
            S->>S: SSRF check + fetch max 64 KiB for <title> & meta description
        end
        S->>C: Send text metadata ONLY (never binary files)
        C->>G: POST generateContent (responseMimeType: application/json)
        alt Gemini 200 OK
            G-->>C: {category, tags[], summary}
            C-->>S: Validated taxonomy result (ai_status = "classified")
        else Gemini 429 / Offline / Timeout
            C-->>S: Local domain/keyword fallback (ai_status = "fallback")
        end
    end

    S->>D: Atomic temp-write + os.replace() of .md (& raw file)
    S->>D: INSERT into SQLite items + FTS5 trigger update
    S-->>U: Confirmation (category, tags, OPSEC badge, disk warning if low)
```

---

## 4. Dual-Storage On-Disk Layout & Sync Contract

Everything lives inside a single portable `DATA_DIR` so you can browse your archive directly over SSH/SFTP, open it in Obsidian, back it up with `rsync`, or move it to a USB stick by changing one config path:

```text
DATA_DIR/
├── index.db                              # SQLite metadata + FTS5 full-text index
├── .tmp/                                 # Same-filesystem staging for atomic os.replace()
├── articles/
│   └── 2026-12/
│       └── 20261211-053012-saved-story-title-a1b2c3.md
├── documents/
│   └── 2026-12/
│       ├── 20261211-054100-annual-report-9f8e7d.md
│       └── files/
│           └── 20261211-054100-9f8e7d-annual_report.pdf
├── notes/
├── tech/
├── reference/
└── inbox/
```

### Synchronization Guarantees
- **Relative Paths Only:** `items.md_rel_path` and `items.file_rel_path` in SQLite are always stored relative to `DATA_DIR` (e.g. `documents/2026-12/files/...`), never hardcoded absolute paths.
- **Atomic File Writes & Moves:** Markdown files are written to `.<name>.tmp` and swapped via `os.replace()`. When you move an item from `inbox` to `tech` in the Web UI, `ArchiveService.update_item()` physically relocates both the `.md` file and any attachment under `tech/<YYYY-MM>/`, rewrites the frontmatter, prunes empty month directories, and updates SQLite inside the DB lock.
- **SSH Reconciliation (`--reindex`):** Every `.md` file embeds a JSON-encoded YAML frontmatter header containing its `uuid`. Running `python3 main.py --reindex` (or clicking **↻ Sync Disk Folders** in the UI) scans all category folders, imports added/edited `.md` files, updates moved category paths, and cleans orphaned SQLite rows.
- **Portable Archive Bundles (`--export` / `--import` & UI `⇅ Archive`):** Exports stream a `.zip` containing `manifest.json` alongside the exact `<category>/<YYYY-MM>/*.md` and `files/*` layout in `64 KiB` chunks (with optional exclusion of `#local` vault items). Imports accept `.zip` bundles, raw zipped `DATA_DIR` folders, or standalone `.json` manifests strictly locally—verifying attachment `SHA-256` hashes, blocking zip-slip/symlinks, resolving duplicates (`skip` / `overwrite` / `duplicate`), and mapping unconfigured folders to `default_category` (`inbox`) with tags preserved.

---

## 5. Security & OPSEC Controls

| Threat / Risk | Mitigation in Pi Archiver |
| :--- | :--- |
| **Sensitive source notes leaking to cloud AI** | `#local` / `/vault` enforces a hard branch before any network call (`ai_status="local_opsec"`). Manual `Re-run AI` returns `HTTP 403` on sensitive items unless explicitly unmarked. |
| **Canary / tracking URLs deanonymizing home IP** | When `#local` / `/vault` is present, the 64 KiB `<title>` fetcher is completely skipped. Additionally, `Referrer-Policy: no-referrer` prevents browser clicks from leaking LAN URLs. |
| **SSRF against home router / LAN devices** | `is_safe_public_url()` resolves target DNS and blocks loopback, RFC1918 private networks, link-local (`169.254.0.0/16`), `.local`/`.lan`/`.onion`, and non-HTTP schemes. |
| **Unauthorized Telegram access** | `telegram.allowed_user_ids` is checked before any command, download, or DB query runs; unknown user IDs are silently dropped. |
| **Unauthenticated LAN snooping** | Constant-time (`hmac.compare_digest`) HTTP Basic Auth is enforced on **every** HTTP endpoint (HTML, JS/CSS, JSON API, and file downloads). |
| **Malicious attachments (XSS / macro auto-open)** | Attachments are never parsed or rendered by backend libraries. `/files/<id>` serves `Content-Security-Policy: sandbox` and `X-Content-Type-Options: nosniff`, allowing `inline` viewing only for PDFs, PNG/JPEG/GIF/WebP, and plain text while forcing `attachment` downloads for `.doc`/`.docx`, `.html`, `.svg`, archives, and binaries. |
| **8 GiB SD card wear & rootfs exhaustion** | SQLite `WAL` + `synchronous=NORMAL` + `temp_store=MEMORY`; SHA-256 binary deduplication; 64 KiB URL stream cap; pre-write free-space check (`disk_min_free_mb`). |
