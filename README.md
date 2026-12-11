# Pi Sec Archiver

**Pi Sec Archiver** is an ultra-lean, 24/7 research assistant and document/link vault built specifically for **cybersecurity, privacy, and investigative journalists** running on resource-constrained hardware like a **Raspberry Pi 2 (1 GB RAM, 8 GiB SD card)**.

It stays safely behind your home router (zero inbound ports exposed to the internet):
- **In the field:** Dump quick notes, breach/malware links, PDFs, Word docs, and PNG screenshots via a **private whitelisted Telegram bot** (outbound long-polling).
- **At your desk:** Search, read, tag, upload large files, and reorganize items via a **HTTP Basic-Auth protected LAN Web UI**.
- **Clerical-first, narrow AI:** Deterministic local scripts handle 95% of the work (URL canonicalization, 64 KiB `<title>` streaming, SHA-256 file deduplication, Markdown generation, folder filing, and SQLite FTS5 indexing). Google AI Studio's free Gemini API is used **strictly** for lightweight JSON category/tag/summary routing—and can be bypassed per-message with `#local` or `/vault`.

---

## Key Features

- **Zero External Python or Node Dependencies:** Built 100% on the Python 3.11+ standard library (`sqlite3` FTS5, `http.server`, `urllib.request`, `tomllib`) + self-contained Vanilla JS/CSS. Uses **~25–30 MiB RAM**, `0 MiB` `.venv` bloat, and avoids 32-bit `armv7l` wheel compilation failures.
- **OPSEC Vault Mode (`#local` / `/vault`):**
  - Adding `#local` (or `/vault`) to any note, link, or file caption marks it `Sensitive`.
  - **Hard bypasses Gemini** (zero tokens sent to Google).
  - **Hard bypasses outbound HTTP `<title>` probing** so sensitive or canary URLs are never fetched from your home IP.
- **Dual Human + Machine Storage:**
  - Every entry is written as a plain, YAML-frontmatter Markdown file under `DATA_DIR/<category>/<YYYY-MM>/` alongside a `files/` folder for raw attachments (`PDF`, `DOC/DOCX`, `PNG`, etc.).
  - Indexed simultaneously in **SQLite FTS5** for instant full-text search across titles, notes, URLs, filenames, and tags.
  - Moving an item's category in the Web UI physically moves both the `.md` file and attachment on disk so folders and database never drift.
- **8 GiB SD Card Longevity & Guards:**
  - Bookmark-only URL archiving (caps outbound HTML header reads at `64 KiB`, never downloads full web page bloat).
  - SHA-256 binary deduplication prevents storing duplicate PDFs/screenshots while appending new notes to the existing record.
  - SQLite `WAL` + `synchronous=NORMAL` + `temp_store=MEMORY` minimizes flash block writes.
  - Free-space guard warns below `500 MiB` free and halts writes below `150 MiB` free to protect Raspberry Pi OS rootfs integrity.
- **Safe Attachment Handling:** Serves untrusted attachments (`.docx`, `.zip`, `.html`, malware reports) with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy: sandbox`.

---

## Default Editorial Categories

Configured in `config.toml` (customize freely):
1. `privacy` — Surveillance, encryption, anonymity, biometric/adtech tracking
2. `data-rights` — GDPR, digital rights, regulatory enforcement, policy
3. `breaches` — Data leaks, incident reports, ransomware disclosures
4. `journalism-safety` — Source protection, newsroom OPSEC, press freedom
5. `malware` — Spyware, threat intel, CVEs, IOCs, exploits
6. `security-tooling` — Hands-on security tools, OSINT, scripts, guides
7. `inbox` — Unsorted fallback

---

## Quick Start (Local / Laptop Test)

Requires **Python 3.11+** (ships by default on Raspberry Pi OS Bookworm & Trixie). No `pip install` needed.

```bash
cp config.example.toml config.toml
# Edit config.toml: set a strong web.password, plus optional Telegram & Gemini keys
chmod 600 config.toml

python3 main.py
```

Open `http://127.0.0.1:8080` and sign in with your configured Basic Auth username and password.

---

## Raspberry Pi 2 (24/7 Home Deployment)

### 1. Recommended RPi 2 OS & SD Card Tuning
Flash **Raspberry Pi OS Lite (32-bit)** to your 8 GiB microSD card (~2.3 GiB used, leaving ~5 GiB free). To maximize SD card lifespan:
1. Add `noatime` to the `/` ext4 mount in `/etc/fstab` (stops writing access timestamps on every file read).
2. Keep system logs in RAM by setting `Storage=volatile` and `RuntimeMaxUse=16M` in `/etc/systemd/journald.conf`, then `sudo systemctl restart systemd-journald`.

### 2. Install as a Hardened `systemd` Service
```bash
git clone https://github.com/ph03n1x13/pi-sec-archiver.git
cd pi-sec-archiver
sudo bash deploy/install_rpi.sh
```

Edit `/etc/pi-sec-archiver/config.toml`:
```bash
sudo nano /etc/pi-sec-archiver/config.toml
```
Fill in:
- `web.username` and a strong `web.password`
- `telegram.bot_token` (from [@BotFather](https://t.me/BotFather))
- `telegram.allowed_user_ids = [YOUR_NUMERIC_TELEGRAM_ID]` (find yours via `@userinfobot` or logs)
- `gemini.api_key` (free key from Google AI Studio; optional—runs on deterministic local rules if omitted)

Start and verify:
```bash
sudo systemctl start pi-sec-archiver
sudo systemctl status pi-sec-archiver
```

Access your Web UI from any laptop/phone on home Wi-Fi at `http://<pi-lan-ip>:8080` (or `http://raspberrypi.local:8080`).

### 3. Moving Archive Storage to a USB Drive Later
When your 8 GiB SD card gets tight, mount a USB flash drive/SSD (e.g. `/mnt/usb-vault`), copy `/var/lib/pi-sec-archiver/data` to `/mnt/usb-vault/data` (`chown -R archiver:archiver`), update **two lines**:
1. `data_dir = "/mnt/usb-vault/data"` in `/etc/pi-sec-archiver/config.toml`
2. Append `/mnt/usb-vault` to `ReadWritePaths=` in `/etc/systemd/system/pi-sec-archiver.service`

All internal paths stored in SQLite are relative to `data_dir`, so everything works immediately after `sudo systemctl daemon-reload && sudo systemctl restart pi-sec-archiver`.

---

## Daily Usage Cheat-Sheet

### Via Telegram Bot
| What you send | What happens |
| :--- | :--- |
| `https://example.com/breach-report Check vendor portal` | Streams first 64 KiB for `<title>`, asks Gemini for category + tags + 1-line summary, writes `.md`, indexes in FTS5. |
| ` Forwarded PDF / DOCX / PNG` + caption | Downloads file (<20 MiB Telegram cap), hashes SHA-256, classifies using **only** filename + caption (file bytes never sent to Gemini). |
| `/vault Source tip on telecom breach #breaches` | **OPSEC mode:** saves locally with `sensitive: true`, skips Gemini & outbound URL probes completely. |
| ` Any note, link, or file with #local` | Same as `/vault` — strict local-only OPSEC handling. |
| `Include #<category> (e.g. #malware)` | Forces filing into `malware` while keeping remaining `#hashtags` as searchable tags. |
| `/search pegasus` | Runs an instant SQLite FTS5 search from Telegram and returns top matches. |
| `/status` / `/recent` | Shows free SD card MiB, item counts per category, and latest 5 entries. |

*(Note: Telegram's Bot API caps bot downloads at **20 MiB**. For larger PDFs up to `max_upload_mb`, upload directly via the LAN Web UI.)*

### Via LAN Web UI
- Press `/` anywhere to jump to the full-text search bar.
- Filter by **All Archive**, **🔒 OPSEC Vault (#local)**, **⚡ Local / Fallback**, category, item type, or tag chip.
- Use **+ Quick Dump** to paste notes/URLs or stream binary file uploads (constant 64 KiB RAM buffer).
- Click any card to edit notes/tags, move categories (physically moves files on disk), preview raw Markdown, open/download attachments, or click **↻ Sync Disk Folders** (`python3 main.py --reindex`) after editing `.md` files over SSH.

---

## Running Tests

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

## Documentation
- [ARCHITECTURE.md](ARCHITECTURE.md) — System design, memory/SD optimizations, dual-storage layout, and security model.
- [AGENTS.md](AGENTS.md) — Hardware constraints and non-negotiable invariants for future AI coding agents.
