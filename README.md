# Pi Sec Archiver

Pi Sec Archiver is a 24/7 home research vault for cybersecurity, privacy, and investigative journalists, built to run on a **Raspberry Pi 2 (1 GB RAM, 8 GiB SD card)** with zero inbound internet exposure. Dump notes, breach links, PDFs, Word docs, and screenshots from anywhere via a private Telegram bot; local scripts file and index everything in plain Markdown + SQLite FTS5, Gemini handles only category/tag routing, and a LAN Web Desk lets you search and reorganise by hand.

---

## Why Pi Sec Archiver

Investigative links, leaked PDFs, and field notes quickly scatter across chats and tabs — while cloud note apps expose sensitive tips and heavy self-hosted stacks choke a 1 GB Pi:

- **Home-hosted, zero open ports:** Outbound Telegram long-polling captures items from the field; at home, you browse over Wi-Fi behind HTTP Basic Auth.
- **OPSEC vault (`#local` / `/vault`):** Bypasses Gemini and outbound URL title-fetching completely (`0` external requests — protects sensitive notes and blocks canary URLs).
- **Local clerical scripts, narrow AI:** URL cleaning, `64 KiB` `<title>` reads, `SHA-256` file deduplication, Markdown filing, and FTS5 indexing run locally. Gemini receives only short text metadata (never binary files) and falls back to local rules offline or on HTTP `429`.
- **Zero-dependency footprint:** 100% Python 3.11+ stdlib (`~25 MiB` RAM) + offline Vanilla HTML/CSS/JS — no `pip` packages, no Node build step, and built-in SD free-space guards.

---

## Quickstart

Requires **Python 3.11+** (ships on Raspberry Pi OS Bookworm / Trixie). No package installation needed.

### Local / Laptop

```bash
cp config.example.toml config.toml && chmod 600 config.toml
# Set web.password (plus optional telegram & gemini keys) in config.toml
python3 main.py
```

Open `http://127.0.0.1:8080` and sign in with your Basic Auth credentials.

### Raspberry Pi 2 (24/7 Service)

```bash
git clone https://github.com/ph03n1x13/pi-sec-archiver.git
cd pi-sec-archiver
sudo bash deploy/install_rpi.sh
sudo nano /etc/pi-sec-archiver/config.toml
sudo systemctl start pi-sec-archiver
```

Open `http://raspberrypi.local:8080` on your home LAN. *(To move storage to a USB drive later, copy `/var/lib/pi-sec-archiver/data` and update `data_dir` in `config.toml`.)*

---

## Everyday Usage

### Telegram Bot *(whitelisted user IDs only)*

| Send | What happens |
| :--- | :--- |
| **Note or URL** | Fetches `<title>` (max `64 KiB`), routes category + tags + 1-line summary, writes `.md`, indexes in FTS5. |
| **PDF / DOC / PNG** | Saves raw file (`< 20 MiB` bot cap; `SHA-256` deduplicated) and classifies from filename + caption only. |
| **`#local` or `/vault <note>`** | Saves strictly locally (`sensitive: true`) with zero Gemini or outbound URL requests. |
| **`#<category>`** *(e.g. `#malware`)* | Forces filing into that category (`privacy`, `data-rights`, `breaches`, `journalism-safety`, `malware`, `security-tooling`, `inbox`). |
| **`/search <q>` · `/recent` · `/status`** | Full-text search from the field, latest 5 items, or SD card free space & counts. |

### LAN Web Desk (`:8080`)

- Press `/` for instant full-text search; filter by category, tag, type, or **🔒 OPSEC Vault**.
- Use **+ Quick Dump** to add notes/URLs or stream files up to `max_upload_mb` (`50 MiB` default, `64 KiB` RAM buffer).
- Click any item to edit notes/tags or move its category (physically moves both `.md` and attachment on disk).
- After editing `.md` files over SSH, click **↻ Sync Disk Folders** or run `python3 main.py --reindex`.

---

## Configuration & CLI

Copy [`config.example.toml`](config.example.toml) to `config.toml` (gitignored) to set `[storage]`, `[web]` Basic Auth, `[telegram]` token & `allowed_user_ids`, and `[gemini]` API key.

```bash
python3 main.py                        # Start LAN Web Desk + Telegram poller
python3 main.py -c /path/config.toml   # Custom config path
python3 main.py --reindex              # Sync manual on-disk Markdown edits into SQLite
python3 -m unittest discover -s tests -p "test_*.py" -v   # Run offline test suite
```

---

## Project Layout

```text
pi-sec-archiver/
├── main.py                 # Single-process launcher & --reindex CLI
├── config.example.toml     # Template configuration
├── archiver/               # Config, SQLite FTS5, clerical sync, OPSEC/Gemini router, bot & web server
│   └── static/             # Self-contained Vanilla HTML/CSS/JS Web Desk
├── deploy/                 # Raspberry Pi OS Lite installer & hardened systemd service
├── tests/                  # Offline stdlib test suite
├── ARCHITECTURE.md         # Deep-dive system design, diagrams & threat mitigations
└── AGENTS.md               # Hardware & OPSEC guardrails for coding agents
```

## Licence

Released under the [MIT Licence](LICENSE).
