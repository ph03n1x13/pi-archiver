# <img src="archiver/static/logo.svg" alt="Pi Archiver" width="32" align="absmiddle"> Pi Archiver

Turns random notes, links, and file dumps into organised, searchable references you can actually reuse.

Built to put old hardware (like an old Raspberry Pi 2 with an 8 GB SD card) back to work instead of discarding it.

![Pi Archiver workflow](docs/workflow.svg)

## How It Works

- **Capture from anywhere:** Send notes, web links, PDFs, documents, or images to your private Telegram bot.
- **Automatic filing:** Local scripts file everything into plain folders on your Pi. An optional free Gemini API key is used only to pick categories and tags.
- **Private mode:** Include `#local` or `/vault` to keep sensitive items strictly on your device without calling external AI.
- **Browse at home:** Use the password-protected Web UI on your home Wi-Fi to search, edit notes, upload files, or move items between folders.
- **Portable export & import:** Export your full archive or filtered folders (with an option to exclude `#local` vault items) as a `.zip` bundle, and import across Pi Archiver systems via the Web UI (`⇅ Archive`) or CLI (`--export` / `--import`).
- **Themes & fonts:** Switch between `90s`, `Matrix`, `Light`, `Dark`, and `System themes` with readable offline font options.

![Pi Archiver Web UI themes](docs/themes.svg)

## Quick Setup

Requires **Python 3.11+** (pre-installed on Raspberry Pi OS). No third-party packages required.

**Local test:**
```bash
cp config.example.toml config.toml && chmod 600 config.toml
# Set your Web UI password, folder categories, Telegram token, and optional Gemini key in config.toml
python3 main.py
```
Open `http://127.0.0.1:8080`.

**24/7 Raspberry Pi install:**
```bash
git clone https://github.com/ph03n1x13/pi-archiver.git
cd pi-archiver
sudo bash deploy/install_rpi.sh
sudo nano /etc/pi-archiver/config.toml
sudo systemctl start pi-archiver
```
Open `http://raspberrypi.local:8080` on your home network.

## Telegram Commands

| Input | Result |
| :--- | :--- |
| Any note, link, or file | Filed and indexed into your configured folders. |
| `#local` or `/vault <note>` | Saved locally only; skips external AI. |
| `#<folder>` | Filed directly into that specific folder. |
| `/search <words>` | Searches your archive from Telegram. |
| `/recent` or `/status` | Lists recent entries or checks remaining storage. |

## More Details

- Technical design, storage layout, and tests: [ARCHITECTURE.md](ARCHITECTURE.md)
- Licence: [MIT](LICENSE)
