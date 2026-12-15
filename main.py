#!/usr/bin/env python3
"""Single-process entrypoint for Pi Archiver (Telegram worker + LAN Web UI)."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path
import signal
import sys
import threading

from archiver.clerical import ArchiveService
from archiver.config import load_config
from archiver.db import ArchiveDB
from archiver.telegram_bot import TelegramBotWorker
from archiver.web import ArchiverHTTPServer


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Pi Archiver — Lean note, link, and file archiver for Raspberry Pi"
    )
    parser.add_argument(
        "-c",
        "--config",
        default=None,
        help="Path to config.toml (default: ./config.toml or $ARCHIVER_CONFIG)",
    )
    action_group = parser.add_mutually_exclusive_group()
    action_group.add_argument(
        "--reindex",
        action="store_true",
        help="Reconcile on-disk Markdown folders into SQLite and exit",
    )
    action_group.add_argument(
        "--export",
        dest="export_path",
        metavar="ZIP_PATH",
        default=None,
        help="Export archive bundle (.zip) to ZIP_PATH and exit",
    )
    action_group.add_argument(
        "--import",
        dest="import_path",
        metavar="ARCHIVE_PATH",
        default=None,
        help="Import archive bundle (.zip or .json) from ARCHIVE_PATH and exit",
    )
    parser.add_argument(
        "--category",
        default="",
        help="Optional category filter when used with --export",
    )
    parser.add_argument(
        "--exclude-sensitive",
        action="store_true",
        help="Exclude #local / sensitive vault items when used with --export",
    )
    parser.add_argument(
        "--conflict",
        default="skip",
        choices=["skip", "overwrite", "duplicate"],
        help="Duplicate resolution strategy for --import (default: skip)",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity (default: INFO)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    log = logging.getLogger("archiver.main")

    try:
        config = load_config(args.config)
        warnings = config.validate()
    except Exception as exc:
        log.error("Configuration error: %s", exc)
        return 1

    for warn in warnings:
        log.warning(warn)

    db = ArchiveDB(config.data_dir / "index.db")
    service = ArchiveService(config, db)

    if args.reindex:
        summary = service.reindex_from_disk()
        log.info(
            "Reindex complete: added=%d updated=%d removed=%d",
            summary["added"],
            summary["updated"],
            summary["removed"],
        )
        db.close()
        return 0

    if args.export_path:
        try:
            res = service.export_archive(
                dest_zip_path=Path(args.export_path),
                category=args.category.strip(),
                include_sensitive=not args.exclude_sensitive,
            )
            for warn in res["warnings"]:
                log.warning(warn)
            log.info(
                "Export complete: %s (items=%d, attachments=%d)",
                res["zip_path"],
                res["item_count"],
                res["attachment_count"],
            )
            return 0
        except Exception as exc:
            log.error("Export failed: %s", exc)
            return 1
        finally:
            db.close()

    if args.import_path:
        try:
            summary = service.import_archive(
                Path(args.import_path),
                conflict_mode=args.conflict,
            )
            for warn in summary["warnings"]:
                log.warning(warn)
            log.info(
                "Import complete: added=%d updated=%d skipped=%d",
                summary["added"],
                summary["updated"],
                summary["skipped"],
            )
            return 0
        except Exception as exc:
            log.error("Import failed: %s", exc)
            return 1
        finally:
            db.close()

    bot = TelegramBotWorker(config, service)
    httpd = ArchiverHTTPServer((config.web_host, config.web_port), config, service)

    shutdown_once = threading.Event()

    def handle_signal(signum: int, _frame: object) -> None:
        if shutdown_once.is_set():
            return
        shutdown_once.set()
        log.info("Received signal %d; shutting down cleanly...", signum)
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    bot.start()
    log.info(
        "LAN Web UI listening on http://%s:%d (Basic Auth user: '%s', data_dir: %s)",
        config.web_host,
        config.web_port,
        config.web_username,
        config.data_dir,
    )
    try:
        httpd.serve_forever(poll_interval=0.5)
    finally:
        bot.stop()
        httpd.server_close()
        db.close()
        log.info("Pi Archiver stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
