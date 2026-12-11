"""Configuration loader using Python 3.11+ stdlib tomllib and environment overrides."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import tomllib

DEFAULT_CATEGORIES: tuple[str, ...] = (
    "privacy",
    "data-rights",
    "breaches",
    "journalism-safety",
    "malware",
    "security-tooling",
    "inbox",
)

DEFAULT_OPSEC_MARKERS: tuple[str, ...] = (
    "#local",
    "/vault",
    "#vault",
    "/local",
)


@dataclass(slots=True)
class Config:
    """Runtime settings optimized for Raspberry Pi 2 (1 GB RAM, 8 GiB SD card)."""

    data_dir: Path = field(default_factory=lambda: Path("./data"))
    categories: list[str] = field(default_factory=lambda: list(DEFAULT_CATEGORIES))
    default_category: str = "inbox"

    # Local LAN Web UI + HTTP Basic Auth
    web_host: str = "0.0.0.0"
    web_port: int = 8080
    web_username: str = "journalist"
    web_password: str = "changeme"

    # Telegram Bot (outbound long-polling only; zero port forwarding)
    telegram_enabled: bool = True
    telegram_bot_token: str = ""
    telegram_allowed_user_ids: list[int] = field(default_factory=list)
    telegram_poll_timeout: int = 25

    # Gemini AI Studio Free API (decision/routing only)
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    gemini_timeout_sec: int = 12

    # Resource & SD card guards
    url_fetch_max_bytes: int = 65536
    url_fetch_timeout_sec: int = 5
    disk_warn_free_mb: int = 500
    disk_min_free_mb: int = 150
    max_upload_mb: int = 50
    opsec_markers: list[str] = field(default_factory=lambda: list(DEFAULT_OPSEC_MARKERS))

    def validate(self) -> list[str]:
        """Normalize config values and return any startup warnings."""
        warnings: list[str] = []
        self.data_dir = Path(self.data_dir).expanduser().resolve()

        cleaned_cats: list[str] = []
        for cat in self.categories:
            slug = _normalize_slug(cat)
            if slug and slug not in cleaned_cats:
                cleaned_cats.append(slug)
        if not cleaned_cats:
            cleaned_cats = list(DEFAULT_CATEGORIES)

        self.default_category = _normalize_slug(self.default_category) or "inbox"
        if self.default_category not in cleaned_cats:
            cleaned_cats.append(self.default_category)
        self.categories = cleaned_cats

        if not self.web_username or not self.web_password:
            raise ValueError("Web UI Basic Auth username and password must not be empty.")
        if self.web_password == "changeme":
            warnings.append(
                "SECURITY WARNING: Web UI Basic Auth password is still 'changeme'. "
                "Update web.password in config.toml or set ARCHIVER_WEB_PASS."
            )
        if self.telegram_enabled and not self.telegram_bot_token:
            warnings.append(
                "Telegram bot token not configured; Telegram polling will stay idle."
            )
        if self.telegram_bot_token and not self.telegram_allowed_user_ids:
            warnings.append(
                "TELEGRAM_ALLOWED_USERS / allowed_user_ids is empty; all bot messages will be rejected."
            )
        if not self.gemini_api_key:
            warnings.append(
                "GEMINI_API_KEY not set; items will be routed by the local keyword/domain classifier."
            )
        return warnings


def _normalize_slug(value: str) -> str:
    chars = []
    for ch in value.strip().lower():
        if ch.isalnum() or ch in ("-", "_"):
            chars.append("-" if ch == "_" else ch)
        elif ch in (" ", "/"):
            chars.append("-")
    slug = "".join(chars).strip("-")
    while "--" in slug:
        slug = slug.replace("--", "-")
    return slug


def _parse_int_list(raw: str) -> list[int]:
    result: list[int] = []
    for part in raw.split(","):
        part = part.strip()
        if part:
            result.append(int(part))
    return result


def load_config(config_path: str | Path | None = None) -> Config:
    """Load config from TOML file (if present) and apply environment variable overrides."""
    path_str = config_path or os.environ.get("ARCHIVER_CONFIG", "config.toml")
    path = Path(path_str)

    raw: dict = {}
    if path.is_file():
        with path.open("rb") as fh:
            raw = tomllib.load(fh)

    storage = raw.get("storage", {})
    web = raw.get("web", {})
    telegram = raw.get("telegram", {})
    gemini = raw.get("gemini", {})
    opsec = raw.get("opsec", {})

    cfg = Config(
        data_dir=Path(storage.get("data_dir", "./data")),
        categories=list(storage.get("categories", DEFAULT_CATEGORIES)),
        default_category=str(storage.get("default_category", "inbox")),
        disk_warn_free_mb=int(storage.get("disk_warn_free_mb", 500)),
        disk_min_free_mb=int(storage.get("disk_min_free_mb", 150)),
        max_upload_mb=int(storage.get("max_upload_mb", 50)),
        url_fetch_max_bytes=int(storage.get("url_fetch_max_bytes", 65536)),
        url_fetch_timeout_sec=int(storage.get("url_fetch_timeout_sec", 5)),
        web_host=str(web.get("host", "0.0.0.0")),
        web_port=int(web.get("port", 8080)),
        web_username=str(web.get("username", "journalist")),
        web_password=str(web.get("password", "changeme")),
        telegram_enabled=bool(telegram.get("enabled", True)),
        telegram_bot_token=str(telegram.get("bot_token", "")),
        telegram_allowed_user_ids=[
            int(uid) for uid in telegram.get("allowed_user_ids", [])
        ],
        telegram_poll_timeout=int(telegram.get("poll_timeout", 25)),
        gemini_api_key=str(gemini.get("api_key", "")),
        gemini_model=str(gemini.get("model", "gemini-2.5-flash")),
        gemini_timeout_sec=int(gemini.get("timeout_sec", 12)),
        opsec_markers=list(opsec.get("markers", DEFAULT_OPSEC_MARKERS)),
    )

    # Environment variable overrides
    if env_data := os.environ.get("ARCHIVER_DATA_DIR"):
        cfg.data_dir = Path(env_data)
    if env_host := os.environ.get("ARCHIVER_WEB_HOST"):
        cfg.web_host = env_host
    if env_port := os.environ.get("ARCHIVER_WEB_PORT"):
        cfg.web_port = int(env_port)
    if env_user := os.environ.get("ARCHIVER_WEB_USER"):
        cfg.web_username = env_user
    if env_pass := os.environ.get("ARCHIVER_WEB_PASS"):
        cfg.web_password = env_pass
    if env_tg_token := os.environ.get("TELEGRAM_BOT_TOKEN"):
        cfg.telegram_bot_token = env_tg_token
    if env_tg_users := os.environ.get("TELEGRAM_ALLOWED_USERS"):
        cfg.telegram_allowed_user_ids = _parse_int_list(env_tg_users)
    if env_tg_enabled := os.environ.get("TELEGRAM_ENABLED"):
        cfg.telegram_enabled = env_tg_enabled.strip().lower() not in ("0", "false", "no")
    if env_gemini_key := os.environ.get("GEMINI_API_KEY"):
        cfg.gemini_api_key = env_gemini_key
    if env_gemini_model := os.environ.get("GEMINI_MODEL"):
        cfg.gemini_model = env_gemini_model

    return cfg
