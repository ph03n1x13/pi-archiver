"""Narrow decision-making classifier: local privacy gate, keyword router, and Gemini REST caller."""

from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import re
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

from archiver.config import Config

logger = logging.getLogger("archiver.classifier")

# Domain & keyword heuristics for local-only (#local) mode and offline fallback
DOMAIN_CATEGORY_HINTS: dict[str, str] = {
    "github.com": "tech",
    "gitlab.com": "tech",
    "stackoverflow.com": "tech",
    "news.ycombinator.com": "tech",
    "lobste.rs": "tech",
    "lwn.net": "tech",
    "arxiv.org": "reference",
    "wikipedia.org": "reference",
    "archive.org": "reference",
    "developer.mozilla.org": "reference",
    "docs.python.org": "reference",
    "reuters.com": "articles",
    "apnews.com": "articles",
    "bbc.com": "articles",
    "bbc.co.uk": "articles",
    "theguardian.com": "articles",
    "nytimes.com": "articles",
    "substack.com": "articles",
    "medium.com": "articles",
}

KEYWORD_RULES: dict[str, tuple[str, ...]] = {
    "tech": (
        "linux",
        "python",
        "raspberry pi",
        "docker",
        "cli",
        "script",
        "software",
        "hardware",
        "server",
        "database",
        "sqlite",
        "network",
        "security",
        "encryption",
        "cve-",
        "open-source",
        "open source",
        "benchmark",
        "firmware",
        "api",
        "git",
    ),
    "articles": (
        "article",
        "news",
        "report",
        "story",
        "interview",
        "column",
        "editorial",
        "opinion",
        "investigation",
        "blog post",
        "newsletter",
        "essay",
        "press release",
    ),
    "documents": (
        "pdf",
        "document",
        "manual",
        "invoice",
        "receipt",
        "statement",
        "contract",
        "agreement",
        "certificate",
        "policy",
        "whitepaper",
        "report.pdf",
        "slides",
        "spreadsheet",
        "form",
        "scan",
    ),
    "reference": (
        "reference",
        "guide",
        "handbook",
        "cheatsheet",
        "cheat sheet",
        "how-to",
        "howto",
        "tutorial",
        "documentation",
        "spec",
        "specification",
        "standard",
        "directory",
        "wiki",
        "glossary",
        "bookmark",
    ),
    "notes": (
        "note",
        "todo",
        "to-do",
        "reminder",
        "idea",
        "draft",
        "checklist",
        "meeting",
        "journal",
        "summary",
        "log",
        "personal",
    ),
}

DOCUMENT_EXTENSIONS: frozenset[str] = frozenset(
    {"pdf", "doc", "docx", "odt", "rtf", "xls", "xlsx", "csv", "ppt", "pptx"}
)


@dataclass(slots=True)
class ClassificationResult:
    category: str
    tags: list[str]
    summary: str
    ai_status: str  # 'classified' | 'local_opsec' | 'fallback' | 'manual'


def normalize_tag(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9\-]", "-", raw.strip().lower().lstrip("#"))
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip("-")
    return cleaned[:32]


def normalize_tags(tags: list[str], max_tags: int = 8) -> list[str]:
    result: list[str] = []
    for raw in tags:
        tag = normalize_tag(str(raw))
        if tag and len(tag) >= 2 and tag not in result:
            result.append(tag)
        if len(result) >= max_tags:
            break
    return result


def _build_local_summary(
    title: str, note: str, meta_desc: str, file_name: str
) -> str:
    for candidate in (meta_desc, note, title, file_name):
        text = " ".join(candidate.strip().split())
        if text:
            if len(text) <= 180:
                return text
            return text[:177].rstrip() + "..."
    return "Archived item."


def local_classify(
    *,
    title: str,
    note: str,
    meta_desc: str,
    url: str,
    file_name: str,
    valid_categories: list[str],
    default_category: str,
    explicit_category: str = "",
    user_tags: list[str] | None = None,
) -> tuple[str, list[str], str]:
    """Fast, zero-network deterministic classifier supporting default and custom folders."""
    tags: list[str] = list(user_tags or [])
    chosen = explicit_category if explicit_category in valid_categories else ""

    # 1. Domain match
    if url:
        try:
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
            if host.startswith("www."):
                host = host[4:]
            for dom, cat in DOMAIN_CATEGORY_HINTS.items():
                if (host == dom or host.endswith("." + dom)) and cat in valid_categories:
                    if not chosen:
                        chosen = cat
                    tags.append(dom.split(".")[0])
                    break
        except ValueError:
            pass

    # 2. Weighted keyword match + dynamic custom folder name match
    corpus = " ".join([title, meta_desc, note, file_name, url]).lower()
    scores: dict[str, int] = {}

    for cat in valid_categories:
        if cat == default_category:
            continue
        cat_phrase = cat.replace("-", " ")
        if cat_phrase and re.search(r"\b" + re.escape(cat_phrase) + r"s?\b", corpus):
            scores[cat] = scores.get(cat, 0) + 3
            tags.append(cat)

    for cat, keywords in KEYWORD_RULES.items():
        if cat not in valid_categories:
            continue
        for kw in keywords:
            if kw in corpus:
                scores[cat] = scores.get(cat, 0) + (2 if " " in kw or "-" in kw else 1)
                if len(tags) < 6:
                    tags.append(kw.replace(" ", "-"))

    # 3. File extension hint (e.g. .pdf / .docx -> documents if otherwise tied/unset)
    if file_name and "." in file_name:
        ext = file_name.rsplit(".", 1)[-1].lower()
        if 2 <= len(ext) <= 6:
            tags.append(ext)
        if ext in DOCUMENT_EXTENSIONS and "documents" in valid_categories:
            scores["documents"] = scores.get("documents", 0) + 2

    if not chosen and scores:
        chosen = max(scores.items(), key=lambda kv: kv[1])[0]

    # URL items without stronger category keywords default cleanly to 'articles' if available
    if not chosen and url and "articles" in valid_categories:
        chosen = "articles"

    if not chosen:
        chosen = (
            default_category
            if default_category in valid_categories
            else valid_categories[-1]
        )

    summary = _build_local_summary(title, note, meta_desc, file_name)
    return chosen, normalize_tags(tags), summary


def default_gemini_caller(
    *,
    api_key: str,
    model: str,
    timeout_sec: int,
    prompt_payload: dict[str, Any],
) -> dict[str, Any]:
    """Call Google AI Studio REST API using stdlib urllib (zero SDK overhead)."""
    endpoint = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{urllib.parse.quote(model, safe='')}:generateContent"
    )
    body = json.dumps(prompt_payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "x-goog-api-key": api_key,
            "User-Agent": "PiArchiver/0.1",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        raw = resp.read(65536).decode("utf-8", errors="replace")
    return json.loads(raw)


def _extract_gemini_json(api_response: dict[str, Any]) -> dict[str, Any]:
    candidates = api_response.get("candidates") or []
    if not candidates:
        raise ValueError("Gemini returned no candidates")
    parts = (candidates[0].get("content") or {}).get("parts") or []
    if not parts:
        raise ValueError("Gemini candidate contained no parts")
    text = str(parts[0].get("text") or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    return json.loads(text)


def classify_item(
    config: Config,
    *,
    item_type: str,
    title: str,
    note: str = "",
    meta_desc: str = "",
    url: str = "",
    file_name: str = "",
    mime_type: str = "",
    is_sensitive: bool = False,
    explicit_category: str = "",
    user_tags: list[str] | None = None,
    gemini_caller: Callable[..., dict[str, Any]] | None = None,
) -> ClassificationResult:
    """
    Route an item into a fixed category + tags + 1-line summary.

    PRIVACY INVARIANT: When `is_sensitive` is True, this function NEVER invokes
    Gemini or any external network service under any circumstance.
    """
    user_tags = list(user_tags or [])

    # 1. Hard local-only gate (#local / /vault)
    if is_sensitive:
        cat, tags, summary = local_classify(
            title=title,
            note=note,
            meta_desc=meta_desc,
            url=url,
            file_name=file_name,
            valid_categories=config.categories,
            default_category=config.default_category,
            explicit_category=explicit_category,
            user_tags=user_tags,
        )
        return ClassificationResult(
            category=cat,
            tags=tags,
            summary=summary,
            ai_status="local_opsec",
        )

    # 2. No Gemini API key configured -> clean local classification
    if not config.gemini_api_key:
        cat, tags, summary = local_classify(
            title=title,
            note=note,
            meta_desc=meta_desc,
            url=url,
            file_name=file_name,
            valid_categories=config.categories,
            default_category=config.default_category,
            explicit_category=explicit_category,
            user_tags=user_tags,
        )
        status = "manual" if explicit_category else "fallback"
        return ClassificationResult(
            category=cat,
            tags=tags,
            summary=summary,
            ai_status=status,
        )

    # 3. Narrow Gemini decision call (metadata/text snippet only, NEVER binary files)
    system_instruction = (
        "You are a personal reference archiver. "
        "Classify the item strictly into ONE allowed category, generate 2 to 5 concise "
        "lowercase hyphenated tags, and write a single factual 1-sentence summary (max 180 chars). "
        f"Allowed categories: {json.dumps(config.categories)}. "
        'Respond ONLY with JSON matching: {"category": "...", "tags": ["..."], "summary": "..."}.'
    )
    item_context = {
        "type": item_type,
        "title": title[:300],
        "url": url[:500],
        "meta_description": meta_desc[:400],
        "user_note": note[:1000],
        "file_name": file_name[:160],
        "mime_type": mime_type[:80],
        "preferred_category_override": explicit_category or None,
    }
    prompt_payload = {
        "system_instruction": {"parts": [{"text": system_instruction}]},
        "contents": [
            {
                "role": "user",
                "parts": [{"text": json.dumps(item_context, ensure_ascii=False)}],
            }
        ],
        "generationConfig": {
            "temperature": 0.1,
            "maxOutputTokens": 250,
            "responseMimeType": "application/json",
        },
    }

    caller = gemini_caller or default_gemini_caller
    try:
        api_resp = caller(
            api_key=config.gemini_api_key,
            model=config.gemini_model,
            timeout_sec=config.gemini_timeout_sec,
            prompt_payload=prompt_payload,
        )
        parsed = _extract_gemini_json(api_resp)

        ai_cat = str(parsed.get("category") or "").strip().lower()
        if explicit_category in config.categories:
            final_cat = explicit_category
        elif ai_cat in config.categories:
            final_cat = ai_cat
        else:
            final_cat, _, _ = local_classify(
                title=title,
                note=note,
                meta_desc=meta_desc,
                url=url,
                file_name=file_name,
                valid_categories=config.categories,
                default_category=config.default_category,
                user_tags=user_tags,
            )

        raw_ai_tags = parsed.get("tags")
        ai_tags = raw_ai_tags if isinstance(raw_ai_tags, list) else []
        merged_tags = normalize_tags([*user_tags, *(str(t) for t in ai_tags)])

        ai_summary = " ".join(str(parsed.get("summary") or "").split())[:200]
        if not ai_summary:
            ai_summary = _build_local_summary(title, note, meta_desc, file_name)

        return ClassificationResult(
            category=final_cat,
            tags=merged_tags,
            summary=ai_summary,
            ai_status="classified",
        )
    except (
        urllib.error.URLError,
        TimeoutError,
        ValueError,
        KeyError,
        json.JSONDecodeError,
        OSError,
    ) as exc:
        logger.warning("Gemini classification failed (%s); using local fallback.", exc)
        cat, tags, summary = local_classify(
            title=title,
            note=note,
            meta_desc=meta_desc,
            url=url,
            file_name=file_name,
            valid_categories=config.categories,
            default_category=config.default_category,
            explicit_category=explicit_category,
            user_tags=user_tags,
        )
        return ClassificationResult(
            category=cat,
            tags=tags,
            summary=summary,
            ai_status="fallback",
        )
