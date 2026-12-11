"""Narrow decision-making classifier: OPSEC gate, local keyword router, and Gemini REST caller."""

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

# Domain & keyword heuristics for zero-API OPSEC mode and offline fallback
DOMAIN_CATEGORY_HINTS: dict[str, str] = {
    "haveibeenpwned.com": "breaches",
    "databreaches.net": "breaches",
    " Hudsonrock.com".strip().lower(): "breaches",
    "vx-underground.org": "malware",
    "bazaar.abuse.ch": "malware",
    "urlhaus.abuse.ch": "malware",
    "virustotal.com": "malware",
    "any.run": "malware",
    "malpedia.caad.fkie.fraunhofer.de": "malware",
    "eff.org": "privacy",
    "privacyinternational.org": "privacy",
    "noyb.eu": "data-rights",
    "edpb.europa.eu": "data-rights",
    "accessnow.org": "data-rights",
    "cpj.org": "journalism-safety",
    "rsf.org": "journalism-safety",
    "freedom.press": "journalism-safety",
    "citizenlab.ca": "journalism-safety",
    "firstdraftnews.org": "journalism-safety",
    "bellingcat.com": "journalism-safety",
    "github.com": "security-tooling",
    "gitlab.com": "security-tooling",
    "nmap.org": "security-tooling",
    "wireshark.org": "security-tooling",
    "portswigger.net": "security-tooling",
    "shodan.io": "security-tooling",
    "censys.io": "security-tooling",
}

KEYWORD_RULES: dict[str, tuple[str, ...]] = {
    "breaches": (
        "breach",
        "leaked",
        "data leak",
        "data dump",
        "exposed database",
        "compromised",
        "stolen records",
        "ransomware gang",
        "extortion",
        "credential dump",
        "combo list",
        "exfiltrat",
        "incident report",
    ),
    "malware": (
        "malware",
        "trojan",
        "spyware",
        "pegasus",
        "predator",
        "stealer",
        "infostealer",
        "botnet",
        "rootkit",
        "backdoor",
        "c2",
        "command and control",
        "payload",
        "reverse engineering",
        "ioc",
        "cve-",
        "zero-day",
        "0day",
        "exploit",
        "phishing kit",
        "loader",
    ),
    "journalism-safety": (
        "opsec",
        "source protection",
        "whistleblower",
        "securedrop",
        "journalist",
        "newsroom",
        "press freedom",
        "doxxing",
        "harassment",
        "border search",
        "device seizure",
        "burner",
        "airgap",
        "tails os",
        "qubes",
        "signal safety",
        "investigative safety",
    ),
    "data-rights": (
        "gdpr",
        "ccpa",
        "dpdp",
        "data protection",
        "data rights",
        "right to erasure",
        "dsar",
        "consent",
        "regulator",
        "data broker",
        "antitrust",
        "ai act",
        "digital rights",
        "compliance",
        "fine",
        "policy",
        "legislation",
    ),
    "privacy": (
        "privacy",
        "surveillance",
        "wiretap",
        "facial recognition",
        "biometric",
        "tracking",
        "adtech",
        "telemetry",
        "encryption backdoor",
        "end-to-end encryption",
        "e2ee",
        "anonymity",
        "censorship",
        "vpn",
        "tor",
        "metadata retention",
    ),
    "security-tooling": (
        "cli",
        "tool",
        "script",
        "scanner",
        "osint",
        "wireshark",
        "nmap",
        "burp",
        "ghidra",
        "yara",
        "suricata",
        "zeek",
        "nuclei",
        "pcap",
        "tutorial",
        "cheatsheet",
        "how-to",
        "benchmark",
        "docker",
        "linux hardening",
        "firewall",
    ),
}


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
    """Fast, zero-network deterministic classifier."""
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
                    dom_label = dom.split(".")[0]
                    tags.append(dom_label)
                    break
        except ValueError:
            pass

    # 2. Weighted keyword match
    corpus = " ".join([title, meta_desc, note, file_name, url]).lower()
    scores: dict[str, int] = {}
    for cat, keywords in KEYWORD_RULES.items():
        if cat not in valid_categories:
            continue
        for kw in keywords:
            if kw in corpus:
                scores[cat] = scores.get(cat, 0) + (2 if " " in kw or "-" in kw else 1)
                if len(tags) < 6:
                    tags.append(kw.replace(" ", "-"))

    if not chosen and scores:
        chosen = max(scores.items(), key=lambda kv: kv[1])[0]

    if not chosen:
        chosen = (
            default_category
            if default_category in valid_categories
            else valid_categories[-1]
        )

    # Add file extension hint tag for attachments
    if file_name and "." in file_name:
        ext = file_name.rsplit(".", 1)[-1].lower()
        if 2 <= len(ext) <= 6:
            tags.append(ext)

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
            "User-Agent": "PiSecArchiver/0.1",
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

    OPSEC INVARIANT: When `is_sensitive` is True, this function NEVER invokes
    Gemini or any external network service under any circumstance.
    """
    user_tags = list(user_tags or [])

    # 1. Hard OPSEC gate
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
        "You are an editorial research archiver for a cybersecurity & privacy journalist. "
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
        "journalist_note": note[:1000],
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
