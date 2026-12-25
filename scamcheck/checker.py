"""Phase 5: combine the link score and the text score into one verdict.

The API and the Telegram bot both call check().
"""
from dataclasses import dataclass, field
from typing import Optional

from scamcheck import link_analyzer, text_classifier
from scamcheck.extractor import extract

SCAM_AT = 85
SUSPICIOUS_AT = 50
LINK_EVIDENCE = 25  # from this link score on, scam wording can push the total up


@dataclass
class CheckResult:
    score: int
    verdict: str
    reasons: list
    urls: list
    brands: list
    language: str
    text_score: Optional[int] = None
    text_words: list = field(default_factory=list)


def verdict_for(score: int) -> str:
    if score >= SCAM_AT:
        return "scam"
    if score >= SUSPICIOUS_AT:
        return "suspicious"
    return "ok"


def fuse(link_score: int, text_score: Optional[int], has_links: bool) -> int:
    """Wording alone never reaches 'scam': the model is not reliable enough for that."""
    if text_score is None:
        return link_score
    if not has_links:
        return min(text_score, SCAM_AT - 1)
    if link_score >= LINK_EVIDENCE:
        return min(link_score + round(max(text_score - 50, 0) * 0.6), 100)
    return max(link_score, text_score // 2)


def check(message: str) -> CheckResult:
    e = extract(message)
    # Look the lookup up at call time so tests can replace it.
    links = link_analyzer.analyze_links(e.urls, e.brands, whois_lookup=lambda d: link_analyzer.whois_creation_date(d))
    text = text_classifier.score(message)
    score = fuse(links.score, text.score if text else None, bool(e.urls))
    reasons = list(links.reasons)
    if text and text.score >= 50:
        words = ", ".join(text.words)
        reasons.append(f"Wording looks like a scam ({text.score}/100)" + (f": {words}" if words else ""))
    return CheckResult(score=score, verdict=verdict_for(score), reasons=reasons, urls=e.urls, brands=e.brands,
                       language=e.language, text_score=text.score if text else None,
                       text_words=text.words if text else [])
