"""Phase 2: score links 0-100 for phishing risk, with human-readable reasons.

Signals: look-alike domains, brand on a wrong domain, suspicious TLDs, URL shorteners,
IP / many-hyphen hosts, and domain age (WHOIS).

    analyze_url("http://paypa1-secure.xyz/login")  -> LinkResult(score=..., reasons=[...])
    analyze_links(urls, brands=["paypal"])         -> worst link in the message
"""
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from urllib.parse import urlsplit

# Official domains per brand (keys match scamcheck.extractor.BRANDS). Best effort: extend as needed.
BRAND_DOMAINS = {
    "paypal": {"paypal.com", "paypal.me"},
    "google": {"google.com", "gmail.com", "google.tn", "goo.gl", "youtube.com"},
    "facebook": {"facebook.com", "fb.com", "instagram.com", "meta.com", "messenger.com"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "outlook.com", "office.com", "live.com", "office365.com"},
    "amazon": {"amazon.com", "amazon.fr", "amazon.co.uk", "amazon.de"},
    "netflix": {"netflix.com"},
    "dhl": {"dhl.com", "dhl.fr", "dhl.de"},
    "fedex": {"fedex.com"},
    "la poste": {"poste.tn", "laposte.fr", "laposte.net"},
    "ooredoo": {"ooredoo.tn", "ooredoo.com"},
    "orange": {"orange.com", "orange.fr", "orange.tn"},
    "tunisie telecom": {"tunisietelecom.tn", "topnet.tn"},
    "attijari": {"attijaribank.com.tn", "attijariwafabank.com"},
    "biat": {"biat.com.tn"},
    "stb": {"stb.com.tn"},
    "amen bank": {"amenbank.com.tn"},
    "bna": {"bna.tn", "bna.com.tn"},
    "zitouna": {"banquezitouna.com"},
    "steg": {"steg.com.tn"},
    "sonede": {"sonede.com.tn"},
    "binance": {"binance.com"},
    "g2g": {"g2g.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "roblox": {"roblox.com"},
}
# Words that identify a brand inside a domain label.
BRAND_KEYWORDS = {
    "paypal": ["paypal"], "google": ["google", "gmail"], "facebook": ["facebook", "instagram"],
    "apple": ["apple", "icloud"], "microsoft": ["microsoft", "outlook", "office365"],
    "amazon": ["amazon"], "netflix": ["netflix"], "dhl": ["dhl"], "fedex": ["fedex"],
    "la poste": ["laposte", "poste"], "ooredoo": ["ooredoo"], "orange": ["orange"],
    "tunisie telecom": ["tunisietelecom", "topnet"], "attijari": ["attijari"], "biat": ["biat"],
    "stb": ["stb"], "amen bank": ["amenbank"], "bna": ["bna"], "zitouna": ["zitouna"],
    "steg": ["steg"], "sonede": ["sonede"], "binance": ["binance"], "g2g": ["g2g"],
    "steam": ["steam"], "roblox": ["roblox"], "d17": ["d17"],
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "link", "online", "site", "info", "icu", "buzz", "club", "work", "live",
    "shop", "vip", "cyou", "rest", "fit", "gq", "ml", "cf", "tk", "ga", "cam", "monster", "support",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "buff.ly",
    "shorturl.at", "tiny.cc", "rebrand.ly", "s.id", "t.ly", "bit.do", "lnkd.in", "v.gd", "shorte.st",
}
# Public suffixes with two labels that we need to handle (registrable domain = 3 labels).
TWO_LABEL_SUFFIXES = {
    "com.tn", "org.tn", "net.tn", "gov.tn", "nat.tn", "ind.tn", "co.uk", "org.uk", "com.fr", "com.au",
}
# Visually confusable characters -> what they imitate.
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "$": "s"})

DISGUISED_MIN = 70  # minimum score for a 'brand-or-domain@real-host' URL

# Score weights (summed, capped at 100).
W = {
    "ip": 45, "shortener": 30, "tld": 25, "hyphens_many": 20, "hyphens_some": 10,
    "lookalike": 55, "brand_wrong_domain": 50, "message_brand_mismatch": 25,
    "userinfo": 30, "punycode": 30, "no_https": 5, "subdomains": 10,
    "age_week": 40, "age_month": 35, "age_quarter": 20, "age_year": 8, "age_unknown": 5,
}


@dataclass
class LinkResult:
    url: str
    score: int = 0
    reasons: list = field(default_factory=list)


# ---------------------------------------------------------------- parsing helpers

def parse_host(url: str) -> tuple:
    """Return (host, userinfo_text, scheme); userinfo_text is '' when there is no 'user@'.
    Accepts URLs without a scheme."""
    raw = url.strip()
    scheme = raw.split("://", 1)[0].lower() if "://" in raw else ""
    parts = urlsplit(raw if "://" in raw else "//" + raw)
    host = (parts.hostname or "").lower().rstrip(".")
    netloc = parts.netloc or ""
    return host, netloc.rsplit("@", 1)[0] if "@" in netloc else "", scheme


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        # decimal / hex single-number IPs like http://3232235777 or 0xC0A80001
        return bool(re.fullmatch(r"\d{8,10}|0x[0-9a-f]{8}", host))


def registrable(host: str) -> str:
    """example.co.uk -> example.co.uk ; a.b.paypal.com -> paypal.com (small built-in suffix list)."""
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    n = 3 if ".".join(labels[-2:]) in TWO_LABEL_SUFFIXES else 2
    return ".".join(labels[-n:])


def edit_distance(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _normalize(s: str) -> str:
    return s.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")


def is_official(host: str, domains: set) -> bool:
    reg = registrable(host)
    return reg in domains


# ---------------------------------------------------------------- brand detection

def _brand_hits(host: str, reg: str) -> list:
    """Find brands imitated by `host`. Returns [(brand, kind)] with kind 'lookalike' or 'wrong_domain'.
    Only called for hosts that are not an official domain of that brand."""
    label = reg.split(".")[0]
    tokens = [t for t in re.split(r"[-_.]", host.replace(reg, label)) if t]
    hits = []
    for brand, keywords in BRAND_KEYWORDS.items():
        official = BRAND_DOMAINS.get(brand, set())
        if official and (is_official(host, official)):
            continue
        kind = None
        for kw in keywords:
            for tok in tokens:
                if tok == kw:
                    kind = kind or "wrong_domain"
                    continue
                # look-alike: confusable chars (paypa1, rn->m) or one typo (paypol); fuzzy only for names >= 6 letters (steam vs team)
                norm = _normalize(tok)
                if tok != kw and (norm == kw or (len(kw) >= 6 and edit_distance(norm, kw) == 1 and abs(len(tok) - len(kw)) <= 1)):
                    kind = "lookalike"
                    break
                # brand glued to other words (paypalsecure, secure-paypal-login) for longer brand names
                if len(kw) >= 5 and kw in tok:
                    kind = kind or "wrong_domain"
                elif len(kw) >= 5 and len(tok) > len(kw) and kw in _normalize(tok):
                    kind = "lookalike"
                    break
            if kind == "lookalike":
                break
        if kind:
            hits.append((brand, kind))
    return hits


# ---------------------------------------------------------------- WHOIS

@lru_cache(maxsize=512)
def whois_creation_date(domain: str):
    """Creation date (aware datetime) or None when unknown / lookup failed."""
    try:
        import whois  # python-whois
        created = whois.whois(domain, timeout=5).creation_date
    except Exception:
        return None
    if isinstance(created, list):
        created = min((c for c in created if isinstance(c, datetime)), default=None)
    if not isinstance(created, datetime):
        return None
    return created if created.tzinfo else created.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------- main API

def analyze_url(url: str, message_brands=None, **kw) -> LinkResult:
    """Score one URL (see _analyze). A URL whose 'user@' part imitates a brand or a domain is a
    disguised host: the text before '@' is ignored by browsers, so the score is at least DISGUISED_MIN."""
    res = _analyze(url, message_brands, **kw)
    host, userinfo, _ = parse_host(url)
    if host and userinfo and (re.search(r"[a-z0-9-]+\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}", userinfo.lower())
                              or any(k in userinfo.lower() for kws in BRAND_KEYWORDS.values() for k in kws)):
        res.score = max(res.score, DISGUISED_MIN)
        res.reasons.insert(0, f"disguised host: the real destination is {host}")
    return res


def _analyze(url: str, message_brands=None, use_whois: bool = True, whois_lookup=whois_creation_date,
             now: datetime = None) -> LinkResult:
    """Score one URL. `message_brands` = brands named in the message text (from the extractor).
    `whois_lookup(domain)` must return a creation datetime or None (injectable for tests)."""
    res = LinkResult(url=url)
    host, userinfo, scheme = parse_host(url)
    if not host:
        return res
    score = 0

    def add(key, reason):
        nonlocal score
        score += W[key]
        res.reasons.append(reason)

    if is_ip(host):
        add("ip", f"Link uses a raw IP address ({host}) instead of a domain name")
        res.score = min(score, 100)
        return res

    reg = registrable(host)
    tld = host.rsplit(".", 1)[-1]
    official_for = [b for b, d in BRAND_DOMAINS.items() if is_official(host, d)]

    if reg in SHORTENERS:
        add("shortener", f"URL shortener ({reg}) hides the real destination")
        res.score = min(score, 100)
        return res  # nothing else is meaningful about a shortener's own domain

    if userinfo:
        add("userinfo", "URL contains '@' - text before it is ignored by browsers and used to disguise the real host")
    if scheme == "http":
        add("no_https", "Link is not encrypted (http)")

    if official_for and not userinfo:
        # Genuine brand domain: only the (tiny) http penalty can apply.
        res.score = min(score, 100)
        return res

    if "xn--" in host:
        add("punycode", "Domain uses punycode (xn--), often used for look-alike characters")
    if tld in SUSPICIOUS_TLDS:
        add("tld", f"Suspicious top-level domain (.{tld}) common in throwaway scam sites")
    hy = host.count("-")
    if hy >= 3:
        add("hyphens_many", f"Domain has {hy} hyphens")
    elif hy == 2:
        add("hyphens_some", "Domain has several hyphens")
    if host.count(".") - reg.count(".") >= 3:
        add("subdomains", "Unusually many subdomains")

    hits = _brand_hits(host, reg)
    for brand, kind in hits:
        if kind == "lookalike":
            add("lookalike", f"Look-alike of {brand}: '{reg}' imitates the real brand domain")
        else:
            add("brand_wrong_domain", f"Mentions {brand} but '{reg}' is not an official {brand} domain")
    hit_brands = {b for b, _ in hits}
    for b in message_brands or []:
        if b not in hit_brands and b in BRAND_DOMAINS and not is_official(host, BRAND_DOMAINS[b]):
            add("message_brand_mismatch", f"Message talks about {b} but the link goes to '{reg}'")
            break

    if use_whois:
        created = whois_lookup(reg)
        if created is None:
            add("age_unknown", f"Domain age could not be determined for {reg}")
        else:
            now = now or datetime.now(timezone.utc)
            days = (now - created).days
            if days < 7:
                add("age_week", f"Domain registered only {max(days, 0)} day(s) ago")
            elif days < 30:
                add("age_month", f"Domain is very new ({days} days old)")
            elif days < 90:
                add("age_quarter", f"Domain is recent ({days} days old)")
            elif days < 365:
                add("age_year", f"Domain is less than a year old ({days} days)")

    res.score = min(score, 100)
    return res


def analyze_links(urls, message_brands=None, **kw) -> LinkResult:
    """Score all links of a message: the riskiest link decides. Empty list -> score 0."""
    results = [analyze_url(u, message_brands, **kw) for u in urls]
    if not results:
        return LinkResult(url="", score=0, reasons=[])
    worst = max(results, key=lambda r: r.score)
    return LinkResult(url=worst.url, score=worst.score, reasons=worst.reasons)
