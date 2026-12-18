"""Phase 1: pull links, phone numbers and brand names out of a message."""
import re
from dataclasses import dataclass, field

URL_RE = re.compile(
    r"""(?xi)
    \b(?:https?://|www\.)[^\s<>"')]+          # with scheme or www
    | \b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|tn|info|xyz|top|click|link|online|site|co|me|app|io|ly|gl)\b(?:/[^\s<>"')]*)?
    """
)
# Tunisian numbers (8 digits, optional +216) and generic international numbers
PHONE_RE = re.compile(r"(?<!\d)(?:\+?216[\s.-]?)?[2459]\d{1}[\s.-]?\d{3}[\s.-]?\d{3}(?!\d)|(?<!\d)\+\d{8,14}(?!\d)")

BRANDS = {
    "paypal": ["paypal"], "google": ["google", "gmail"], "facebook": ["facebook", "meta", "instagram"],
    "apple": ["apple", "icloud"], "microsoft": ["microsoft", "outlook", "office365"],
    "amazon": ["amazon"], "netflix": ["netflix"], "dhl": ["dhl"], "fedex": ["fedex"],
    "la poste": ["poste tunisienne", "laposte", "la poste", "poste.tn", "البريد"],
    "d17": ["d17"], "ooredoo": ["ooredoo"], "orange": ["orange"], "tunisie telecom": ["tunisie telecom", "tt.tn", "topnet"],
    "attijari": ["attijari"], "biat": ["biat"], "stb": ["stb"], "amen bank": ["amen bank", "amenbank"],
    "bna": ["bna"], "zitouna": ["zitouna"], "steg": ["steg"], "sonede": ["sonede"],
    "binance": ["binance"], "g2g": ["g2g"], "steam": ["steam"], "roblox": ["roblox"],
}


@dataclass
class Extracted:
    text: str
    urls: list = field(default_factory=list)
    phones: list = field(default_factory=list)
    brands: list = field(default_factory=list)
    language: str = "en"


def detect_language(text: str) -> str:
    """Very small heuristic: Arabic letters -> ar, French markers -> fr, else en."""
    if re.search(r"[\u0600-\u06FF]", text):
        return "ar"
    low = text.lower()
    fr = ("votre", "vous", "compte", "colis", "cliquez", "livraison", "suspendu", "paiement", "bonjour", "carte")
    if sum(w in low for w in fr) >= 2:
        return "fr"
    return "en"


def extract(text: str) -> Extracted:
    urls = []
    for m in URL_RE.finditer(text):
        u = m.group(0).rstrip(".,;:!?")
        if u not in urls:
            urls.append(u)
    phones = []
    for m in PHONE_RE.finditer(text):
        p = re.sub(r"[\s.-]", "", m.group(0))
        if p not in phones:
            phones.append(p)
    low = text.lower()
    brands = [b for b, keys in BRANDS.items() if any(re.search(rf"(?<!\w){re.escape(k)}(?!\w)", low) for k in keys)]
    return Extracted(text=text, urls=urls, phones=phones, brands=brands, language=detect_language(text))
