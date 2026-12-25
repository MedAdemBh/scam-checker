"""HTTP API: POST /analyze runs the extractor + link analyzer and returns a verdict.

Run:  uvicorn scamcheck.api:app
"""
from typing import Optional

from fastapi import FastAPI
from pydantic import BaseModel, Field

from scamcheck import link_analyzer, text_classifier
from scamcheck.extractor import extract

SCAM_AT = 85
SUSPICIOUS_AT = 50

app = FastAPI(title="Scam Checker")


class AnalyzeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20000)
    source: Optional[str] = None  # where the message came from, e.g. "gmail", "telegram"


class AnalyzeResponse(BaseModel):
    score: int
    verdict: str
    reasons: list[str]
    urls: list[str]
    brands: list[str]
    language: str
    text_score: Optional[int] = None  # None until a model is trained
    text_words: list[str] = []


def verdict_for(score: int) -> str:
    if score >= SCAM_AT:
        return "scam"
    if score >= SUSPICIOUS_AT:
        return "suspicious"
    return "ok"


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze(req: AnalyzeRequest) -> AnalyzeResponse:
    # Plain `def`: FastAPI runs it in a worker thread, so blocking WHOIS lookups don't stall the server.
    e = extract(req.text)
    # Look the lookup up at call time so tests can replace it.
    res = link_analyzer.analyze_links(e.urls, e.brands, whois_lookup=lambda d: link_analyzer.whois_creation_date(d))
    text = text_classifier.score(req.text)
    return AnalyzeResponse(text_score=text.score if text else None, text_words=text.words if text else [],
                           score=res.score, verdict=verdict_for(res.score), reasons=res.reasons,
                           urls=e.urls, brands=e.brands, language=e.language)
