"""HTTP API: POST /analyze runs the extractor + link analyzer and returns a verdict.

Run:  uvicorn scamcheck.api:app
"""
from dataclasses import asdict
from typing import Optional

from fastapi import FastAPI
from pydantic import BaseModel, Field

from scamcheck.checker import check, verdict_for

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


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze(req: AnalyzeRequest) -> AnalyzeResponse:
    # Plain `def`: FastAPI runs it in a worker thread, so blocking WHOIS lookups don't stall the server.
    return AnalyzeResponse(**asdict(check(req.text)))
