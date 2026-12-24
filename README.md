# Scam Checker

Telegram bot that checks suspicious messages (phishing / smishing) in Arabic, French and English.
It scores each message 0-100 and alerts only when the score is very high.

Pipeline: message -> extract links/numbers/brands -> link check + text classifier + page screenshot check -> score fusion -> verdict.

## Setup (Windows PowerShell)
    python -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    copy .env.example .env      # then put your bot token in .env
    python -m scamcheck.bot

## API
    uvicorn scamcheck.api:app          # docs at http://127.0.0.1:8000/docs

    POST /analyze   {"text": "...", "source": "gmail"}     (source is optional)
    -> {"score": 0-100, "verdict": "ok|suspicious|scam", "reasons": [...], "urls": [...], "brands": [...], "language": "en|fr|ar"}

Verdict: `scam` at score >= 85, `suspicious` from 50, otherwise `ok`. For now the score comes from the link analyzer only.
A WHOIS lookup can take up to 5 s per new domain (cached afterwards).

## Tests
    pip install -r requirements-dev.txt
    python -m pytest

## Phases
- [x] 0 Setup
- [x] 1 Telegram bot + extractor
- [x] 2 Link analyzer (`scamcheck/link_analyzer.py`: look-alikes, brand on wrong domain, bad TLDs, shorteners, IP/hyphens, WHOIS age)
- [ ] 3 Text classifier
- [ ] 4 Visual page check
- [ ] 5 Score fusion + alerts
- [ ] 6 RAG explanations
- [ ] 7 Evaluation + dashboard
