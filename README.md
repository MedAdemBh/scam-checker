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

Verdict: `scam` at score >= 85, `suspicious` from 50, otherwise `ok`. The score combines the link analyzer and the text model.
A WHOIS lookup can take up to 5 s per new domain (cached afterwards).

## Train the text model
    python -m scamcheck.train --download

Data: SMS Spam Collection (English) plus `data/tunisian_seed.csv` (small, made-up examples).
`scamcheck/checker.py` combines it with the link score. Wording alone never gives `scam`.

## Tests
    pip install -r requirements-dev.txt
    python -m pytest

## Phases
- [x] 0 Setup
- [x] 1 Telegram bot + extractor
- [x] 2 Link analyzer (`scamcheck/link_analyzer.py`: look-alikes, brand on wrong domain, bad TLDs, shorteners, IP/hyphens, WHOIS age)
- [x] 3 Text classifier (`scamcheck/text_classifier.py`: TF-IDF + logistic regression, `text_score` in `/analyze`)
- [ ] 4 Visual page check
- [x] 5 Score fusion + alerts (history and feedback buttons still to do)
- [ ] 6 RAG explanations
- [ ] 7 Evaluation + dashboard
