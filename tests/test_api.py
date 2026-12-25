from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from scamcheck import link_analyzer, text_classifier
from scamcheck.api import app, verdict_for

client = TestClient(app)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Pretend every domain is 10 years old so tests never hit WHOIS."""
    old = datetime.now(timezone.utc) - timedelta(days=3650)
    monkeypatch.setattr(link_analyzer, "whois_creation_date", lambda domain: old)
    monkeypatch.setattr(text_classifier, "score", lambda text: None)  # ignore any locally trained model


def post(text, **extra):
    return client.post("/analyze", json={"text": text, **extra})


def test_scam_message():
    r = post("Your PayPal account is limited, verify at http://paypa1-secure.xyz/login now!", source="gmail")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"score", "verdict", "reasons", "urls", "brands", "language", "text_score", "text_words"}
    assert body["verdict"] == "scam" and body["score"] >= 85
    assert body["urls"] == ["http://paypa1-secure.xyz/login"]
    assert "paypal" in body["brands"] and body["language"] == "en"
    assert any("Look-alike of paypal" in x for x in body["reasons"])


def test_suspicious_message():
    body = post("Bonjour, votre colis est bloqué, cliquez: poste-tn.top/suivi").json()
    assert body["verdict"] == "suspicious" and 50 <= body["score"] < 85
    assert body["language"] == "fr"


def test_clean_message():
    body = post("Salut, on se voit demain ?").json()
    assert body == {"score": 0, "verdict": "ok", "reasons": [], "urls": [], "brands": [], "language": "en",
                    "text_score": None, "text_words": []}


def test_official_link_is_ok():
    body = post("Sign in at https://www.paypal.com/signin").json()
    assert body["verdict"] == "ok" and body["score"] == 0


def test_source_is_optional():
    assert post("hello").status_code == 200


def test_validation_errors():
    assert client.post("/analyze", json={}).status_code == 422
    assert post("").status_code == 422
    assert client.post("/analyze", json={"text": 123}).status_code == 422


@pytest.mark.parametrize("score,expected", [(0, "ok"), (49, "ok"), (50, "suspicious"), (84, "suspicious"),
                                            (85, "scam"), (100, "scam")])
def test_verdict_thresholds(score, expected):
    assert verdict_for(score) == expected
