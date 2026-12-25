import pytest

from scamcheck import text_classifier
from scamcheck.bot import format_reply
from scamcheck.checker import check, fuse


@pytest.mark.parametrize("link,text,has_links,expected", [
    (60, None, True, 60),    # no model: link score only
    (0, 99, False, 84),      # wording alone is never 'scam'
    (70, 90, True, 94),      # bad link + scam wording
    (90, 5, True, 90),       # harmless wording never lowers a bad link
    (0, 90, True, 45),       # clean link: wording alone stays 'ok'
    (100, 100, True, 100),
])
def test_fuse(link, text, has_links, expected):
    assert fuse(link, text, has_links) == expected


def test_reason_from_wording(monkeypatch):
    monkeypatch.setattr(text_classifier, "score", lambda m: text_classifier.TextResult(90, ["prize", "claim"]))
    result = check("Claim your prize")
    assert result.verdict == "suspicious"
    assert result.reasons == ["Wording looks like a scam (90/100): prize, claim"]


def test_bot_reply(monkeypatch):
    monkeypatch.setattr(text_classifier, "score", lambda m: None)
    reply = format_reply("see you tomorrow")
    assert reply.startswith("✅") and "0/100" in reply
