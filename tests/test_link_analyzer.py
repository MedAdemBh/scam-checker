from datetime import datetime, timedelta, timezone

from scamcheck.extractor import extract
from scamcheck.link_analyzer import analyze_links, analyze_url, registrable

NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def age(days):
    return lambda domain: NOW - timedelta(days=days)


def run(url, **kw):
    kw.setdefault("use_whois", False)
    return analyze_url(url, now=NOW, **kw)


def has(res, text):
    return any(text in r for r in res.reasons)


def test_official_domain_is_clean():
    for u in ["https://www.paypal.com/signin", "https://accounts.google.com/x", "https://www.poste.tn",
              "https://www.biat.com.tn/fr"]:
        assert run(u).score == 0, u


def test_unrelated_domain_is_clean():
    assert run("https://example.com/page").score == 0
    assert run("https://team.com").score == 0  # not a steam look-alike


def test_lookalike_digit_swap():
    r = run("https://paypa1.com/login")
    assert r.score >= 50 and has(r, "Look-alike of paypal")


def test_lookalike_rn_and_typo():
    assert has(run("https://arnazon.com"), "Look-alike of amazon")
    assert has(run("https://paypol.net"), "Look-alike of paypal")


def test_brand_on_wrong_domain():
    r = run("https://paypal-secure-login.com")
    assert has(r, "not an official paypal domain")
    r = run("https://paypal.com.evil.xyz/verify")
    assert has(r, "not an official paypal domain") and has(r, ".xyz")


def test_brand_glued_to_words():
    assert has(run("https://paypalsecure.com"), "not an official paypal domain")


def test_tunisian_brand_wrong_tld():
    r = run("poste-tn.top/suivi")
    assert r.score >= 70 and has(r, "la poste") and has(r, ".top")


def test_suspicious_tld():
    r = run("https://random-site.xyz")
    assert has(r, ".xyz") and r.score == 25


def test_shortener():
    r = run("https://bit.ly/3abcde")
    assert r.score == 30 and has(r, "shortener")


def test_ip_address():
    r = run("http://192.168.1.5/login")
    assert r.score >= 45 and has(r, "IP address")
    assert has(run("http://3232235777/x"), "IP address")


def test_many_hyphens():
    r = run("https://my-secure-bank-login-tn.com")
    assert has(r, "4 hyphens")
    assert run("https://my-shop-online.com").score == 10


def test_userinfo_trick():
    assert has(run("http://paypal.com@evil.com"), "'@'")


def test_disguised_host_brand_or_domain_in_userinfo():
    for u in ["http://paypal.com@evil.com", "https://www.paypal.com:x@example.org/login",
              "https://google@example.org", "http://192.168.0.1@example.org", "http://paypal.com@1.2.3.4/x",
              "https://paypal.com@bit.ly/x"]:
        r = run(u)
        assert r.score >= 70, u
        assert r.reasons[0].startswith("disguised host: the real destination is "), u
    assert r.reasons[0].endswith("bit.ly")
    assert run("http://paypal.com@evil.com").reasons[0].endswith("is evil.com")


def test_plain_userinfo_not_treated_as_disguise():
    r = run("https://bob@example.org/inbox")
    assert r.score < 70 and not has(r, "disguised host")


def test_message_brand_mismatch():
    r = run("https://example.com/track", message_brands=["la poste"])
    assert has(r, "Message talks about la poste")
    assert run("https://www.poste.tn/track", message_brands=["la poste"]).score == 0


def test_whois_new_domain_raises_score():
    new = analyze_url("https://example.com", whois_lookup=age(2), now=NOW)
    assert new.score == 40 and has(new, "2 day")
    assert analyze_url("https://example.com", whois_lookup=age(20), now=NOW).score == 35
    assert analyze_url("https://example.com", whois_lookup=age(60), now=NOW).score == 20
    assert analyze_url("https://example.com", whois_lookup=age(200), now=NOW).score == 8


def test_whois_old_domain_no_penalty():
    assert analyze_url("https://example.com", whois_lookup=age(4000), now=NOW).score == 0


def test_whois_unknown_small_penalty():
    r = analyze_url("https://example.com", whois_lookup=lambda d: None, now=NOW)
    assert r.score == 5 and has(r, "could not be determined")


def test_whois_skipped_for_official_ip_shortener():
    def boom(domain):
        raise AssertionError("WHOIS should not be called")
    for u in ["https://paypal.com", "http://1.2.3.4", "https://bit.ly/x"]:
        analyze_url(u, whois_lookup=boom, now=NOW)


def test_score_capped_at_100():
    r = analyze_url("http://paypa1-secure-login-update.xyz", whois_lookup=age(1), now=NOW,
                    message_brands=["paypal"])
    assert r.score == 100


def test_analyze_links_takes_worst_and_handles_empty():
    r = analyze_links(["https://example.com", "http://paypa1-secure.xyz/login"], use_whois=False)
    assert r.url.startswith("http://paypa1") and r.score >= 70
    assert analyze_links([]).score == 0


def test_works_with_extractor_output():
    e = extract("Your PayPal account is limited, verify at http://paypa1-secure.xyz/login now!")
    r = analyze_links(e.urls, e.brands, use_whois=False)
    assert r.score >= 70 and r.reasons


def test_registrable():
    assert registrable("a.b.paypal.com") == "paypal.com"
    assert registrable("www.biat.com.tn") == "biat.com.tn"
