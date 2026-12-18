from scamcheck.extractor import extract


def test_url_and_brand():
    e = extract("Your PayPal account is limited, verify at http://paypa1-secure.xyz/login now!")
    assert e.urls == ["http://paypa1-secure.xyz/login"]
    assert "paypal" in e.brands
    assert e.language == "en"


def test_french_tunisian_phone():
    e = extract("Bonjour, votre colis La Poste est bloqué, cliquez: poste-tn.top/suivi ou appelez 22 123 456")
    assert e.language == "fr"
    assert "poste-tn.top/suivi" in e.urls
    assert "22123456" in e.phones
    assert "la poste" in e.brands


def test_arabic():
    e = extract("تم تعليق حسابك في البريد، اضغط www.poste-verif.com")
    assert e.language == "ar"
    assert e.urls == ["www.poste-verif.com"]


def test_clean_message():
    e = extract("Salut, on se voit demain ?")
    assert e.urls == [] and e.phones == [] and e.brands == []
