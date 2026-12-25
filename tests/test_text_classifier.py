from scamcheck.text_classifier import build_pipeline, score_with
from scamcheck.train import read_seed

texts, labels = zip(*read_seed())
model = build_pipeline().fit(texts, labels)


def test_scam_wording_scores_higher_than_normal():
    scam = score_with(model, "Vous avez gagné un cadeau, cliquez sur ce lien")
    ok = score_with(model, "On se voit demain en cours ?")
    assert scam.score > ok.score
    assert 0 <= ok.score <= 100 and 0 <= scam.score <= 100


def test_top_words_come_from_the_message():
    text = "rbaht cadeau, ab3athli el code"
    words = score_with(model, text).words
    assert words and all(w.split()[0] in text for w in words)
