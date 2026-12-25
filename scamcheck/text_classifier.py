"""Phase 3: score the wording of a message 0-100 (TF-IDF + logistic regression).

score("...") -> TextResult(score, words), or None while no model is trained.
Train with:  python -m scamcheck.train --download
"""
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "text_model.joblib"


@dataclass
class TextResult:
    score: int
    words: list = field(default_factory=list)  # words that pushed the score up the most


def build_pipeline() -> Pipeline:
    features = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True)),
        # character pieces help with Arabic, French and Tunisian spelling variants
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True)),
    ])
    return Pipeline([
        ("features", features),
        ("clf", LogisticRegression(C=10, class_weight="balanced", max_iter=2000)),
    ])


@lru_cache(maxsize=1)
def load_model(path: Path = MODEL_PATH):
    # Only load model files you trained yourself: joblib files can run code.
    return joblib.load(path) if Path(path).exists() else None


def score_with(model: Pipeline, text: str, top: int = 5) -> TextResult:
    features = model.named_steps["features"]
    word = dict(features.transformer_list)["word"]
    row = word.transform([text])
    names = word.get_feature_names_out()
    coefs = model.named_steps["clf"].coef_[0][: len(names)]  # word features come first
    pushes = sorted(((value * coefs[i], names[i]) for i, value in zip(row.indices, row.data)), reverse=True)
    probability = model.predict_proba([text])[0][list(model.classes_).index("scam")]
    return TextResult(score=round(probability * 100), words=[str(n) for v, n in pushes[:top] if v > 0])


def score(text: str):
    model = load_model()
    return score_with(model, text) if model is not None else None
