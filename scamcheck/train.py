"""Train the text classifier and print how good it is.

    python -m scamcheck.train --download   # first time: fetches the SMS Spam Collection
    python -m scamcheck.train
"""
import argparse
import csv
import urllib.request
from pathlib import Path

import joblib
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from scamcheck.text_classifier import MODEL_PATH, build_pipeline

ROOT = Path(__file__).resolve().parent.parent
SEED = ROOT / "data" / "tunisian_seed.csv"
SMS = ROOT / "data" / "raw" / "sms.tsv"
SMS_URL = "https://raw.githubusercontent.com/justmarkham/pycon-2016-tutorial/master/data/sms.tsv"


def read_seed(path: Path = SEED) -> list:
    with open(path, encoding="utf-8", newline="") as f:
        return [(r["text"], r["label"]) for r in csv.DictReader(f)]


def read_sms(path: Path = SMS) -> list:
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            label, _, text = line.rstrip("\n").partition("\t")
            if text:
                rows.append((text, "scam" if label == "spam" else "ok"))
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--download", action="store_true", help="fetch the SMS dataset first")
    args = parser.parse_args()

    if args.download:
        SMS.parent.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve(SMS_URL, SMS)
    if not SMS.exists():
        raise SystemExit("No SMS dataset. Run: python -m scamcheck.train --download")

    rows = dict(read_sms() + read_seed())  # dict removes duplicate messages
    texts, labels = list(rows), list(rows.values())
    x_train, x_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.2, stratify=labels, random_state=42)

    model = build_pipeline().fit(x_train, y_train)
    predicted = model.predict(x_test)
    print(f"{len(texts)} messages ({labels.count('scam')} scam/spam), tested on {len(x_test)}")
    print(classification_report(y_test, predicted, digits=3))
    print("Confusion matrix (rows = real, columns = predicted: ok, scam)")
    print(confusion_matrix(y_test, predicted, labels=["ok", "scam"]))

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(build_pipeline().fit(texts, labels), MODEL_PATH)  # final model uses everything
    print(f"Saved {MODEL_PATH}")


if __name__ == "__main__":
    main()
