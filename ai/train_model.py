"""Train the spam model.

Usage:
    python -m ai.train_model path/to/dataset.csv

Dataset: two columns, label (spam/ham or 1/0) and text. Works with the
classic "SMS Spam Collection" (tab separated: label<TAB>text) and with
CSV files that have a header such as v1,v2 or label,text.
"""
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline

from ai.spam_model import MODEL_PATH


def load_dataset(path):
    sep = "\t" if Path(path).suffix.lower() in (".tsv", ".txt") else ","
    try:
        df = pd.read_csv(path, sep=sep, encoding="latin-1")
    except Exception:
        df = pd.read_csv(path, sep=sep, encoding="latin-1", header=None)
    df = df.iloc[:, :2]
    df.columns = ["label", "text"]
    df = df.dropna()
    df["label"] = df["label"].astype(str).str.lower().map(
        {"spam": 1, "ham": 0, "1": 1, "0": 0, "phishing": 1, "legitimate": 0, "safe": 0}
    )
    return df.dropna()


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    df = load_dataset(sys.argv[1])
    print(f"Loaded {len(df)} messages ({int(df.label.sum())} spam).")

    X_train, X_test, y_train, y_test = train_test_split(
        df["text"], df["label"].astype(int), test_size=0.2, random_state=42, stratify=df["label"]
    )
    model = make_pipeline(
        TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=2, stop_words="english"),
        LogisticRegression(max_iter=1000, class_weight="balanced"),
    )
    model.fit(X_train, y_train)
    print(classification_report(y_test, model.predict(X_test), target_names=["ham", "spam"]))

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    print(f"Model saved to {MODEL_PATH}")


if __name__ == "__main__":
    main()
