"""
train_model.py
---------------
Builds a labeled URL dataset, extracts features with
utils/feature_extractor.py, trains a RandomForestClassifier, evaluates
it, and saves the trained model to model/phishing_model.pkl.

NOTE ON THE DATASET
--------------------
This script *generates* a synthetic-but-realistic dataset
(model/dataset.csv) instead of downloading one, because the sandbox
this was built in has no network access to public dataset mirrors
(e.g. Kaggle/UCI). The generator crafts "legitimate-style" and
"phishing-style" URLs using distributions that mirror well known
real-world phishing indicators (IP-based hosts, excessive hyphens,
brand-lookalike subdomains, link shorteners, suspicious keywords,
long/high-entropy hostnames, etc.).

For a production system, swap `build_synthetic_dataset()` for a loader
that reads a real labeled dataset (e.g. PhishTank + Tranco/Alexa top
sites export) into the same two-column format: url,label
(label: 1 = phishing, 0 = legitimate), then re-run this script.
"""

import os
import sys
import random
import string

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)
import joblib

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.feature_extractor import extract_features, features_to_vector, FEATURE_NAMES

random.seed(42)
np.random.seed(42)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, "dataset.csv")
MODEL_PATH = os.path.join(BASE_DIR, "phishing_model.pkl")

LEGIT_BRANDS = [
    "google", "wikipedia", "github", "amazon", "microsoft", "apple",
    "nytimes", "bbc", "spotify", "reddit", "stackoverflow", "linkedin",
    "python", "mozilla", "cloudflare", "adobe", "dropbox", "shopify",
]
LEGIT_TLDS = ["com", "org", "net", "io", "edu", "gov", "co"]
LEGIT_PATHS = [
    "", "/", "/about", "/products", "/blog/post-1", "/docs/api",
    "/user/profile", "/search?q=weather", "/news/latest", "/help/faq",
]

PHISH_KEYWORDS = [
    "secure", "account", "update", "verify", "confirm", "banking",
    "signin", "login", "webscr", "suspend", "alert", "recover",
    "unlock", "billing", "invoice", "wallet", "support",
]
PHISH_BRAND_LOOKALIKES = [
    "paypa1", "amaz0n", "app1e", "g00gle", "faceboook", "netfliix",
    "micros0ft", "bank0famerica", "wellsfargo-secure", "chase-verify",
]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd"]


def _random_string(n, charset=string.ascii_lowercase + string.digits):
    return "".join(random.choice(charset) for _ in range(n))


def _random_ip():
    return ".".join(str(random.randint(1, 254)) for _ in range(4))


def generate_legit_url() -> str:
    brand = random.choice(LEGIT_BRANDS)
    tld = random.choice(LEGIT_TLDS)
    path = random.choice(LEGIT_PATHS)
    use_www = random.random() < 0.5
    scheme = "https"
    host = f"{'www.' if use_www else ''}{brand}.{tld}"
    return f"{scheme}://{host}{path}"


def generate_phishing_url() -> str:
    style = random.choice(["ip", "lookalike", "shortener", "subdomain_spam", "long_random"])

    if style == "ip":
        path = "/" + random.choice(["login.php", "signin", "verify/account", "secure/webscr"])
        return f"http://{_random_ip()}{path}"

    if style == "lookalike":
        brand = random.choice(PHISH_BRAND_LOOKALIKES)
        kw = random.choice(PHISH_KEYWORDS)
        suffix = random.choice(["com", "net", "info", "xyz", "top"])
        extra = _random_string(random.randint(3, 8))
        return f"http://{brand}-{kw}-{extra}.{suffix}/login"

    if style == "shortener":
        short = random.choice(SHORTENERS)
        return f"http://{short}/{_random_string(7)}"

    if style == "subdomain_spam":
        brand = random.choice(LEGIT_BRANDS)
        kw = random.choice(PHISH_KEYWORDS)
        sub_chain = ".".join(_random_string(5) for _ in range(random.randint(3, 5)))
        return f"http://{kw}.{brand}.{sub_chain}.tk/{kw}"

    # long_random - high entropy hostname, long path, many params
    host = _random_string(random.randint(15, 25))
    kw = random.choice(PHISH_KEYWORDS)
    params = "&".join(f"{_random_string(3)}={_random_string(6)}" for _ in range(3))
    return f"http://{host}-{kw}.info/{_random_string(10)}/{_random_string(8)}?{params}"


def build_synthetic_dataset(n_per_class: int = 1500) -> pd.DataFrame:
    rows = []
    for _ in range(n_per_class):
        rows.append({"url": generate_legit_url(), "label": 0})
    for _ in range(n_per_class):
        rows.append({"url": generate_phishing_url(), "label": 1})

    df = pd.DataFrame(rows).drop_duplicates(subset="url").reset_index(drop=True)
    return df


def featurize(df: pd.DataFrame) -> (pd.DataFrame, pd.Series):
    feature_rows = []
    for url in df["url"]:
        feats = extract_features(url)
        feature_rows.append(features_to_vector(feats))
    X = pd.DataFrame(feature_rows, columns=FEATURE_NAMES)
    y = df["label"]
    return X, y


def main():
    print("=" * 60)
    print("Phishing Detection - Model Training")
    print("=" * 60)

    print("\n[1/5] Generating synthetic labeled dataset...")
    df = build_synthetic_dataset(n_per_class=1500)
    df.to_csv(DATASET_PATH, index=False)
    print(f"   Saved {len(df)} rows -> {DATASET_PATH}")
    print(f"   Class balance:\n{df['label'].value_counts()}")

    print("\n[2/5] Extracting features...")
    X, y = featurize(df)

    print("\n[3/5] Splitting train/test (80/20)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("\n[4/5] Training RandomForestClassifier...")
    model = RandomForestClassifier(
        n_estimators=300,
        max_depth=12,
        min_samples_split=4,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)

    print("\n[5/5] Evaluating model...")
    y_pred = model.predict(X_test)

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    cm = confusion_matrix(y_test, y_pred)

    print(f"\nAccuracy : {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall   : {rec:.4f}")
    print(f"F1 Score : {f1:.4f}")
    print("\nConfusion Matrix (rows=actual, cols=predicted) [legit, phishing]:")
    print(cm)
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["legitimate", "phishing"]))

    feature_importance = sorted(
        zip(FEATURE_NAMES, model.feature_importances_), key=lambda x: -x[1]
    )
    print("\nTop 10 most important features:")
    for name, importance in feature_importance[:10]:
        print(f"  {name:<25s} {importance:.4f}")

    joblib.dump(model, MODEL_PATH)
    print(f"\nModel saved -> {MODEL_PATH}")

    # Persist metrics so the Flask dashboard can display them without
    # having to retrain the model at request time.
    metrics = {
        "accuracy": round(acc * 100, 2),
        "precision": round(prec * 100, 2),
        "recall": round(rec * 100, 2),
        "f1_score": round(f1 * 100, 2),
    }
    metrics_path = os.path.join(BASE_DIR, "metrics.json")
    import json
    with open(metrics_path, "w") as f:
        json.dump(metrics, f, indent=2)
    print(f"Metrics saved -> {metrics_path}")


if __name__ == "__main__":
    main()
