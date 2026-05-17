"""Phase 1 entry point: download Churn08's Kaggle phishing-email dataset,
preprocess, train a TF-IDF + LogReg pipeline, persist artifacts.

Run from the `backend/` directory:

    python train_model.py
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from app.preprocessing import clean_text

ROOT = Path(__file__).resolve().parent.parent
DATA_RAW = ROOT / "data" / "raw"
MODELS_DIR = ROOT / "models"
REPORTS_DIR = ROOT / "reports"

# Kaggle slugs to try, in order. The first one that succeeds wins.
KAGGLE_SLUG_CANDIDATES = [
    "churn08/phishing-email-dataset",
    "naserabdullahalam/phishing-email-dataset",
    "subhajournal/phishingemails",
]

# Public HuggingFace mirror of the same Kaggle phishing-email dataset
# (Phishing_Email.csv — ~52 MB, "Email Text" + "Email Type" columns).
# Used as a fallback when Kaggle credentials are not configured.
HF_MIRROR_URL = (
    "https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/"
    "resolve/main/Phishing_Email.csv"
)

# Column-name aliases — auto-detect the text + label columns in any CSV we find.
TEXT_COL_ALIASES = ("text_combined", "body", "Email Text", "email", "text", "content")
LABEL_COL_ALIASES = ("label", "Email Type", "class", "is_phishing", "target")

PREFERRED_FILES = (
    "phishing_email.csv",
    "Phishing_Email.csv",
    "phishing_emails.csv",
)


def find_existing_csvs() -> list[Path]:
    DATA_RAW.mkdir(parents=True, exist_ok=True)
    return sorted(p for p in DATA_RAW.rglob("*.csv"))


def _kaggle_available() -> tuple[bool, str]:
    """Return (ok, reason) on Kaggle CLI + credential presence."""
    try:
        subprocess.run(
            ["kaggle", "--version"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        return False, "kaggle CLI not installed"

    creds_path = Path.home() / ".kaggle" / "kaggle.json"
    if not creds_path.exists():
        return False, f"kaggle credentials missing at {creds_path}"

    return True, "ok"


def attempt_kaggle_download() -> list[Path]:
    """Try each candidate slug. Return list of CSVs landed in data/raw/."""
    ok, reason = _kaggle_available()
    if not ok:
        print(f"[warn] {reason}")
        return []

    DATA_RAW.mkdir(parents=True, exist_ok=True)
    for slug in KAGGLE_SLUG_CANDIDATES:
        print(f"[info] trying Kaggle slug: {slug}")
        try:
            subprocess.run(
                [
                    "kaggle",
                    "datasets",
                    "download",
                    "-d",
                    slug,
                    "-p",
                    str(DATA_RAW),
                    "--unzip",
                    "--force",
                ],
                check=True,
            )
            csvs = find_existing_csvs()
            if csvs:
                print(f"[info] downloaded {len(csvs)} CSV(s) from {slug}")
                return csvs
        except subprocess.CalledProcessError as exc:
            print(f"[warn] slug {slug} failed (exit {exc.returncode})")
            continue

    print("[warn] All Kaggle slug candidates failed.")
    return []


def attempt_hf_mirror_download() -> list[Path]:
    """Fallback: download the same dataset from a public HuggingFace mirror.

    The HF dataset `zefang-liu/phishing-email-dataset` mirrors the Kaggle
    phishing-email CSV (~52 MB, columns "Email Text" + "Email Type").
    """
    DATA_RAW.mkdir(parents=True, exist_ok=True)
    target = DATA_RAW / "Phishing_Email.csv"
    if target.exists() and target.stat().st_size > 1_000_000:
        return [target]

    print(f"[info] downloading dataset from HuggingFace mirror: {HF_MIRROR_URL}")
    try:
        req = urllib.request.Request(
            HF_MIRROR_URL,
            headers={"User-Agent": "phishing-detector/1.0"},
        )
        with urllib.request.urlopen(req, timeout=120) as resp, open(target, "wb") as f:
            while chunk := resp.read(1 << 20):  # 1 MB
                f.write(chunk)
        size = target.stat().st_size
        print(f"[info] saved {size / 1e6:.1f} MB to {target}")
        return [target]
    except Exception as exc:
        print(f"[error] HF mirror download failed: {exc}", file=sys.stderr)
        if target.exists():
            target.unlink(missing_ok=True)
        return []


def _pick(df: pd.DataFrame, candidates: tuple[str, ...]) -> str | None:
    lower_map = {c.lower(): c for c in df.columns}
    for cand in candidates:
        if cand in df.columns:
            return cand
        if cand.lower() in lower_map:
            return lower_map[cand.lower()]
    return None


def _normalize_label(series: pd.Series) -> pd.Series:
    if pd.api.types.is_numeric_dtype(series):
        return series.astype(int).clip(0, 1)
    mapped = series.astype(str).str.strip().str.lower().map(
        {
            "phishing email": 1,
            "phishing": 1,
            "phish": 1,
            "spam": 1,
            "1": 1,
            "true": 1,
            "yes": 1,
            "safe email": 0,
            "safe": 0,
            "ham": 0,
            "legitimate": 0,
            "legit": 0,
            "0": 0,
            "false": 0,
            "no": 0,
        }
    )
    return mapped


def load_dataset(csvs: list[Path]) -> pd.DataFrame:
    """Read every viable CSV, concatenate, return a normalized 2-col DataFrame."""
    # Prefer well-known filenames first
    ordered = []
    for pref in PREFERRED_FILES:
        for p in csvs:
            if p.name == pref:
                ordered.append(p)
    ordered.extend(p for p in csvs if p not in ordered)

    frames: list[pd.DataFrame] = []
    for path in ordered:
        try:
            df = pd.read_csv(path, low_memory=False, on_bad_lines="skip")
        except Exception as exc:  # pragma: no cover
            print(f"[warn] could not read {path.name}: {exc}")
            continue

        text_col = _pick(df, TEXT_COL_ALIASES)
        label_col = _pick(df, LABEL_COL_ALIASES)
        if not (text_col and label_col):
            print(f"[warn] skipping {path.name}: no text/label columns found")
            continue

        sub = df[[text_col, label_col]].copy()
        sub.columns = ["text", "label"]
        sub["label"] = _normalize_label(sub["label"])
        sub = sub.dropna(subset=["text", "label"])
        sub = sub[sub["text"].astype(str).str.strip().astype(bool)]
        sub["label"] = sub["label"].astype(int)
        frames.append(sub)
        print(f"[info] loaded {len(sub):>6} rows from {path.name}")

    if not frames:
        raise SystemExit("No usable CSVs found in data/raw/.")

    combined = pd.concat(frames, ignore_index=True)
    combined = combined.drop_duplicates(subset=["text"]).reset_index(drop=True)
    print(f"[info] combined dataset: {len(combined)} rows after dedupe")
    print(f"[info] class balance: {combined['label'].value_counts().to_dict()}")
    return combined


def build_pipeline() -> Pipeline:
    return Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    preprocessor=clean_text,
                    max_features=20_000,
                    ngram_range=(1, 2),
                    min_df=2,
                    sublinear_tf=True,
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    max_iter=1000,
                    C=1.0,
                    class_weight="balanced",
                    solver="liblinear",
                    random_state=42,
                ),
            ),
        ]
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--sample",
        type=int,
        default=None,
        help="Subsample N rows after loading (useful for fast smoke tests).",
    )
    args = parser.parse_args()

    csvs = find_existing_csvs()
    if not csvs:
        print("[info] no CSVs in data/raw/, attempting Kaggle download")
        csvs = attempt_kaggle_download()
    if not csvs:
        print("[info] falling back to public HuggingFace mirror")
        csvs = attempt_hf_mirror_download()
    if not csvs:
        print(
            "\n[error] Could not obtain the phishing email dataset.\n"
            "  Either:\n"
            "    (a) place a Kaggle API token at ~/.kaggle/kaggle.json (chmod 600), or\n"
            "    (b) manually download a phishing-email CSV into data/raw/, or\n"
            "    (c) check your internet connection so the HuggingFace mirror can be reached.",
            file=sys.stderr,
        )
        return 2

    df = load_dataset(csvs)
    if args.sample and len(df) > args.sample:
        df = df.sample(n=args.sample, random_state=42).reset_index(drop=True)
        print(f"[info] subsampled to {len(df)} rows")

    X = df["text"].astype(str).tolist()
    y = df["label"].astype(int).to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )

    pipeline = build_pipeline()
    print("[info] fitting pipeline...")
    pipeline.fit(X_train, y_train)

    y_pred = pipeline.predict(X_test)
    y_proba = pipeline.predict_proba(X_test)[:, list(pipeline.classes_).index(1)]

    metrics = {
        "n_train": int(len(X_train)),
        "n_test": int(len(X_test)),
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision": float(precision_score(y_test, y_pred)),
        "recall": float(recall_score(y_test, y_pred)),
        "f1": float(f1_score(y_test, y_pred)),
        "roc_auc": float(roc_auc_score(y_test, y_proba)),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "classes": [int(c) for c in pipeline.classes_],
    }

    print("\n=== Hold-out metrics ===")
    for k, v in metrics.items():
        print(f"  {k}: {v}")
    print("\nClassification report:\n" + classification_report(y_test, y_pred))

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    joblib.dump(pipeline, MODELS_DIR / "phishing_pipeline.joblib")
    joblib.dump(pipeline.named_steps["tfidf"], MODELS_DIR / "tfidf_vectorizer.joblib")
    joblib.dump(pipeline.named_steps["clf"], MODELS_DIR / "classifier.joblib")

    phish_idx = int(np.where(pipeline.classes_ == 1)[0][0])
    label_map = {
        "phishing_class_index": phish_idx,
        "classes": ["legit" if c == 0 else "phishing" for c in pipeline.classes_],
    }
    (MODELS_DIR / "label_map.json").write_text(json.dumps(label_map, indent=2))

    (REPORTS_DIR / "phase1_metrics.json").write_text(json.dumps(metrics, indent=2))

    print(f"\n[ok] saved artifacts to {MODELS_DIR}")
    print(f"[ok] metrics to {REPORTS_DIR / 'phase1_metrics.json'}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
