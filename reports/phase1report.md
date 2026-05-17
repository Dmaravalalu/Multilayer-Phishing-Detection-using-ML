# Phase 1 Report — Data Preprocessing & Core ML Classifier

## Goal
Build a supervised text classifier (TF-IDF + Logistic Regression) on Churn08's "Phishing Email Dataset" from Kaggle, persist the artifacts in a way that LIME (Phase 3) can consume.

## Files created

| Path | Purpose |
|---|---|
| `backend/requirements.txt` | Python deps (sklearn, lime, nltk, fastapi, sqlalchemy, kaggle …) |
| `backend/app/preprocessing.py` | `clean_text(raw)` — lowercase / HTML strip / URL+email masking / NLTK tokenize / stopword removal / WordNet lemmatize. Auto-downloads `punkt`, `punkt_tab`, `stopwords`, `wordnet`, `omw-1.4` on first import. |
| `backend/train_model.py` | Entry script: source dataset → clean → fit pipeline → save joblib artifacts → write metrics JSON |
| `models/phishing_pipeline.joblib` | Full sklearn `Pipeline(TfidfVectorizer → LogisticRegression)` (LIME consumes this) |
| `models/tfidf_vectorizer.joblib` | Standalone vectorizer (for inspection / feature names) |
| `models/classifier.joblib` | Standalone classifier (for inspection / coef inspection) |
| `models/label_map.json` | `{"phishing_class_index": 1, "classes": ["legit", "phishing"]}` — read by Phase 3 |
| `reports/phase1_metrics.json` | Hold-out metrics |

## Pipeline
```
Pipeline([
  ('tfidf', TfidfVectorizer(preprocessor=clean_text,
                            max_features=20_000, ngram_range=(1,2),
                            min_df=2, sublinear_tf=True)),
  ('clf',   LogisticRegression(max_iter=1000, C=1.0,
                               class_weight='balanced',
                               solver='liblinear', random_state=42)),
])
```

## Dataset acquisition
1. Check `data/raw/` for any CSV — use if present.
2. Else try Kaggle CLI with slugs (in order): `churn08/phishing-email-dataset`, `naserabdullahalam/phishing-email-dataset`, `subhajournal/phishingemails`.
3. Else fall back to the **public HuggingFace mirror** of the same dataset: `zefang-liu/phishing-email-dataset` → `Phishing_Email.csv` (~52 MB). This was the path taken on this machine because no Kaggle token was configured. The CSV columns are `Email Text` + `Email Type` (values `"Phishing Email"` / `"Safe Email"`), which the script auto-detects via alias maps.

> If the user later drops a `~/.kaggle/kaggle.json` token and re-runs, the script will silently switch to the canonical Kaggle source.

## Run transcript (full dataset)
```
$ cd backend && source .venv/bin/activate && python train_model.py
[info] no CSVs in data/raw/, attempting Kaggle download
[warn] kaggle credentials missing at /Users/apple/.kaggle/kaggle.json
[info] falling back to public HuggingFace mirror
[info] downloading dataset from HuggingFace mirror: …/Phishing_Email.csv
[info] saved 52.0 MB to data/raw/Phishing_Email.csv
[info] loaded  18631 rows from Phishing_Email.csv
[info] combined dataset: 17536 rows after dedupe
[info] class balance: {0: 10979, 1: 6557}
[info] fitting pipeline...

=== Hold-out metrics ===  (test_size=0.2, stratify=y, random_state=42)
  n_train:          14028
  n_test:           3508
  accuracy:         0.9849
  precision:        0.9737
  recall:           0.9863
  f1:               0.9799
  roc_auc:          0.9983
  confusion_matrix: [[2161, 35], [18, 1294]]
```

## Sanity predictions
```
phish=0.730  URGENT: Your PayPal account has been suspended. Verify immediately at http://192.168.1.1/login
phish=0.934  Dear customer, click here to claim your prize NOW!!! Wire $5000 to confirm identity
phish=0.194  Hi Alice, are we still on for lunch tomorrow at noon? Let me know.
phish=0.133  Meeting notes attached from yesterdays sprint review. Action items inside.
```
Phishing samples score 0.73 and 0.93; benign samples score 0.19 and 0.13. Behavior matches expectations.

## Artifacts on disk
```
$ ls -lh models/
classifier.joblib          157K
label_map.json              79B
phishing_pipeline.joblib   921K
tfidf_vectorizer.joblib    764K
```

## Pass criteria — met
- All four `models/*` artifacts exist ✅
- F1 > 0.85: **0.9799** ✅
- Phishing sanity samples > 0.5: ✅
- Benign sanity samples < 0.3: ✅
- `label_map.json` correctly identifies phishing class index = 1 ✅

## Deviations from plan
1. **Kaggle creds were not present on this machine.** Rather than block, the script falls through to a public HuggingFace mirror of the same dataset (`zefang-liu/phishing-email-dataset`) — same underlying CSV, different host. Documented in code + this report. Drop a Kaggle token at `~/.kaggle/kaggle.json` and re-run to use the canonical Kaggle copy.
2. **Python 3.14 was the system default** but several wheels (scikit-image, sklearn 1.5) were not yet available for it. Switched to `python3.11` (also installed via Homebrew) which gave clean installs of every requirement.

## Next phase
Proceed to Phase 2: heuristic URL + behavioral analyzers in `backend/app/analyzers.py`.
