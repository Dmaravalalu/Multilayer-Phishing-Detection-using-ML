# Multi-Layer Phishing Detection with Explainable AI

A FastAPI + React application that scores emails for phishing risk using three layers — a TF-IDF + Logistic Regression text classifier, a URL/domain heuristic analyzer, and a behavioral heuristic analyzer — then blends them into a single 0-100 score and explains the ML decision with LIME.

## Layout

```
backend/      Python: training script, FastAPI app, analyzers, decision engine
models/       Persisted joblib pipeline + vectorizer + classifier + label_map.json
data/raw/     Kaggle dataset CSVs (gitignored)
reports/      Per-phase verification reports
frontend/     Vite + React + Tailwind UI
```

## Prerequisites

- Python 3.11+
- Node.js 18+
- A Kaggle API token at `~/.kaggle/kaggle.json` (chmod 600) for Phase 1's dataset download

## One-time setup

```bash
# Backend
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -c "import nltk; [nltk.download(r, quiet=True) for r in ('punkt','punkt_tab','stopwords','wordnet')]"

# Train the model (Phase 1)
python train_model.py

# Frontend
cd ../frontend
npm install
```

## Run

```bash
# Terminal 1 — backend
cd backend && source .venv/bin/activate
uvicorn app.main:app --reload --port 8000

# Terminal 2 — frontend
cd frontend && npm run dev
# Open http://localhost:5173
```

## Phase reports

Each phase's verification artifacts live in `reports/phase{1..5}report.md`.

## Notes

- **Database:** SQLite by default at `backend/scan_history.db`. Swap via `DATABASE_URL` env var.
- **NLTK downloads:** First-time imports fetch `punkt`, `stopwords`, `wordnet` over the network.
- **Production:** No auth / rate limiting in v1 — local dev scope only.
