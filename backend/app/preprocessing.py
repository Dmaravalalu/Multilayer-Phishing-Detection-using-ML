"""Text preprocessing shared by Phase 1 (training) and Phase 3 (inference / LIME).

The same `clean_text` function is plugged into the TF-IDF vectorizer's
`preprocessor=` argument so that LIME's perturbed strings flow through
identical cleaning at explain time.
"""
from __future__ import annotations

import re
from functools import lru_cache

import nltk
from nltk.corpus import stopwords, wordnet
from nltk.stem import WordNetLemmatizer
from nltk.tokenize import word_tokenize

_NLTK_RESOURCES = ("punkt", "punkt_tab", "stopwords", "wordnet", "omw-1.4")


def ensure_nltk_resources() -> None:
    """Idempotently download NLTK corpora the first time they're needed."""
    for resource in _NLTK_RESOURCES:
        try:
            if resource in ("punkt", "punkt_tab"):
                nltk.data.find(f"tokenizers/{resource}")
            elif resource in ("stopwords",):
                nltk.data.find(f"corpora/{resource}")
            else:
                nltk.data.find(f"corpora/{resource}")
        except LookupError:
            nltk.download(resource, quiet=True)


ensure_nltk_resources()


@lru_cache(maxsize=1)
def _stopwords() -> set[str]:
    return set(stopwords.words("english"))


@lru_cache(maxsize=1)
def _lemmatizer() -> WordNetLemmatizer:
    # Touch wordnet so the corpus is initialized on the worker process
    _ = wordnet.ensure_loaded()
    return WordNetLemmatizer()


_HTML_RE = re.compile(r"<[^>]+>")
_URL_RE = re.compile(r"https?://\S+|www\.\S+")
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9_\s]+")
_WS_RE = re.compile(r"\s+")


def clean_text(raw: str) -> str:
    """Lowercase, strip HTML, mask URLs/emails, drop non-alnum, tokenize,
    drop stopwords, lemmatize, rejoin."""
    if not isinstance(raw, str):
        raw = "" if raw is None else str(raw)

    text = raw.lower()
    text = _HTML_RE.sub(" ", text)
    text = _URL_RE.sub(" __url__ ", text)
    text = _EMAIL_RE.sub(" __email__ ", text)
    text = _NON_ALNUM_RE.sub(" ", text)
    text = _WS_RE.sub(" ", text).strip()

    if not text:
        return ""

    tokens = word_tokenize(text)
    sw = _stopwords()
    lem = _lemmatizer()
    cleaned = [
        lem.lemmatize(tok)
        for tok in tokens
        if tok not in sw and len(tok) > 1
    ]
    return " ".join(cleaned)
