# CNS Layers — Cryptography & Network Security

This document explains every CNS-themed layer added in Phases 6-13 of
`prompts2.md`, the relevant RFCs / specifications, and the exact heuristic
weights used to score them. The layers are aggregated by
`backend/app/decision_engine.py::evaluate_email`.

## Final-score blend (Phase 12)

The Hybrid Decision Engine produces a final score in `[0, 100]`. Each layer
emits a sub-score in `[0, 100]` (normalised), then the final score is the
weighted average:

| Layer        | Symbol         | Default weight | Notes |
|--------------|----------------|---------------:|-------|
| ML classifier (TF-IDF + LR / NB) | `ml`         | 15 | Baseline Phase 1 model. Tunable via `W_ML` env var. |
| Behavioural heuristics            | `behavioral` | 10 | Phase 2 social-engineering signals. |
| URL structural analysis           | `url`        | 10 | Phase 2 URL heuristics (IP URL, HTTP, anchor mismatch, …). |
| TLS / X.509 inspection            | `tls`        | 15 | Phase 6. |
| Certificate Transparency          | `ct`         | 15 | Phase 7. |
| DNS + WHOIS + DNSSEC              | `domain`     | 15 | Phase 8. |
| Homograph & typosquat             | `homograph`  | 10 | Phase 9. |
| Mail header forensics             | `header`     | 8  | Phase 10. |
| Threat intel (VT / GSB)           | `threat`     | 2  | Phase 11; degrades gracefully if no API keys. |
| **Total**                         |              | **100** | |

Override any weight by setting `W_<LAYER>` in the environment (e.g.
`W_TLS=20`). Layer sub-scores are emitted in `layer_scores` and the
weighted contributions in `weighted_contributions` so the React dashboard can
render a stacked-bar Explainable-AI view.

Classification thresholds:

* `phishing`     when `final_score >= 70`
* `suspicious`  when `final_score >= 40`
* `legitimate` otherwise

---

## Phase 6 — TLS / X.509 inspection
`backend/app/cns/tls_inspector.py`

Opens a TLS connection on port 443, extracts the peer certificate chain via
`getpeercert(binary_form=True)`, and parses each cert with
`cryptography.x509`. Validates the chain against the system trust store
(`ssl.create_default_context()`), checks the hostname against CN and the
Subject Alternative Names (RFC 6125 wildcard rules), best-effort OCSP using
`cryptography.x509.ocsp` (RFC 6960), and consults the Chromium HSTS preload
list (RFC 6797) cached under `backend/app/cns/data/hsts_preload.json`.

Relevant standards: **RFC 5280** (X.509), **RFC 6125** (hostname validation),
**RFC 6960** (OCSP), **RFC 6797** (HSTS), **RFC 8446** (TLS 1.3).

Heuristic weights (see `TLS_WEIGHTS` constant):

| Finding | Points |
|---|---:|
| `no_tls_connection`       | 100 |
| `chain_verify_failed`     |  80 |
| `hostname_mismatch`       |  80 |
| `ocsp_revoked`            | 100 |
| `ocsp_unknown`            |  20 |
| `expired`                 | 100 |
| `not_yet_valid`           |  90 |
| `weak_signature_sha1`     |  80 |
| `weak_signature_md5`      | 100 |
| `weak_key_size`           |  70 |
| `cert_age_under_7d`       |  50 |
| `cert_age_under_30d`      |  20 |
| `free_ca`                 |  20 |
| `hsts_preload_http`       | 100 |
| `missing_san`             |  10 |
| `self_signed`             |  60 |

Sub-score = `min(100, sum of triggered weights)`.

## Phase 7 — Certificate Transparency
`backend/app/cns/ct_analyzer.py`

Queries `https://crt.sh/?q=<domain>&output=json` (an aggregator over
RFC 6962 CT logs), summarises certificate counts and recent issuers, and
performs **look-alike searches** against a curated brand list using
`rapidfuzz.distance.Levenshtein`. Results are cached on disk (default TTL
6 hours) keyed by SHA-256 of the request URL.

Standards: **RFC 6962** (Certificate Transparency), **RFC 9162** (CTv2).

Score drivers:

* Most-recent cert age `< 24 h` ⇒ +60 sub-score (fresh cert is a known
  precursor for phishing infrastructure).
* Most-recent cert age `< 7 d`  ⇒ +30 sub-score.
* All recent issuers come from a free-CA shortlist ⇒ +10.
* Each fresh look-alike domain detected ⇒ +10 (clamped at +80).

## Phase 8 — DNS + WHOIS + DNSSEC
`backend/app/cns/domain_intel.py`

Wraps `dnspython` and `python-whois`. Pulls A / AAAA / MX / NS / TXT / SOA
records, infers SPF (RFC 7208) and DMARC (RFC 7489) presence, and validates
DNSSEC (RFC 4033-4035) when DNSKEY + RRSIG are present. WHOIS results are
cached for 24 hours because the upstream registries are slow and
rate-limited; any single lookup error is captured in the result dict rather
than raised.

Score drivers:

| Signal | Points |
|---|---:|
| Domain age `< 7 d` | +60 |
| Domain age `< 30 d` | +40 |
| Domain age `< 90 d` | +20 |
| Missing MX (and the message claims a brand) | +20 |
| Missing MX (otherwise) | +10 |
| Missing DMARC on a brand-claiming domain | +25 |
| DNSSEC `signed_but_invalid` | +30 |
| DNSSEC `unsigned` | +5 |
| WHOIS privacy proxy detected | +5 |

## Phase 9 — Homograph & typosquat
`backend/app/cns/homograph.py`

Three pieces:

* `decode_punycode(domain)` — IDNA encode / decode via the `idna` package
  (RFC 5891). Yields `{ascii, unicode, is_idn, labels}`.
* `detect_mixed_script(label)` — derives the Unicode script for each
  character using `unicodedata.name`. Latin + any other script in the same
  label is a near-certain homograph attack.
* `TyposquatDetector.score_domain` — Levenshtein distance to a curated
  brand list (`backend/app/cns/data/brands.json`).

Score drivers (max-taken, not summed):

| Signal | Points |
|---|---:|
| Mixed script    | +90 |
| Punycode IDN    | +50 |
| Typosquat (dist 1-2) or substring containment | +60 |
| Suspicious TLD (combined) | +10 |

## Phase 10 — Mail header forensics
`backend/app/cns/header_forensics.py`

Parses the raw RFC 5322 message with `email.message_from_string(... policy=default)`.
Builds the Received chain (RFC 5321 §4.4) in chronological order, consumes
**only** the Authentication-Results header (RFC 8601) added by a trusted
recipient MTA, and extracts SPF (RFC 7208), DKIM (RFC 6376) and DMARC
(RFC 7489) verdicts. Flags `From`-vs-`Reply-To` mismatches and
display-name brand spoofs.

Score drivers:

| Signal | Points |
|---|---:|
| `dmarc=fail`                 | +90 |
| `dmarc=none` on brand sender | +50 |
| `dkim=fail` / `spf=fail`     | +20 each |
| Display-name brand spoof     | +80 |
| From ↔ Reply-To mismatch     | +40 |
| Missing Auth-Results on brand sender | +30 |
| Timestamp skew > 1 h         | +10 |
| No Received chain at all     | +20 |

## Phase 11 — Threat intelligence
`backend/app/cns/threat_intel.py`

Optional lookups against VirusTotal (v3) and Google Safe Browsing. Reads
API keys from `VIRUSTOTAL_API_KEY` and `GOOGLE_SAFE_BROWSING_KEY`. URL
canonicalisation lowercases scheme + host and strips fragments. Without
keys the layer reports `unavailable` and contributes 0 to the score —
the rest of the pipeline keeps working.

Score drivers: any `detected` verdict from a trusted feed maxes the
sub-score at 100.

## Phase 13 — Storage & API hardening
`backend/app/security.py` + `backend/app/main.py` + `backend/app/db/models.py`

* **AES-256-GCM** (NIST SP 800-38D) for `email_text`, `html_content`, and
  `raw_headers`. Each record uses a freshly-generated 12-byte nonce; the
  16-byte authentication tag is stored alongside the ciphertext. The 32-byte
  key is loaded from `STORAGE_KEY_HEX` or generated on first boot.
* **HMAC-SHA-256** (FIPS 198-1) over the canonical JSON of each record
  (sorted keys, no whitespace) stored in the `mac` column. On read, the MAC
  is recomputed and `tampered: true` is set if it does not match.
* **JWT RS256** (RFC 7515 / 7517 / 7519) for authentication. Key pair
  generated under `backend/app/cns/data/keys/`. JWKS exposed at
  `GET /api/v1/jwks` (RFC 7517).
* **bcrypt** password hashing (cost 12) for the demo login endpoint.

---

## RFC cross-reference

* RFC 5280 — X.509 certificates
* RFC 5321 — SMTP (Received header semantics)
* RFC 5322 — Internet Message Format
* RFC 5891 — IDNA 2008
* RFC 6125 — TLS hostname verification
* RFC 6376 — DKIM
* RFC 6797 — HSTS
* RFC 6960 — OCSP
* RFC 6962 / 9162 — Certificate Transparency
* RFC 7208 — SPF
* RFC 7489 — DMARC
* RFC 7515 / 7517 / 7519 — JOSE / JWK / JWT
* RFC 8446 — TLS 1.3
* RFC 8601 — Authentication-Results header
* FIPS 198-1 — HMAC
* NIST SP 800-38D — GCM
