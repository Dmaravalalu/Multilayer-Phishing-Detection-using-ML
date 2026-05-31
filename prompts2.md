Act as the same expert Full-Stack Software Engineer and Cybersecurity Machine Learning Architect from `prompts.md`. We are now extending the multi-layer Phishing Detection Web Application from `projectdesc.md` and `prompts.md` to add substantial Cryptography and Network Security (CNS) depth. The five phases in `prompts.md` (NLP/ML, URL+Behavioural analyzers, Hybrid Decision Engine + XAI, FastAPI backend, React frontend) are the **baseline** and must remain functional. The eight new phases below add CNS layers on top, integrate them into the existing Decision Engine, and surface them in the existing React dashboard.

The new layers being added are:

1. **TLS / X.509 certificate inspection** of every URL extracted from the email (chain validation, issuer, age, signature algorithm, OCSP, HSTS preload).
2. **Certificate Transparency log analysis** via `crt.sh` (detect freshly issued certificates and look-alike brand domains).
3. **DNS + WHOIS domain intelligence** (domain age, MX presence, NS reputation, DNSSEC status).
4. **Homograph and typosquat detection** (Punycode decoding, mixed-script labels, Levenshtein distance to a brand list).
5. **Mail header forensics** (Received-chain parsing, Authentication-Results consumption for SPF / DKIM / DMARC verdicts, From-vs-Reply-To, display-name spoof).
6. **Hash-based threat intelligence** (SHA-256 attachments / URLs, optional VirusTotal / PhishTank lookups).
7. **Secure storage and API hardening** (AES-256-GCM at rest, HMAC-SHA-256 record integrity, JWT (RS256) authentication, bcrypt / Argon2 if user accounts are added).
8. **Updated Decision Engine and React dashboard** that consume and visualise the new layers alongside the existing ML / behavioural / URL layers.

For every phase below: provide the exact production-ready code, file names, directory paths, dependency list (`pip install` line), and a short explanation of how the new module plugs into the existing project. Where a new layer changes an existing file from `prompts.md`, show the **diff or full replacement**, not a vague "add this here" instruction. Treat the existing project root layout as:

```
phishing-detector/
├── backend/
│   ├── main.py                  # from prompts.md Phase 4
│   ├── decision_engine.py       # from prompts.md Phase 3 (will be extended)
│   ├── analyzers.py             # from prompts.md Phase 2 (will be extended)
│   ├── train_model.py           # from prompts.md Phase 1
│   ├── models/                  # serialized ML artifacts
│   └── db.py                    # SQLAlchemy / SQLModel setup
└── frontend/
    └── src/components/Dashboard.jsx   # from prompts.md Phase 5 (will be extended)
```

New modules added by this document will live under `backend/cns/` so they can be imported cleanly from the existing `decision_engine.py`.

---

### PHASE 6: TLS / X.509 Certificate Inspection Module

1. Create `backend/cns/tls_inspector.py`. Implement a class `TLSInspector` that, given a URL, opens a TLS connection to the host on port 443 using `ssl` + `socket` (with a configurable timeout), retrieves the peer certificate chain via `getpeercert(binary_form=True)`, and parses each certificate with `cryptography.x509`.
2. From the parsed leaf certificate, extract: `issuer_common_name`, `subject_common_name`, `subject_alt_names`, `not_before`, `not_after`, `age_days`, `days_until_expiry`, `signature_hash_algorithm`, `public_key_algorithm`, `public_key_size`, `serial_number_hex`, `sha256_fingerprint`.
3. Validate the chain against the system trust store using `ssl.create_default_context()` (capture verification errors instead of raising).
4. Implement a helper `check_hostname_match(cert, hostname)` that confirms the hostname matches CN or any SAN (use `ssl.match_hostname` or manual wildcard matching).
5. Implement optional `check_ocsp_status(cert, issuer_cert)` using `cryptography.x509.ocsp` &mdash; return `good`, `revoked`, `unknown`, or `unavailable`. This call must be best-effort with a hard timeout and must never crash the pipeline.
6. Implement `check_hsts_preload(domain)` that consults a locally cached copy of the Chromium HSTS preload list (provide a small loader that downloads `transport_security_state_static.json` on first run and caches it under `backend/cns/data/`).
7. Expose a single high-level method `inspect(url) -> dict` that returns a structured payload with all of the above plus a numeric sub-score in `[0, 100]` (heuristics: cert age &lt; 7 days adds significant risk, free-CA issuer adds moderate risk, signature SHA-1 or weak key adds high risk, OCSP `revoked` is maximum risk, HTTP link to a preload-list domain is maximum risk). Document the exact weights in a module-level constant `TLS_WEIGHTS`.
8. Include a `__main__` block that lets the module be run directly against a single URL for manual testing: `python -m backend.cns.tls_inspector https://example.com`.

Dependencies: `cryptography`, `requests`.

---

### PHASE 7: Certificate Transparency Log Analysis

1. Create `backend/cns/ct_analyzer.py`. Implement a class `CTAnalyzer` that queries `https://crt.sh/?q={domain}&output=json` and returns structured results.
2. Implement a method `lookup_domain(domain) -> dict` that returns: `total_certs`, `first_seen_iso`, `most_recent_cert_iso`, `most_recent_cert_age_hours`, `recent_issuers` (list of CA names), and `recent_san_set` (deduplicated set of SANs across recent certs).
3. Implement a method `find_lookalikes(brand, max_distance=2, days_back=30) -> list[dict]`. This must query `crt.sh` with a wildcard pattern (e.g. `%paypal%`) and return only certificates issued in the last `days_back` days whose registered domain is within Levenshtein distance `max_distance` of `brand.tld`. Each result must include `domain`, `issued_iso`, `age_hours`, `issuer`, `edit_distance`.
4. Implement local on-disk caching (`backend/cns/data/ct_cache/`) keyed by query hash, with a configurable TTL (default 6 hours), so repeated scans of the same brand do not hammer crt.sh.
5. Provide a curated brand list `BRANDS = ["paypal", "google", "microsoft", "apple", "amazon", "netflix", "facebook", "instagram", "linkedin", "chase", "hsbc", ...]` at the top of the module, loadable from a JSON file in `backend/cns/data/brands.json` so it is easy to extend.
6. Expose a high-level method `analyze(domains: list[str]) -> dict` that, for each input domain, runs `lookup_domain` and also runs `find_lookalikes` against the brand list if the input domain itself looks like a lookalike. Output includes a numeric sub-score in `[0, 100]` driven by: most-recent-cert age &lt; 24 hours, presence of look-alike matches against brands, free-CA dominance.
7. Use the standard library `python-Levenshtein` (or `rapidfuzz`) for distance computation.

Dependencies: `requests`, `rapidfuzz`.

---

### PHASE 8: DNS &amp; WHOIS Domain Intelligence

1. Create `backend/cns/domain_intel.py`. Implement a class `DomainIntel` that wraps `dnspython` and `python-whois`.
2. Implement `lookup_dns(domain) -> dict` returning: `a_records`, `aaaa_records`, `mx_records`, `ns_records`, `txt_records`, `soa_record`, `has_spf` (boolean derived from TXT records), `has_dmarc` (separate TXT lookup at `_dmarc.{domain}`), `min_ttl_seconds`, `error` (if any).
3. Implement `lookup_whois(domain) -> dict` returning: `registrar`, `creation_date_iso`, `expiry_date_iso`, `updated_date_iso`, `age_days`, `registrant_country`, `privacy_proxy_detected` (boolean inferred from registrant email / name keywords).
4. Implement `check_dnssec(domain) -> dict` returning one of `signed_and_validated`, `signed_but_invalid`, `unsigned`, or `error`. Use `dnspython` to fetch `DNSKEY` and `RRSIG` records and `dns.dnssec.validate`.
5. Implement `analyze(domain) -> dict` that runs all three and produces a sub-score in `[0, 100]`. Weighting: domain age &lt; 30 days is the dominant signal; missing MX on a domain that claims to send mail is a strong signal; missing DMARC for a domain claiming to be a major brand is a moderate signal; DNSSEC unsigned is a mild signal.
6. Cache WHOIS results locally to disk for 24 hours &mdash; WHOIS APIs are slow and often rate-limited.
7. Add a graceful-degradation path: if any single lookup fails, log the error and continue. The pipeline must never crash because WHOIS returned malformed data.

Dependencies: `dnspython`, `python-whois`.

---

### PHASE 9: Homograph &amp; Typosquat Detection

1. Create `backend/cns/homograph.py`. Implement two pure functions and one class.
2. Function `decode_punycode(domain) -> dict` returns `{ "ascii": "...", "unicode": "...", "is_idn": bool, "labels": [...] }`. Use `idna.decode` and `idna.encode`.
3. Function `detect_mixed_script(label) -> dict` returns `{ "is_mixed": bool, "scripts": ["Latin", "Cyrillic", ...] }`. Use `unicodedata.name` to derive the script of each character, or the `unicodedata2`/`uniseg` package if needed. Latin + any other script in the same label is a near-certain phishing indicator.
4. Class `TyposquatDetector`. Constructor takes a brand list (re-use `backend/cns/data/brands.json` from Phase 7). Expose `score_domain(domain) -> dict` returning `{ "closest_brand": "...", "edit_distance": int, "is_suspect": bool, "punycode_alert": bool, "mixed_script_alert": bool }`. Use `rapidfuzz.distance.Levenshtein.distance` for the edit-distance check.
5. Expose a top-level `analyze(domains: list[str]) -> dict` that returns per-domain findings plus an aggregated sub-score in `[0, 100]`.
6. Add a unit-test file `backend/cns/tests/test_homograph.py` with cases: legitimate `paypal.com` (clean), `paypa1.com` (digit substitution, distance 1), `xn--ppal-4ve.com` (Punycode for `p&#1072;ypal`), and `microsoft-login.support` (insertion + suspicious TLD).

Dependencies: `idna`, `rapidfuzz`, `pytest` for tests.

---

### PHASE 10: Mail Header Forensics

1. Create `backend/cns/header_forensics.py`. Implement a class `HeaderForensics` that takes the raw RFC 5322 message string (or an `email.message.EmailMessage`) and produces a structured analysis.
2. Parse the **Received chain**: return a list of hops, each with `received_by`, `received_from`, `timestamp`, `delay_from_previous_seconds`, `reverse_dns_match` (best-effort).
3. Parse all **Authentication-Results** headers. Identify which one was added by the recipient's own MTA (configurable trust list, default includes `mx.google.com`, `outlook.com`, `proofpoint.com`) and treat only that one as authoritative. Extract `spf`, `dkim` (with `d=`), and `dmarc` verdicts.
4. Extract `From`, `Reply-To`, and the display name of `From`. Flag `from_replyto_mismatch` and `display_name_brand_spoof` (display name contains a brand string from `brands.json`, but the address domain does not match).
5. Detect anomalies: timestamp skew &gt; 1 hour between adjacent hops, missing `Authentication-Results` on a message that claims to come from a major provider, suspiciously low or high hop count.
6. Expose `analyze(raw_email: str) -> dict` returning the full forensic payload plus a sub-score in `[0, 100]`.
7. Heuristic weights: `dmarc=fail` is dominant, `dmarc=none` on a brand-claiming domain is strong, `from_replyto_mismatch` is strong, `display_name_brand_spoof` is severe.

Dependencies: standard library (`email`, `dns.resolver` optional).

---

### PHASE 11: Hash-Based Threat Intelligence (Lightweight)

1. Create `backend/cns/threat_intel.py`. Implement a class `ThreatIntel` with optional API keys (read from environment variables `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_KEY`). If keys are missing, the module must degrade gracefully and return `unavailable`.
2. Implement `hash_url(url) -> str` returning the SHA-256 hex digest of the canonicalised URL.
3. Implement `hash_file_bytes(data: bytes) -> str` returning SHA-256 of an attachment.
4. Implement `lookup_virustotal_url(url) -> dict` and `lookup_phishtank(url) -> dict`. Cache results in `backend/cns/data/ti_cache/` with a 1-hour TTL.
5. Expose `analyze(urls: list[str], attachments: list[bytes] = None) -> dict` returning per-URL and per-attachment results plus a sub-score in `[0, 100]` where any "detected" verdict from a trusted feed maxes the score.

Dependencies: `requests`.

---

### PHASE 12: Updated Hybrid Decision Engine

Modify `backend/decision_engine.py` from `prompts.md` Phase 3 as follows.

1. Import all new analyzers: `TLSInspector`, `CTAnalyzer`, `DomainIntel`, `TyposquatDetector`, `HeaderForensics`, `ThreatIntel`.
2. Change the entry point signature to `evaluate_email(sender: str, email_text: str, html_content: str, raw_headers: str = "")`. The `raw_headers` parameter is new and lets the header-forensics module work on real RFC 5322 input; if empty, the header layer simply returns `unavailable` and contributes 0 to the score.
3. Extract URLs from `html_content` and `email_text` once, and extract the unique set of domains involved (sender domain + link domains).
4. Run all CNS layers **concurrently** with `asyncio.gather` (or `concurrent.futures.ThreadPoolExecutor` for the sync-only libraries). The TLS / CT / WHOIS / DNS lookups dominate the wall-clock time, so concurrency matters.
5. Reweight the final score. Suggested weights (must be documented in a `WEIGHTS` constant at the top of the file, easy to tune):
   * ML classifier probability: 15
   * Behavioural heuristics: 10
   * URL structural analysis (original Phase 2): 10
   * TLS / X.509 inspection: 15
   * Certificate Transparency: 15
   * DNS + WHOIS: 15
   * Homograph + typosquat: 10
   * Header forensics: 8
   * Threat intel: 2
   * Total: 100
6. The final JSON payload returned to the API must now include, in addition to the original fields (`final_score`, `classification`, `ml_important_words`, `url_alerts`, `behavioral_alerts`):
   * `tls_findings` (per-URL TLS report from Phase 6)
   * `ct_findings` (CT log analysis from Phase 7)
   * `domain_intel` (DNS + WHOIS from Phase 8)
   * `homograph_findings` (per-domain from Phase 9)
   * `header_forensics` (parsed result from Phase 10)
   * `threat_intel` (lookups from Phase 11)
   * `layer_scores`: a dict of every layer's sub-score, so the frontend can render a stacked-bar breakdown
7. Continue to use LIME for the ML explanation, exactly as in `prompts.md` Phase 3. Do not change the ML model or the LIME integration.

---

### PHASE 13: Secure Storage and API Hardening

Modify `backend/main.py` and add `backend/security.py`.

1. **AES-256-GCM at rest.** In `security.py`, implement `encrypt_payload(plaintext: str) -> dict` returning `{ "ciphertext_b64": ..., "nonce_b64": ..., "tag_b64": ... }` using `cryptography.hazmat.primitives.ciphers.aead.AESGCM`. Each call must use a freshly-generated 12-byte nonce. The 32-byte key is loaded from environment variable `STORAGE_KEY_HEX`. Implement the matching `decrypt_payload(...)`.
2. **HMAC-SHA-256 record integrity.** Implement `sign_record(record: dict) -> str` and `verify_record(record: dict, mac: str) -> bool` using `hmac` and `hashlib`. The MAC is computed over the canonical-JSON serialisation (sort keys, no whitespace). Key from environment variable `HMAC_KEY_HEX`.
3. **Updated database schema.** Modify the schema from `prompts.md` Phase 4 so that:
   * The raw `email_text`, `html_content`, and `raw_headers` columns are stored as the encrypted blob produced by `encrypt_payload` (three separate `JSONB` columns).
   * A new `mac` column (`VARCHAR(64)`) holds the HMAC over the full record.
   * The `xai_payload` column stays plaintext (it does not contain sensitive user content; it is computed analysis).
4. **JWT (RS256) authentication.** In `security.py`, implement `create_access_token(subject: str, expires_minutes: int = 30)` and `verify_access_token(token: str)` using `python-jose[cryptography]`. Generate an RSA 2048 keypair once and store under `backend/cns/data/keys/` (gitignored). The public key is exposed at `GET /api/v1/jwks` (return as JWKS JSON).
5. **Protect the scan endpoint.** Add a FastAPI dependency `require_auth` that extracts the token from the `Authorization: Bearer ...` header and verifies it. Apply it to `POST /api/v1/scan`. Add a `POST /api/v1/auth/login` endpoint that issues tokens (for the project demo, accept a static credential from environment variables; password is hashed with `bcrypt`).
6. **Tamper-evident reads.** When reading scan history from PostgreSQL, decrypt the three encrypted columns, then call `verify_record` against the stored `mac`. If verification fails, return the record with a `tampered: true` flag instead of the decrypted content.

Dependencies: `cryptography`, `python-jose[cryptography]`, `bcrypt`.

---

### PHASE 14: React Dashboard &mdash; CNS Evidence Panels

Modify `frontend/src/components/Dashboard.jsx` from `prompts.md` Phase 5.

1. Keep the existing email text input, the existing red/orange ML-word highlighting, and the existing behavioural / URL alert sidebar. Do not regress those.
2. Add a new "CNS Evidence" tabbed panel next to the existing sidebar. Tabs:
   * **Certificates** &mdash; list each URL with its TLS findings: issuer (with a colour badge for free CAs), age, signature algorithm, OCSP status, HSTS-preload flag. Red-border any cert younger than 7 days; orange-border any free-CA cert older than that.
   * **CT Logs** &mdash; for each domain, show the most recent cert age and a list of detected look-alike domains, each with its edit distance to the matched brand and the time since issuance.
   * **DNS &amp; WHOIS** &mdash; per domain, show domain age (badge: red &lt; 30 days), MX presence, DMARC presence, DNSSEC status.
   * **Homograph** &mdash; per domain, show Punycode (if any), mixed-script alert (with the detected scripts named), closest brand, edit distance.
   * **Headers** &mdash; render the parsed Received chain as a vertical step diagram. Show the consumed SPF / DKIM / DMARC verdicts as coloured chips. Flag From-vs-Reply-To mismatches and display-name spoofs prominently.
   * **Threat Intel** &mdash; per URL / attachment, show VirusTotal and PhishTank verdicts or "unavailable" when API keys are absent.
3. At the top of the dashboard, render a horizontal **stacked-bar layer breakdown** of `layer_scores` returned in the JSON payload. Each segment is one layer, coloured distinctly, hover to show the layer name and its weighted contribution to the final score. This makes the Explainable-AI story extend beyond just word weights into structural-evidence weights.
4. Add a small **login screen** that exchanges credentials for a JWT (Phase 13 endpoint) and stores the token in component state (do not use `localStorage` &mdash; in-memory only). All subsequent calls to `/api/v1/scan` send the `Authorization: Bearer ...` header.
5. Use Tailwind for all styling. No additional UI library is required, but `lucide-react` is permitted for icons.

---

### PHASE 15: Documentation &amp; Demo Script

1. Add `docs/CNS_LAYERS.md` summarising every CNS layer with a one-paragraph explanation, the RFCs referenced, and the exact heuristic weights used.
2. Add `docs/DEMO.md` describing three end-to-end demo emails the project should be able to classify with rich explanations:
   * A legitimate transactional email (e.g. a real PayPal receipt) &mdash; all layers should largely clear.
   * A clear phishing email that uses a typosquat domain with a freshly-issued Let's Encrypt cert &mdash; the CT, TLS-age, WHOIS-age, and homograph layers should each fire.
   * A more subtle business-email-compromise message &mdash; the display-name-spoof and from-vs-reply-to header forensics should fire, even though the link layer is mostly clean.
3. Add a `docker-compose.yml` that brings up PostgreSQL, the FastAPI backend, and a development React server, with all required environment variables (`STORAGE_KEY_HEX`, `HMAC_KEY_HEX`, `VIRUSTOTAL_API_KEY`, `GOOGLE_SAFE_BROWSING_KEY`, JWT key paths) wired up via a `.env.example`.

Please proceed phase by phase. Start with Phase 6 (TLS inspector), then Phase 7 (CT analyzer), and so on. For each phase, before writing code, restate which existing files are touched and which new files are created, so the integration with `prompts.md`'s baseline architecture stays explicit.
