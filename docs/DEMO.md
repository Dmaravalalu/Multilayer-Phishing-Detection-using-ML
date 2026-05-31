# Demo script — three end-to-end emails

The detector should produce rich, layer-by-layer explanations for the three
canonical scenarios below. Use them in order — the contrast is the point.

## 1. Legitimate transactional email
A genuine receipt from `paypal.com` after a real transaction.

Expected behaviour:

* `ml`         — low probability (≤ 0.2).
* `behavioral` — no urgency / no display-name spoof / no caps explosion.
* `url`        — clean (https, no IP, no anchor mismatch).
* `tls`        — Issuer = `DigiCert / GlobalSign`, age » 30 d, OCSP `good`,
                hostname matches.
* `ct`         — many certs, latest cert age in days, no look-alikes.
* `domain`     — domain age > 20 years, MX present, DMARC present,
                DNSSEC `signed_and_validated` or `unsigned` (depending on
                registrar).
* `homograph`  — `paypal` exact match, no Punycode, no mixed script.
* `header`     — `spf=pass`, `dkim=pass`, `dmarc=pass`, no Reply-To
                mismatch.
* `threat`     — `unavailable` unless API keys set; otherwise `clean`.

Final score should land < 25 → **legitimate**.

---

## 2. Obvious phishing with typosquat + Let's Encrypt cert
Email claiming to be from PayPal, link points to `paypa1-secure.support`,
served on Let's Encrypt issued yesterday. Display name claims `PayPal` but
the `From:` is `support@paypa1-secure.support`.

Expected fires:

* `homograph`  — `paypa1-secure` is distance 1 from `paypal`, suspicious
                TLD `.support`. Sub-score ≥ 90.
* `ct`         — recent cert age < 24 h. Sub-score ≥ 60.
* `tls`        — `free_ca` + `cert_age_under_7d` findings. Sub-score ≥ 70.
* `domain`     — WHOIS age < 30 d, missing DMARC, often no MX.
                Sub-score ≥ 70.
* `url`        — anchor_mismatch + suspicious_tld flags from Phase 2.
* `behavioral` — urgency_language + sender_domain_mismatch.
* `header`     — `dmarc=fail` if Auth-Results present; display-name spoof
                always.
* `ml`         — high probability if the text uses the usual urgency tokens.

Final score should land > 80 → **phishing**.

---

## 3. Business-email-compromise (BEC) — quiet link-poor message
An email purporting to be the CEO asking for a wire transfer reply. The link
layer is largely empty: maybe a single legitimate `docs.google.com` link, no
attachments. The trick is in the **headers**: `From: "CEO Name"
<ceo@external.invalid>`, `Reply-To: <attacker@gmail.com>`, with the message
having been delivered through a random ESP.

Expected fires:

* `header`     — `display_name_brand_spoof` (depending on brand list),
                `from_replyto_mismatch` (severe), `dmarc=none` or `fail`
                on a brand-claiming domain. Sub-score ≥ 80.
* `behavioral` — urgency / wire-transfer keywords.
* `domain`     — WHOIS age signal for `external.invalid` style domains.
* `tls` / `ct` / `homograph` — largely quiet (no malicious URLs).

The `header` layer alone should push the final score above the `suspicious`
threshold; combined with `behavioral` and `domain`, into `phishing` territory.

---

## How to run the demo

1. Boot the stack with `docker compose up --build` (or run `uvicorn
   app.main:app --reload` from `backend/` after `pip install -r
   requirements.txt`).
2. Sign in at the frontend with the demo credentials
   (`DEMO_USERNAME` / `DEMO_PASSWORD`). The JWT is in-memory only.
3. Paste the email body, sender, and (for #3) the raw headers, then click
   **Scan email**.
4. Watch the **Layer breakdown** stacked bar — you can see which CNS layers
   drive each verdict.
5. Open the **CNS Evidence** tabs to inspect TLS / CT / DNS / homograph /
   headers / threat-intel evidence per URL or per domain.
