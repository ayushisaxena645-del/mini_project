# Team 21 — University Viva Guide

**Project Title:** Multimodal AI Brand Spoofing & Credential Harvesting Phishing Detection Engine
**Team 21:** Ayushi Saxena, Priyal, Aishi Kushwaha (BTech CSE AIML)

---

## 1. 30-Second Elevator Pitch (How to Start Your Viva)

> "Our project is a local cybersecurity screening application built with Python and Flask that analyzes suspicious URLs, phishing messages (SMS, WhatsApp, emails), and uploaded screenshots. Instead of opening dangerous links, it parses URL structure, checks multi-signal social-engineering patterns, extracts text from screenshots using OpenCV and Tesseract OCR, checks for brand spoofing against an editable `brands.json` file, combines everything into an explainable 0–100 risk score, and saves scan history in SQLite."

---

## 2. How the Complete System Works (End-to-End Flow)

1. **User Action (Frontend):** The user enters a URL, pastes a message, or drops a screenshot on the web dashboard (`frontend/index.html`).
2. **API Call (`script.js`):** JavaScript sends an asynchronous `fetch()` request (`POST /api/analyze-url`, `/api/analyze-message`, or `/api/analyze-image`) to the Flask server.
3. **Backend Processing (`app.py` + `modules/`):**
   - **URL Analysis (`url_analysis.py`)** splits the URL using `urllib.parse` and evaluates structural clues (raw IP, `@` trick, excessive length, subdomains, hyphens, shorteners, keywords, encoding) plus brand checks.
   - **Message Analysis (`message_analysis.py`)** checks multiple social-engineering patterns (urgency, threats, KYC/OTP/credential/payment/prize lures), extracts URLs using regex, and sends each URL to `url_analysis.py`.
   - **Image OCR (`image_analysis.py`)** validates the uploaded file with Pillow, preprocesses it with OpenCV (resize, grayscale, blur, Otsu threshold), extracts text with Tesseract (`pytesseract`), extracts URLs, and runs message + brand checks. Temp files are deleted immediately in a `finally` block.
   - **Brand Detection (`brand_detection.py`)** loads `brands.json` and checks whether a brand appears in a fake subdomain, deceptive domain, or typosquatted domain (using Levenshtein edit distance and lookalike character normalization).
   - **Risk Scoring (`risk_scoring.py`)** deduplicates indicators so the same clue isn't counted twice, caps the total at `100`, classifies into `LOW RISK` (0–29), `MEDIUM RISK` (30–69), or `HIGH RISK` (70–100), and builds plain-English explanations and safety tips.
   - **Database (`database.py`)** stores a safe, masked preview and JSON result in SQLite (`instance/history.db`).
4. **Result Display:** Flask returns JSON; the frontend updates the score badge, indicator cards, extracted URLs/OCR text, and history table.

---

## 3. Key Viva Questions & Clear Answers

### Q1. Why did you use Flask?
Flask is a lightweight Python web framework. It lets us connect our Python analysis modules directly to REST API routes (`/api/...`) and serve our HTML/CSS/JS frontend cleanly without unnecessary boilerplate.

### Q2. Why don't you open or crawl the suspicious URL?
Automatically visiting user-submitted phishing links from the backend could expose the server to drive-by downloads, malicious redirects, or IP tracking. Static parsing inspects the URL string safely without any network risk.

### Q3. Does HTTPS mean a website is safe?
**No.** HTTPS only means the connection between browser and server is encrypted. Attackers routinely obtain free SSL/TLS certificates for phishing domains (for example, `https://paypal.com.verify-account.xyz`). Our engine warns about unencrypted HTTP while explicitly never marking HTTPS as safe by itself.

### Q4. How does the `@` symbol trick work in URLs?
In URL syntax (`http://user@host/path`), anything before `@` is treated as userinfo, and the browser connects to the host **after** `@`. Attackers write `http://google.com@malicious.net/login` so users see `google.com` first while actually visiting `malicious.net`.

### Q5. How does OpenCV + OCR help in phishing detection?
Many phishing attacks arrive as screenshots (fake bank SMS, WhatsApp forwards, or fake login screens). OpenCV converts the screenshot to grayscale, upscales small images, and applies Otsu thresholding so Tesseract OCR can read the text cleanly. We then extract URLs and phishing cues from that text.

### Q6. Can your image module detect a fake brand logo visually?
**No—and we state this clearly.** Our current image module performs OpenCV preprocessing and Tesseract OCR text extraction only. Visual logo matching is a planned future enhancement.

### Q7. How do you avoid false positives when a single keyword appears?
In URLs, 1–2 keywords like `login` only add a small weight (+10), keeping normal sites in `LOW RISK`. In messages, we check multiple social-engineering categories and explicitly ignore defensive bank alerts like *"Never share your OTP with anyone"*.

### Q8. How do you prevent duplicate risk scoring across modules?
Every indicator carries a unique `id` (e.g., `url_ip_hostname`, `brand_subdomain:paypal`). `risk_scoring.deduplicate_indicators()` keeps only one instance per `id` and suppresses redundant weaker text-brand alerts when a stronger URL-brand spoofing alert already fired for the same brand.

### Q9. How is SQLite used safely?
`database.py` uses parameterized SQL queries (`?` placeholders) to prevent SQL injection, auto-migrates the `scans` table on startup, masks long 6+ digit numbers (potential OTPs/cards) in previews, and never stores raw temp upload paths.

### Q10. Is this an ML model?
Currently the working engine uses **explainable rule-based heuristics** (weighted indicators + edit-distance typosquatting + regex patterns) rather than a trained ML classifier, so every point in the score can be explained transparently in this viva.

---

## 4. Quick Live Demo Flow (2 Minutes)

1. Open `http://127.0.0.1:5000` -> show **Dashboard** (live DB stats + engine readiness).
2. Go to **URL Scanner** -> click **"Legitimate HTTPS"** preset -> show `0/100 LOW RISK`.
3. Click **"Subdomain Brand Spoof"** preset -> show `HIGH RISK` and explain why `paypal.com` in the subdomain vs `account-verification-service.net` is caught.
4. Go to **Message Scanner** -> click **"Bank KYC & OTP Scam"** preset -> show extracted URL analysis + combined `HIGH RISK` score.
5. Go to **Image / OCR** -> upload a screenshot (if Tesseract is installed) or explain the graceful Tesseract check + honest limitation note.
6. Go to **Scan History** -> click **View** on a record, then demonstrate **Clear History** confirmation.
