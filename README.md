# PHISHGUARD — Team 21 Multimodal Phishing & Brand Spoofing Analysis

A modular cybersecurity analysis console built by **Team 21** using **Python, Flask, OpenCV, Pillow, Tesseract OCR, and SQLite** to screen suspicious URLs, phishing messages (SMS/WhatsApp/email), and uploaded screenshots for phishing indicators, credential-harvesting lures, and brand impersonation.

> **Academic Honesty Note:** This prototype uses **transparent, rule-based heuristic analysis and OCR text extraction**. It does **not** run a trained machine learning classifier, does **not** perform visual logo comparison, and never visits or crawls user-submitted URLs.

---

## 1. Project Overview & Problem Statement

Phishing attacks increasingly combine deceptive links, urgent social-engineering text (SMS/WhatsApp/email), and fake login or bank-alert screenshots to harvest passwords, OTPs, and banking credentials. Checking only one signal (such as whether a link uses HTTPS) is insufficient because attackers regularly deploy HTTPS on lookalike domains.

This Team 21 mini-project integrates URL structural analysis, message pattern analysis, OCR screenshot text extraction, configurable brand impersonation checks, and local SQLite scan history into one unified web dashboard.

---

## 2. Objectives

- Inspect suspicious URLs statically without opening or crawling them.
- Analyze pasted SMS, WhatsApp, email, and social media messages for social-engineering indicators and embedded links.
- Extract text and URLs from uploaded screenshots using OpenCV preprocessing and Tesseract OCR.
- Detect potential brand impersonation against an editable `brands.json` configuration without claiming official brand affiliation.
- Combine findings into a deduplicated, explainable `0–100` risk score (`LOW RISK`, `MEDIUM RISK`, `HIGH RISK`) with actionable precautions.
- Persist scan history locally in SQLite (`instance/history.db`) with safe input previews.

---

## 3. Features

- **URL Scanner (`/api/analyze-url`)**:
  - URL normalization & syntax validation
  - HTTP vs. HTTPS check (explicitly warns that HTTPS alone does not guarantee safety)
  - Raw IP address detection (IPv4 & IPv6)
  - URL length checks (`>75`, `>100` chars)
  - `@` destination-spoofing detection
  - Subdomain depth, hyphen count, suspicious TLD, non-standard port, Punycode (`xn--`), percent-encoding, and double-slash path checks
  - URL shortener detection (`bit.ly`, `tinyurl.com`, `t.co`, etc.)
  - Credential & lure keyword screening
  - Brand impersonation & typosquatting checks
- **Message Scanner (`/api/analyze-message`)**:
  - Multi-signal detection for urgency, account suspension threats, KYC/verification lures, password/PIN/CVV requests, OTP requests (ignoring defensive "never share OTP" alerts), payment/refund scams, prize/lottery scams, and authority fear tactics
  - Automatic extraction and analysis of embedded URLs (including `hxxp://` defanged links)
- **Image / OCR Scanner (`/api/analyze-image`)**:
  - Drag-and-drop image upload (`PNG`, `JPG`, `JPEG`, `WEBP`, `BMP`, max 5 MB)
  - Secure file extension + Pillow header verification + automatic temp file deletion
  - OpenCV rescaling, grayscale conversion, median blur, and Otsu thresholding
  - Tesseract OCR text extraction with graceful error reporting if Tesseract is not installed
  - URL extraction, message heuristics, and brand checks on extracted text
- **Dashboard & History (`/api/stats`, `/api/history`)**:
  - Live database statistics (zero fabricated numbers)
  - Detailed Unified Results view with indicator weights and recommendations
  - View previous scans and clear history with confirmation

---

## 4. Architecture & Modules

```text
mini_project/
├── app.py                     # Flask app, security headers, API routes, error handlers
├── brands.json                # Editable official domains & brand keywords
├── requirements.txt           # Python dependencies
├── run_local.bat              # Windows launcher script
├── README.md                  # Project documentation
├── VIVA_GUIDE.md              # Second-year BTech viva preparation guide
├── modules/
│   ├── __init__.py            # Shared project paths
│   ├── url_analysis.py        # Static URL parsing & heuristic checks
│   ├── message_analysis.py    # Multi-signal text/message analysis & URL extraction
│   ├── image_analysis.py      # OpenCV preprocessing, upload validation & Tesseract OCR
│   ├── brand_detection.py     # Configurable brand & typosquatting heuristics
│   ├── risk_scoring.py        # Deduplicated weighted scoring (0-100) & explanations
│   ├── database.py            # SQLite schema migration, safe previews & history queries
│   └── test_image.py          # Standalone OCR smoke script
├── frontend/
│   ├── index.html             # Responsive single-page cybersecurity dashboard
│   ├── style.css              # Dark navy, white, red/amber/green theme
│   └── script.js              # Fetch API controller & dynamic result rendering
├── tests/
│   ├── test_url.py
│   ├── test_message.py
│   ├── test_image.py
│   ├── test_risk.py
│   └── test_api.py
├── instance/
│   └── history.db             # Auto-initialized SQLite database
└── uploads/                   # Ephemeral temporary upload folder (auto-cleaned)
```

---

## 5. Technology Stack

- **Backend:** Python 3.10+, Flask, SQLite (`sqlite3`)
- **Image Processing & OCR:** OpenCV (`opencv-python`), Pillow, `pytesseract`, Tesseract OCR
- **Frontend:** HTML5, CSS3, Vanilla JavaScript (`fetch` API)
- **Testing:** `pytest`

---

## 6. Installation & Setup (Windows / VS Code)

### Step 1: Create & Activate Virtual Environment (Recommended)

```powershell
cd "C:\Users\ayushi\OneDrive\Desktop\mini_project\mini_project"
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Step 2: Install Python Dependencies

```powershell
python -m pip install -r requirements.txt
```

### Step 3: Install Tesseract OCR (Required for Image/Screenshot Scanning)

`pytesseract` is a Python wrapper and requires the **Tesseract OCR** system binary:

1. Download the official Windows installer (UB Mannheim build): <https://github.com/UB-Mannheim/tesseract/wiki>
2. Run the installer using the default path:
   `C:\Program Files\Tesseract-OCR\tesseract.exe`
3. Optionally add `C:\Program Files\Tesseract-OCR` to your Windows `PATH`, or set:
   ```powershell
   $env:TESSERACT_CMD="C:\Program Files\Tesseract-OCR\tesseract.exe"
   ```

> If Tesseract OCR is not installed, URL scanning, Message scanning, and Scan History continue to work normally, and Image OCR returns a clear setup message instead of crashing.

---

## 7. Running Locally

Option A — Double-click `run_local.bat`

Option B — Run from terminal:

```powershell
python app.py
```

Open your browser at:

```text
http://127.0.0.1:5000
```

---

## 8. API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the cybersecurity dashboard UI |
| `GET` | `/api/health` | Backend health & Tesseract OCR availability |
| `GET` | `/api/stats` | Real SQLite scan counts by category & type |
| `GET` | `/api/brands` | Configured brands from `brands.json` |
| `POST` | `/api/analyze-url` | Analyzes JSON `{"url": "..."}` |
| `POST` | `/api/analyze-message` | Analyzes JSON `{"message": "..."}` |
| `POST` | `/api/analyze-image` | Analyzes `multipart/form-data` image upload (`image`) |
| `GET` | `/api/history` | Returns recent scans and stats |
| `GET` | `/api/history/<id>` | Returns full stored JSON result for a scan |
| `DELETE` | `/api/history/<id>` | Deletes a single scan record by ID |
| `DELETE` | `/api/history` | Clears all saved scan history |

---

## 9. Running Tests

```powershell
python -m pytest -v -p no:cacheprovider
```

---

## 10. Known Limitations & Future Scope

### Limitations
- Uses heuristic rules rather than a trained ML model.
- OCR analyzes text and URLs visible in screenshots; visual logo/template matching is not implemented.
- Does not visit external URLs or query WHOIS, DNS age, or external threat-intelligence feeds.

### Future Scope
- Train and evaluate a supervised ML classifier (e.g., Logistic Regression / Random Forest) on labeled phishing URL datasets with documented precision/recall metrics.
- Add visual logo similarity checks using feature matching or lightweight CNN embeddings.
- Integrate safe, optional domain-age / certificate checks via trusted APIs.
