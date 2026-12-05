🛡️ Multimodal AI Brand Spoofing & Credential Harvesting Phishing Detection Engine

An AI-powered phishing detection system designed to identify suspicious URLs, images, and text messages to help protect users from phishing attacks, fake websites, and brand impersonation.

📌 Project Overview

Phishing attacks are becoming increasingly sophisticated. Attackers create fake websites, impersonate trusted brands, and send misleading messages to steal users' sensitive information.

This project aims to provide a multimodal detection platform that analyzes different types of digital content and generates a risk assessment to help users identify potential phishing threats.

🎯 Objectives

- Detect suspicious and potentially malicious URLs.
- Analyze text messages for phishing-related patterns.
- Extract text from uploaded images using OCR.
- Identify potential brand-related suspicious content.
- Generate risk scores and security alerts.
- Maintain a history of previous scans.

✨ Key Features

- URL Scanner: Analyzes submitted URLs for suspicious patterns.
- Batch URL Scanner: Supports checking multiple URLs.
- Message Scanner: Analyzes text messages for phishing indicators.
- Image Scanner: Extracts text from images using OCR for further analysis.
- Risk Assessment: Generates risk scores and classifies scan results.
- Scan History: Stores previous scan records for reference.

⚙️ Technology Stack

Category| Technologies
Programming Language| Python
Backend| Flask
Frontend| HTML, CSS, JavaScript
Machine Learning| Scikit-learn
Image Processing| OpenCV, Pillow
OCR| Tesseract / RapidOCR
Database| SQLite
Model Utilities| Joblib

🏗️ System Workflow

1. User submits a URL, message, or image.
2. The system processes the submitted input.
3. Relevant detection modules analyze the input.
4. Machine learning and rule-based analysis identify suspicious indicators.
5. The risk assessment module generates a risk score and category.
6. Results are displayed on the dashboard.
7. Scan records are stored in the SQLite database.

📂 Project Structure

mini_project/
│
├── app.py
├── modules/
│   ├── url_analysis.py
│   ├── message_analysis.py
│   ├── image_analysis.py
│   ├── brand_detection.py
│   ├── risk_scoring.py
│   ├── database.py
│   └── ml_model.py
│
├── frontend/
├── instance/
├── requirements.txt
└── README.md

🚀 Installation and Setup

1. Clone the repository

git clone https://github.com/ayushisaxena645-del/mini_project.git

2. Open the project folder

cd mini_project

3. Create a virtual environment

python -m venv venv

4. Activate the environment

Windows:

venv\Scripts\activate

5. Install dependencies

pip install -r requirements.txt

6. Run the application

python app.py

Open the local URL displayed in your terminal to access the application.

🧪 Applications

- Individual internet users
- Organizations and businesses
- Cybersecurity professionals
- Educational institutions
- Digital security awareness programs

⚠️ Limitations

- Detection accuracy depends on the quality of analysis and available data.
- New phishing techniques may not always be detected.
- OCR accuracy can vary depending on image quality.
- The system provides risk assessments and should not be treated as a guarantee that a website or message is safe.

🔮 Future Scope

- Browser extension for real-time phishing detection.
- Improved deep learning-based detection.
- Integration with real-time threat intelligence sources.
- Enhanced brand impersonation detection.
- Continuous improvement using updated phishing datasets.

👩‍💻 Team Members

Team Number: 21

- Ayushi Saxena
- Priyal
- Aishi Kushwaha

Project Mentor: Ms. Anushka Shukla

🌐 Project Links

- GitHub Repository: https://github.com/ayushisaxena645-del/mini_project
- Live Demo: https://mini-project-mx6k.onrender.com/

---

⭐ If you find this project useful, consider giving the repository a star.

Project Domain: Artificial Intelligence, Machine Learning & Cybersecurity
