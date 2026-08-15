# CyberGuard AI — Multilingual AI-Powered Phishing Awareness Platform

[![Python Version](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/framework-Flask%203.1-black.svg)](https://flask.palletsprojects.com/)
[![Google Gemini API](https://img.shields.io/badge/AI-Google%20GenAI%20SDK-4285F4.svg)](https://ai.google.dev/)
[![Languages: EN | MR | HI](https://img.shields.io/badge/Languages-EN%20%7C%20%E0%A4%AE%E0%A4%B0%E0%A4%BE%E0%A4%A0%E0%A5%80%20%7C%20%E0%A4%B9%E0%A4%BF%E0%A4%82%E0%A4%A6%E0%A5%80-orange.svg)](README.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)

> **Empowering students, digital citizens, and local communities to detect phishing, smishing, and social-engineering attacks in real time using Google Gemini AI across English, Marathi (मराठी), and Hindi (हिंदी).**

---

## 🌟 What's New in Version 2.0 (Phase 2 Roadmap)

- 🌐 **Multilingual Threat Intelligence:** Full localized threat analysis and UI in **English 🇬🇧**, **मराठी 🇮🇳**, and **हिंदी 🇮🇳**.
- 🔗 **Deep URL & Domain Security Inspector:** Automatically extracts links, inspects suspicious TLDs (`.xyz`, `.top`), identifies URL shorteners (`bit.ly`), detects direct IP hosts, and flags brand impersonation (e.g. `sbi`, `mahadiscom`, `chase`).
- 📊 **Scan History Drawer:** Persistent `localStorage` tracking of past scans with risk badges, timestamps, snippets, and instant 1-click reload.
- 🧠 **Refined Gemini System Prompts:** Structured JSON output with nuanced Devanagari terminology (e.g., *उच्च धोका / उच्च जोखिम*, *सावधगिरीचे इशारे / चेतावनी संकेत*).
- 🔐 **Hardened API Security:** Bounded input size (min 3 chars, max 5,000 chars), strict Content-Type enforcement, and safe error redaction.

---

## Table of Contents
- [1. Project Overview](#1-project-overview)
- [2. Problem Statement](#2-problem-statement)
- [3. The Solution](#3-the-solution)
- [4. Key Features](#4-key-features)
- [5. Technology Stack](#5-technology-stack)
- [6. Architecture & Workflow](#6-architecture--workflow)
- [7. Project Structure](#7-project-structure)
- [8. Installation & Setup](#8-installation--setup)
- [9. Gemini API Configuration](#9-gemini-api-configuration)
- [10. Running the Application](#10-running-the-application)
- [11. Example Usage & Multilingual Test Scenarios](#11-example-usage--multilingual-test-scenarios)
- [12. Security Considerations](#12-security-considerations)
- [13. Limitations & Disclaimer](#13-limitations--disclaimer)
- [14. Future Improvements](#14-future-improvements)
- [15. Contributing](#15-contributing)
- [16. License](#16-license)

---

## 1. Project Overview

**CyberGuard AI** is an educational cybersecurity web assistant designed to evaluate suspicious emails, SMS text messages, and social media communications. Powered by **Google Gemini API** (via the official `google-genai` Python SDK) and a lightweight **Python Flask** backend, CyberGuard AI analyzes linguistic signals, psychological pressure triggers, credential harvesting markers, and fake authority cues to deliver actionable risk verdicts and defensive guidance.

Built specifically for the **Google Meet the Builders** campaign, CyberGuard AI bridges the language barrier in cybersecurity by providing native Indian language support (Marathi and Hindi).

---

## 2. Problem Statement

Phishing and social engineering remain the #1 initial access vector for security breaches worldwide:
- **Vernacular Attacks in India:** Attackers increasingly target regional users with fake electricity bill alerts (*महावितरण वीज बिल मेसेज*), bank KYC suspension alerts (*SBI / HDFC KYC SMS*), and lottery/job scams.
- **Mobile Vulnerability (Smishing):** Users on mobile devices are especially susceptible to shortened URLs and masked domains.
- **Language Barrier:** Most security tools operate strictly in English, leaving regional students and citizens without immediate educational guidance.

---

## 3. The Solution

CyberGuard AI bridges this gap with an intuitive, privacy-conscious web interface where users can paste any suspicious communication and receive:
1. **Clear Threat Scoring:** High, Medium, or Low risk classification with confidence ratings in English, Marathi, or Hindi.
2. **Threat Categorization:** Identifies specific vectors (Smishing, Credential Theft, CEO Fraud / BEC, Electricity Bill Scam, Lottery Scam, etc.).
3. **URL & Domain Inspector:** Itemized breakdown of links, insecure protocols, suspicious TLDs, and domain spoofing.
4. **Actionable Defensive Steps:** Concrete, step-by-step precautions (e.g., how to verify out-of-band, what never to share).
5. **Security Coach Pro-Tips:** Bite-sized cybersecurity wisdom explaining the mechanics behind the attack.

---

## 4. Key Features

- 🛡️ **AI-Powered Threat Analysis:** Leverages Google Gemini 2.5/2.0 models with structured JSON schema enforcement.
- 🌐 **Trilingual Native Support:** Seamless instant switching between English, मराठी, and हिंदी with localized prompts and terminology.
- 🔗 **Deep URL Threat Inspector:** Real-time domain breakdown, suspicious TLD detection, and URL shortener warnings.
- 📊 **Persistent Scan History:** Saved recent scans drawer with 1-click reload and local session storage.
- ⚡ **1-Click Test Scenarios:** Built-in regional presets (SBI Bank SMS, Mahadiscom Bill Fraud, Part-Time Job Scam, Executive BEC, Safe Meeting Invite).
- 📋 **One-Click Report Export:** Export comprehensive Markdown security assessment reports directly to your clipboard.
- ⌨️ **Keyboard Navigation:** Productivity shortcuts (`Ctrl + Enter` to analyze, `Esc` to reset).
- 📱 **Responsive Dark Cyber UI:** Premium glassmorphism design system optimized for desktop, tablet, and mobile screens.

---

## 5. Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| **Backend** | Python 3.12+, Flask 3.1+ | RESTful API server, validation, and orchestration |
| **AI Engine** | Google Gemini API (`google-genai` SDK) | Deep semantic threat analysis & structured evaluation |
| **Configuration** | `python-dotenv` | Secure environment variable management |
| **Frontend** | HTML5, CSS3, Vanilla JavaScript | Responsive dark cyber interface without bulky UI dependencies |
| **Templates** | Jinja2 | Server-side template rendering |
| **Testing** | Python `unittest` | Automated validation and boundary testing |

---

## 6. Architecture & Workflow

```
+-------------------------------------------------------------------------+
|                              CLIENT (Browser)                           |
|  - Language Switcher (EN / मराठी / हिंदी)                               |
|  - Input Validation (Length check, min/max bounds)                      |
|  - Localized Scenario Presets                                           |
|  - History Drawer & LocalStorage Manager                                |
+------------------------------------+------------------------------------+
                                     |  HTTP POST /api/analyze (JSON)
                                     v
+-------------------------------------------------------------------------+
|                           FLASK BACKEND (app.py)                        |
|  - Content-Type & Payload Validation                                    |
|  - URL Extraction & Domain Heuristics Analysis Engine                   |
|  - Multilingual Gemini Prompt Builder                                   |
|  - Gemini Client Orchestration & Localized Fallback Engine              |
+------------------------------------+------------------------------------+
                                     |  Structured Prompt (System Directive)
                                     v
+-------------------------------------------------------------------------+
|                       GOOGLE GEMINI API (google-genai)                  |
|  - Multilingual Semantic Threat Analysis (Urgency, Credential Theft)    |
|  - Strict Schema Enforcement: Localized JSON Output                     |
+------------------------------------+------------------------------------+
                                     |  Structured JSON Evaluation
                                     v
+-------------------------------------------------------------------------+
|                        BACKEND VALIDATION & SANITIZATION                |
|  - JSON Schema Verifier & URL Analysis Merger                           |
|  - Error Redaction (No stack traces or keys leaked)                     |
+------------------------------------+------------------------------------+
                                     |  HTTP 200 OK
                                     v
+-------------------------------------------------------------------------+
|                           CLIENT RENDERING (UI)                         |
|  - Dynamic Risk Hero Banner (Crimson / Amber / Emerald Glow)           |
|  - URL Security Inspector Card (Domain flags, protocol, TLD warning)    |
|  - Warning Signs & Defensive Checklists in Selected Language            |
|  - Security Coach Tip & Markdown Report Exporter                        |
+-------------------------------------------------------------------------+
```

---

## 7. Project Structure

```text
CyberGuard-AI/
├── app.py                  # Main Flask application, URL analyzer & multilingual Gemini client
├── test_app.py             # Comprehensive automated test suite (EN, MR, HI, URLs)
├── requirements.txt        # Minimal production dependencies
├── .env                    # Local environment secrets (Git-ignored)
├── .env.example            # Environment template for developers
├── .gitignore              # Git ignore rules
├── README.md               # Complete project documentation
├── LICENSE                 # MIT License
│
├── templates/
│   └── index.html          # Semantic HTML5 template with language switcher & history drawer
│
└── static/
    ├── style.css           # Modern cybersecurity theme, drawer styling & responsive layout
    └── script.js           # Client-side state manager, history store & localized UI renderer
```

---

## 8. Installation & Setup

### Prerequisites
- Python 3.12 or higher
- Git

### Step-by-Step Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/your-username/CyberGuard-AI.git
   cd CyberGuard-AI
   ```

2. **Create and activate a virtual environment:**
   - **Windows (PowerShell):**
     ```powershell
     python -m venv venv
     .\venv\Scripts\Activate.ps1
     ```
   - **macOS / Linux:**
     ```bash
     python3 -m venv venv
     source venv/bin/activate
     ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

---

## 9. Gemini API Configuration

1. Get your free Google Gemini API key from [Google AI Studio](https://aistudio.google.com/app/apikey).
2. Copy `.env.example` to create your local `.env` file:
   ```bash
   cp .env.example .env
   ```
3. Open `.env` in any text editor and paste your API key:
   ```env
   GEMINI_API_KEY=AIzaSyYourActualGeminiApiKeyHere
   GEMINI_MODEL=gemini-2.5-flash
   PORT=5000
   FLASK_DEBUG=True
   ```

> **Note:** If no API key is provided, CyberGuard AI automatically activates a built-in offline educational heuristic engine in English, Marathi, and Hindi so you can explore and test the interface immediately!

---

## 10. Running the Application

1. **Start the Flask server:**
   ```bash
   python app.py
   ```

2. **Open your browser:**
   Navigate to:
   ```text
   http://127.0.0.1:5000
   ```

3. **Run Automated Tests:**
   ```bash
   python test_app.py
   ```

---

## 11. Example Usage & Multilingual Test Scenarios

### Scenario 1: Marathi (मराठी) — Mahadiscom Electricity Bill Scam
**Input:**
```text
तात्काळ: तुमचे महावितरण वीज बिल भरले नाही म्हणून आज रात्री कनेक्शन कट होईल. त्वरित http://mahadiscom-pay.top/online वर जाऊन OTP प्रविष्ट करा.
```
**Assessment:**
- **धोका पातळी:** `उच्च धोका (HIGH RISK)`
- **प्रकार:** `फिशिंग / ओळख चोरी (Phishing & Smishing)`
- **URL Inspector:** `mahadiscom-pay.top` (असुरक्षित HTTP, संशयास्पद `.top` TLD, ब्रँड अनुकरण).
- **सावधगिरीचे इशारे:** तातडीने वीज कापण्याची भीती, अनधिकृत पोर्टल, OTP ची मागणी.

---

### Scenario 2: Hindi (हिंदी) — Bank Account KYC Block Alert
**Input:**
```text
अति आवश्यक: आपका बैंक खाता निलंबित कर दिया गया है। तुरंत https://bank-verify.xyz/login पर पासवर्ड व OTP सत्यापित करें।
```
**Assessment:**
- **जोखिम स्तर:** `उच्च जोखिम (HIGH RISK)`
- **प्रकार:** `फ़िशिंग / क्रेडेंशियल चोरी (Phishing)`
- **URL Inspector:** `bank-verify.xyz` (संदिग्ध `.xyz` TLD).
- **अनुशंसित कदम:** लिंक पर क्लिक न करें, OTP साझा न करें, आधिकारिक शाखा से संपर्क करें।

---

### Scenario 3: English — Urgent Bank Smishing
**Input:**
```text
URGENT SECURITY ALERT: Your Chase checking account has been temporarily restricted. Verify your identity immediately: https://chase-security-verify.xyz/auth?id=8291
```
**Assessment:**
- **Risk Level:** `HIGH`
- **Threat Type:** Phishing / Smishing
- **Confidence:** `92%`
- **Key Warning Signs:** Extreme artificial urgency, suspicious non-bank domain (`.xyz`), unsolicited link.

---

## 12. Security Considerations

- **Secret Isolation:** The Gemini API key is strictly stored server-side in `.env` and is never transmitted to the browser.
- **Input Sanitization:** All user inputs are treated as untrusted data. Text is bounded between 3 and 5,000 characters and safely escaped during rendering.
- **AI Safety Boundaries:** The Gemini system prompt strictly instructs the AI never to produce phishing templates, exploit payloads, or evasion advice.
- **Error Redaction:** Production error handlers return standard JSON error codes without disclosing internal server stack traces or directory structures.

---

## 13. Limitations & Disclaimer

> [!WARNING]
> **Cybersecurity Awareness Notice:** CyberGuard AI provides educational cybersecurity guidance and should not be treated as definitive proof that a message is malicious or legitimate. Always verify suspicious communications through official out-of-band channels.

- **Offline / Sandbox Context:** CyberGuard AI analyzes textual, linguistic, and domain indicators. It does not execute live network malware payloads.
- **Zero-Day Impersonation:** Attackers who compromise legitimate email accounts (Business Email Compromise) may send messages that appear low-risk without contextual out-of-band verification.

---

## 14. Future Improvements

- 🔗 **Google Safe Browsing API Integration:** Live cloud domain reputation lookups.
- 🧩 **Chrome Extension:** One-click right-click message inspection for webmail and WhatsApp Web.
- 🎓 **Interactive Regional Phishing Quizzes:** Gamified cybersecurity training modules for schools and colleges.

---

## 15. Contributing

Contributions are welcome! To contribute:
1. Fork the repository.
2. Create a feature branch: `git checkout -b feature/awesome-feature`
3. Commit your changes: `git commit -m 'Add awesome feature'`
4. Push to branch: `git push origin feature/awesome-feature`
5. Open a Pull Request.

---

## 16. License

Distributed under the **MIT License**. See `LICENSE` for more information.

---

*Built with ❤️ for cybersecurity education and the **Google Meet the Builders** campaign.*
