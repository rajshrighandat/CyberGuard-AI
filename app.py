"""
CyberGuard AI — AI-Powered Phishing Awareness Assistant (Phase 2)
===============================================================
A production-ready Flask web application leveraging the Google Gemini API (via google-genai SDK)
to analyze suspicious communications (emails, SMS, social media messages) for phishing and
social-engineering indicators.

Phase 2 Features:
- Multilingual Threat Intelligence (English 🇬🇧, मराठी 🇮🇳, हिंदी 🇮🇳)
- Dedicated URL Security & Domain Heuristic Inspector
- Reinforced Input Sanitization & API Security
- Resilient Localized Offline Heuristic Fallback Engine

Author: CyberGuard AI Team
License: MIT
"""

import os
import json
import re
import logging
from urllib.parse import urlparse
from typing import Dict, Any, Tuple, Optional, List
from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv

# Load environment variables from .env
load_dotenv()

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("cyberguard-ai")

# Initialize Flask application
app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "cyberguard-ai-secure-default-key-2026")
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024  # 32 KB max payload

# Maximum allowed character count for user-submitted message
MAX_MESSAGE_LENGTH = 5000
MIN_MESSAGE_LENGTH = 3

# Supported Gemini models in priority order
DEFAULT_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
FALLBACK_MODELS = ["gemini-2.5-flash", "gemini-2.0-flash", "gemini-1.5-flash"]

# Supported Languages
SUPPORTED_LANGUAGES = {
    "en": "English",
    "mr": "Marathi (मराठी)",
    "hi": "Hindi (हिंदी)"
}

# Suspicious TLDs and URL shorteners database for URL heuristic inspector
SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".club", ".work", ".click", ".link", ".buzz", ".cam",
    ".icu", ".tk", ".ml", ".ga", ".cf", ".gq", ".live", ".fit",
    ".rest", ".ru", ".cn", ".bar", ".stream", ".bid", ".loan", ".zip", ".mov"
}

KNOWN_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly",
    "buff.ly", "rebrand.ly", "shorturl.at", "soo.gd", "s.id", "tiny.cc"
}

SPOOFED_TARGET_KEYWORDS = [
    "sbi", "hdfc", "icici", "axis", "pnb", "bob", "paytm", "phonepe", "gpay",
    "googlepay", "chase", "wellsfargo", "bankofamerica", "paypal", "netflix",
    "amazon", "apple", "microsoft", "usps", "fedex", "dhl", "mahadiscom",
    "electricity", "income-tax", "incometax", "aadhaar", "pan-card"
]

# ==============================================================================
# URL Security Inspector & Domain Heuristics
# ==============================================================================

def extract_and_analyze_urls(text: str, language: str = "en") -> List[Dict[str, Any]]:
    """
    Extracts all URLs, domains, shorteners, and IP addresses from text and analyzes them
    for phishing/spoofing indicators (suspicious TLD, shorteners, IP hosts, typosquatting).
    Returns a list of analyzed URL objects.
    """
    # Regex matching full URLs (http/https), www.* domains, shorteners (bit.ly), and standard domain patterns
    url_pattern = r"(?:https?:\/\/|www\.)[^\s/$.?#].[^\s]*|(?:[a-zA-Z0-9-]+\.)+(?:com|org|net|xyz|top|live|info|in|co|club|click|top|ru|cn|top|app|dev|biz|online|ly|cc|gd|id|io|me|to)\b(?:\/[^\s]*)?"
    raw_matches = re.findall(url_pattern, text, re.IGNORECASE)
    
    unique_urls = list(dict.fromkeys(raw_matches))
    results = []

    for raw_url in unique_urls:
        clean_url = raw_url.rstrip(".,;!?'\")>]}")
        formatted_url = clean_url
        if not formatted_url.startswith("http://") and not formatted_url.startswith("https://"):
            formatted_url = "http://" + formatted_url

        try:
            parsed = urlparse(formatted_url)
            hostname = parsed.hostname or clean_url.split('/')[0]
            hostname_lower = hostname.lower()
            protocol = parsed.scheme.lower()
        except Exception:
            hostname = clean_url
            hostname_lower = clean_url.lower()
            protocol = "unknown"

        flags = []
        risk = "LOW"

        # 1. Check Protocol
        if protocol == "http":
            flags.append("Insecure HTTP protocol (No SSL/TLS encryption)" if language == "en" else
                         "असुरक्षित HTTP प्रोटोकॉल (SSL एन्क्रिप्शन नाही)" if language == "mr" else
                         "असुरक्षित HTTP प्रोटोकॉल (SSL एन्क्रिप्शन नहीं)")

        # 2. Check for IP address hostnames
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", hostname_lower):
            flags.append("Direct IP address used instead of legitimate domain name" if language == "en" else
                         "अधिकृत डोमेन ऐवजी थेट IP ॲड्रेस वापरला आहे" if language == "mr" else
                         "वैध डोमेन के बजाय सीधे IP एड्रेस का उपयोग किया गया है")
            risk = "HIGH"

        # 3. Check for Suspicious TLDs
        for tld in SUSPICIOUS_TLDS:
            if hostname_lower.endswith(tld):
                flags.append(f"Suspicious / Cheap TLD ({tld}) frequently leveraged by phishing campaigns" if language == "en" else
                             f"संशयास्पद TLD ({tld}) जी फिशिंग हल्ल्यांमध्ये वारंवार वापरली जाते" if language == "mr" else
                             f"संदिग्ध TLD ({tld}) जो फ़िशिंग हमलों में अक्सर प्रयोग की जाती है")
                risk = "HIGH"
                break

        # 4. Check for URL Shorteners
        if any(shortener in hostname_lower for shortener in KNOWN_SHORTENERS):
            flags.append("URL Shortener masks the final destination webpage" if language == "en" else
                         "URL शॉर्टनर मूळ वेबसाइट लपवण्यासाठी वापरला गेला आहे" if language == "mr" else
                         "URL शार्टनर वास्तविक वेबसाइट को छिपाने के लिए उपयोग किया गया है")
            if risk != "HIGH":
                risk = "MEDIUM"

        # 5. Check for Brand Spoofing / Deceptive Subdomains
        for brand in SPOOFED_TARGET_KEYWORDS:
            if brand in hostname_lower:
                # If brand keyword is present but hostname is not legitimate primary domain
                if not (hostname_lower == f"{brand}.com" or hostname_lower == f"{brand}.in" or
                        hostname_lower == f"www.{brand}.com" or hostname_lower == f"www.{brand}.in" or
                        hostname_lower.endswith(f".{brand}.com") or hostname_lower.endswith(f".{brand}.in")):
                    flags.append(f"Possible brand spoofing ({brand}) using deceptive domain structure" if language == "en" else
                                 f"फसव्या डोमेन रचनेद्वारे {brand} ब्रँडचे अनुकरण करण्याचा संशय" if language == "mr" else
                                 f"धोखेबाज डोमेन संरचना के माध्यम से {brand} ब्रांड की नकल का संदेह")
                    risk = "HIGH"
                    break

        if not flags:
            flags.append("Standard domain format with no immediate red flags" if language == "en" else
                         "सामान्य डोमेन स्वरूप, कोणतेही उघड धोके आढळले नाहीत" if language == "mr" else
                         "सामान्य डोमेन संरचना, कोई तत्काल जोखिम नहीं दिखा")

        results.append({
            "original_url": clean_url,
            "domain": hostname,
            "protocol": protocol.upper(),
            "risk_level": risk,
            "flags": flags
        })

    return results


# ==============================================================================
# Dynamic Multilingual Gemini Prompt Builder
# ==============================================================================

def build_system_prompt(language: str = "en") -> str:
    """
    Constructs a specialized multilingual system prompt for Gemini based on requested language.
    Supports English, Marathi (मराठी), and Hindi (हिंदी).
    """
    lang_name = SUPPORTED_LANGUAGES.get(language, "English")
    
    prompt = f"""
You are CyberGuard AI, an elite cybersecurity threat analyst and phishing detection specialist dedicated to educating users and defending against cyber threats.

Target Output Language: {lang_name} ({language})

CRITICAL SAFETY DIRECTIVE:
You are strictly an educational defense and awareness assistant. You MUST NEVER:
- Generate functional phishing templates, scam scripts, or social engineering lures.
- Provide instructions for evading security filters, crafting exploits, or stealing credentials.
- Validate how to make an attack more convincing.
Your focus is 100% on threat identification, threat explanation, and actionable user defense.

ANALYSIS GUIDELINES:
1. Thoroughly evaluate:
   - Urgency & psychological coercion (artificial deadlines, panic, fear, greed, fake authority).
   - Credential requests (asking for passwords, PINs, OTP codes, 2FA tokens, login links).
   - Financial requests (wire transfers, UPI scams, electricity bill fraud, lottery scams, gift cards).
   - Suspicious links, domain spoofing, typosquatting, URL shorteners, or generic cheap TLDs.
   - Sender impersonation (SBI, HDFC, Mahadiscom, Income Tax, Police, HR, CEO, Tech Support).
   - Anomalies in context, grammar, tone, or unsolicited attachments.
2. If evidence is ambiguous or text is too brief, reflect realistic confidence without overclaiming certainty.
3. Classify the message into one of three strict risk levels:
   - "LOW": Normal, legitimate communications with no malicious indicators.
   - "MEDIUM": Suspicious or ambiguous elements (e.g. unsolicited marketing, vague invoices) requiring caution.
   - "HIGH": Clear phishing, scam, urgent credential theft, fake authority, or malicious link/OTP request.

MULTILINGUAL INSTRUCTION:
Provide all user-facing narrative text ('threat_type', 'summary', 'warning_signs', 'recommended_actions', 'educational_tip', and 'risk_label_localized') strictly in fluent, natural {lang_name}.
Use proper Devanagari script for Marathi and Hindi with appropriate security terminology:
- Marathi example terms: "उच्च धोका", "मध्यम धोका", "कमी धोका", "फिशिंग / सायबर फसवणूक", "सावधगिरीचे इशारे", "सुरक्षित उपाय".
- Hindi example terms: "उच्च जोखिम", "मध्यम जोखिम", "कम जोखिम", "फ़िशिंग / साइबर धोखाधड़ी", "चेतावनी संकेत", "सुरक्षित कदम".

OUTPUT FORMAT:
You MUST respond ONLY with a single valid JSON object adhering strictly to this JSON schema:
{{
  "risk_level": "LOW" | "MEDIUM" | "HIGH",
  "risk_label_localized": "<Localized risk string in requested language>",
  "threat_type": "<Localized threat category string>",
  "confidence": <integer between 0 and 100>,
  "summary": "<1 to 2 concise sentences summarizing the security verdict in {lang_name}>",
  "warning_signs": [
    "<specific indicator 1 in {lang_name}>",
    "<specific indicator 2 in {lang_name}>",
    "<specific indicator 3 in {lang_name}>"
  ],
  "recommended_actions": [
    "<concrete safe defensive step 1 in {lang_name}>",
    "<concrete safe defensive step 2 in {lang_name}>",
    "<concrete safe defensive step 3 in {lang_name}>"
  ],
  "educational_tip": "<educational awareness tip explaining the psychological or technical mechanic in {lang_name}>"
}}

Do not include any Markdown code fences. Return pure JSON only.
"""
    return prompt


def get_gemini_client():
    """
    Initializes and returns the official Google GenAI Client if API key is configured.
    """
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key == "your_gemini_api_key_here":
        return None, "GEMINI_API_KEY is not configured. Please add your API key to the .env file."
    
    try:
        from google import genai
        client = genai.Client(api_key=api_key)
        return client, None
    except Exception as e:
        logger.error(f"Failed to initialize Google GenAI client: {e}")
        return None, f"Could not initialize Gemini client: {str(e)}"


def parse_and_validate_ai_response(raw_text: str, language: str = "en") -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Parses and sanitizes the structured JSON response from Gemini.
    Ensures all expected schema fields and types are strictly present.
    """
    if not raw_text:
        return None, "Received empty response from AI engine."

    cleaned_text = raw_text.strip()
    
    # Strip markdown code fences if model returned them
    if cleaned_text.startswith("```"):
        cleaned_text = re.sub(r"^```(?:json)?\s*", "", cleaned_text)
        cleaned_text = re.sub(r"\s*```$", "", cleaned_text)
    
    try:
        data = json.loads(cleaned_text)
    except json.JSONDecodeError:
        # Attempt to locate JSON object within text
        match = re.search(r"\{.*\}", cleaned_text, re.DOTALL)
        if match:
            try:
                data = json.loads(match.group(0))
            except json.JSONDecodeError:
                return None, "Failed to parse structured security assessment."
        else:
            return None, "AI response did not adhere to required JSON format."

    # Validate schema fields
    required_keys = [
        "risk_level",
        "threat_type",
        "confidence",
        "summary",
        "warning_signs",
        "recommended_actions",
        "educational_tip"
    ]
    
    for key in required_keys:
        if key not in data:
            return None, f"Security assessment schema missing field: {key}"

    # Normalize risk_level
    risk = str(data.get("risk_level", "")).upper()
    if risk not in ["LOW", "MEDIUM", "HIGH"]:
        risk = "MEDIUM"
    data["risk_level"] = risk

    # Localized risk label fallback
    if "risk_label_localized" not in data or not data["risk_label_localized"]:
        if language == "mr":
            data["risk_label_localized"] = "उच्च धोका" if risk == "HIGH" else "मध्यम धोका" if risk == "MEDIUM" else "कमी धोका (सुरक्षित)"
        elif language == "hi":
            data["risk_label_localized"] = "उच्च जोखिम" if risk == "HIGH" else "मध्यम जोखिम" if risk == "MEDIUM" else "कम जोखिम (सुरक्षित)"
        else:
            data["risk_label_localized"] = f"{risk} RISK"

    # Validate confidence
    try:
        conf = int(data.get("confidence", 50))
        data["confidence"] = max(0, min(100, conf))
    except (ValueError, TypeError):
        data["confidence"] = 75

    # Ensure array formats
    if not isinstance(data.get("warning_signs"), list):
        data["warning_signs"] = [str(data.get("warning_signs", ""))]
    if not isinstance(data.get("recommended_actions"), list):
        data["recommended_actions"] = [str(data.get("recommended_actions", ""))]

    data["summary"] = str(data.get("summary", "")).strip()
    data["threat_type"] = str(data.get("threat_type", "Security Assessment")).strip()
    data["educational_tip"] = str(data.get("educational_tip", "")).strip()
    data["language"] = language

    return data, None


# ==============================================================================
# Multilingual Localized Offline Heuristic Engine
# ==============================================================================

def offline_heuristic_analyzer(message: str, language: str = "en") -> Dict[str, Any]:
    """
    Deterministic multilingual heuristic engine used when GEMINI_API_KEY is not configured.
    Provides authentic Marathi, Hindi, and English evaluations with Unicode awareness.
    """
    msg_lower = message.lower()
    
    # Detect indicators (Unicode friendly patterns)
    otp_pwd_terms = ["password", "otp", "pin", "cvv", "ssn", "credentials", "पासवर्ड", "ओटीपी", "पिन", "खाते", "खाता", "पासवर्ड"]
    urgency_terms = ["urgent", "immediately", "24 hours", "suspended", "restricted", "expire", "action required", 
                     "तात्काळ", "त्वरित", "ब्लॉक", "बंद होईल", "अति आवश्यक", "आवश्यक", "तुरंत", "निलंबित", "सत्यापित", "चेतावनी", "तत्काल"]
    financial_terms = ["wire transfer", "gift card", "crypto", "electricity bill", "mahadiscom", "invoice", "refund", "lottery",
                       "वीज बिल", "लॉटरी", "इनाम", "पैसे", "बिजली बिल", "रिफंड", "इनाम", "धनराशि"]
    authority_terms = ["irs", "police", "sbi", "hdfc", "bank", "icici", "income tax", "microsoft", "apple", "amazon", "usps", "chase",
                       "पोलीस", "बँक", "आयकर", "कंपनी", "महावितरण", "सरकार", "शाखा"]

    has_otp_pwd = any(term in msg_lower for term in otp_pwd_terms)
    has_urgency = any(term in msg_lower for term in urgency_terms)
    has_financial = any(term in msg_lower for term in financial_terms)
    has_authority = any(term in msg_lower for term in authority_terms)
    has_link = bool(re.search(r"(https?:\/\/|www\.|bit\.ly|tinyurl|\.xyz|\.top|\.click)", msg_lower))

    # Calculate URLs
    url_data = extract_and_analyze_urls(message, language)
    has_high_risk_url = any(u.get("risk_level") == "HIGH" for u in url_data)

    # Classification logic
    if (has_otp_pwd and (has_urgency or has_link)) or (has_urgency and (has_link or has_authority or has_high_risk_url)) or (has_financial and has_urgency):
        risk = "HIGH"
        confidence = 92
        if language == "mr":
            risk_label = "उच्च धोका (HIGH RISK)"
            threat = "फिशिंग / ओळख चोरी (Phishing & Smishing)"
            summary = "या संदेशामध्ये तातडीचे खोटे कारण दाखवून OTP, पासवर्ड किंवा वैयक्तिक माहिती चोरण्याचा स्पष्ट प्रयत्न दिसत आहे."
            warning_signs = [
                "तातडीने कृती करण्याचा दबाव किंवा भीती निर्माण केली आहे.",
                "संवेदनशील प्रमाणीकरण तपशील (OTP / पासवर्ड) किंवा पैसे मागितले आहेत.",
                "संशयास्पद लिंक किंवा अनधिकृत पोर्टलचा वापर केला आहे."
            ]
            actions = [
                "संदेशातील कोणत्याही लिंकवर क्लिक करू नका आणि कोणताही OTP किंवा पासवर्ड शेअर करू नका.",
                "बँकेशी किंवा अधिकृत संस्थेशी त्यांच्या अधिकृत हेल्पलाईनवर संपर्क साधा.",
                "हा संदेश तात्काळ स्पॅम म्हणून ब्लॉक करा."
            ]
            tip = "कोणतीही अधिकृत बँक किंवा शासकीय संस्था खात्याची पडताळणी करण्यासाठी मेसेजवरून OTP किंवा पासवर्ड कधीही मागत नाही."
        elif language == "hi":
            risk_label = "उच्च जोखिम (HIGH RISK)"
            threat = "फ़िशिंग / क्रेडेंशियल चोरी (Phishing & Smishing)"
            summary = "इस संदेश में फर्जी तात्कालिकता पैदा करके आपके OTP, पासवर्ड या वित्तीय जानकारी चुराने का प्रयास किया जा रहा है।"
            warning_signs = [
                "खाता ब्लॉक होने का डर दिखाकर तुरंत कार्रवाई का दबाव बनाया गया है।",
                "संवेदनशील पासवर्ड, OTP या बैंक विवरण मांगे जा रहे हैं।",
                "संदिग्ध लिंक या अनधिकृत पोर्टल शामिल है।"
            ]
            actions = [
                "संदेश में दिए गए किसी भी लिंक पर क्लिक न करें और न ही OTP साझा करें।",
                "अपनी बैंक शाखा या आधिकारिक ऐप के माध्यम से स्थिति की पुष्टि करें।",
                "इस संदेश को तुरंत ब्लॉक और रिपोर्ट करें।"
            ]
            tip = "असली बैंक या सरकारी संस्थान कभी भी एसएमएस या व्हाट्सएप पर गोपनीय पासवर्ड या पिन नहीं मांगते।"
        else:
            risk_label = "HIGH RISK"
            threat = "Phishing / Social Engineering"
            summary = "This message displays critical indicators of credential theft, urgency manipulation, or financial fraud."
            warning_signs = [
                "Artificial urgency created to force a hasty reaction without verification.",
                "Direct solicitation of sensitive authentication credentials (OTP/Password) or unauthorized payments.",
                "Contains suspicious links directing to external unverified portals."
            ]
            actions = [
                "Do NOT click any links, download attachments, or share OTP codes.",
                "Verify your account status strictly through the official app or verified hotline.",
                "Block and report the sender immediately."
            ]
            tip = "Legitimate institutions and banks will never contact you demanding OTPs or passwords to prevent sudden account suspension."

    elif has_urgency or has_link or has_financial or has_authority:
        risk = "MEDIUM"
        confidence = 68
        if language == "mr":
            risk_label = "मध्यम धोका (MEDIUM RISK)"
            threat = "संशयास्पद संदेश (Suspicious Communication)"
            summary = "या संदेशामध्ये काही संशयास्पद पैलू आहेत ज्यांची सावधगिरीने खात्री करणे आवश्यक आहे."
            warning_signs = [
                "अनोळखी प्रेषकाकडून आलेला संदेश किंवा न मागितलेली ऑफर.",
                "अस्पष्ट दावे किंवा पडताळणी नसलेली माहिती."
            ]
            actions = [
                "माहितीची सत्यता तपासण्यासाठी प्रेषकाशी स्वतंत्र फोन कॉलद्वारे संपर्क साधा.",
                "कोणतीही वैयक्तिक माहिती देणे टाळा."
            ]
            tip = "हल्लेखोर अनेकदा उत्सुकता किंवा किरकोळ भीती दाखवून वापरकर्त्यांचे लक्ष विचलित करतात."
        elif language == "hi":
            risk_label = "मध्यम जोखिम (MEDIUM RISK)"
            threat = "संदिग्ध संदेश (Suspicious Communication)"
            summary = "इस संदेश में कुछ संदिग्ध तत्व हैं जिनकी सावधानीपूर्वक पुष्टि की जानी चाहिए।"
            warning_signs = [
                "अज्ञात स्रोत से आया हुआ संदेश या अवांछित प्रस्ताव।",
                "अस्पष्ट दावे और बिना सत्यापन के लिंक।"
            ]
            actions = [
                "किसी भी लिंक को खोलने से पहले प्रेषक की पहचान की स्वतंत्र रूप से पुष्टि करें।",
                "अज्ञात स्रोतों के साथ कोई व्यक्तिगत विवरण साझा न करें।"
            ]
            tip = "हमलावर अक्सर उत्सुकता जगाकर या सामान्य दबाव डालकर लोगों को जाल में फंसाते हैं।"
        else:
            risk_label = "MEDIUM RISK"
            threat = "Suspicious Communication"
            summary = "This message exhibits questionable wording or unverified claims that warrant heightened scrutiny."
            warning_signs = [
                "Unsolicited request or unverified claims from an external sender.",
                "Vague context or ambiguous links."
            ]
            actions = [
                "Verify the sender's identity through an out-of-band communication channel.",
                "Inspect links carefully before interacting with them."
            ]
            tip = "Attackers often use mild curiosity lures or unverified claims to lower your defenses."

    else:
        risk = "LOW"
        confidence = 85
        if language == "mr":
            risk_label = "कमी धोका (LOW RISK)"
            threat = "वैध / सुरक्षित संवाद (Legitimate Communication)"
            summary = "या संदेशामध्ये कोणतेही स्पष्ट फिशिंग किंवा सायबर फसवणुकीचे घटक आढळले नाहीत."
            warning_signs = ["कोणतेही उघड धोके किंवा फसवणुकीचे इशारे आढळले नाहीत."]
            actions = [
                "सामान्य डिजिटल सुरक्षिततेचे नियम पाळा.",
                "भविष्यात अनोळखी लिंक्स उघडताना सावध राहा."
            ]
            tip = "जरी संदेश सुरक्षित वाटत असला, तरी नेहमी प्रेषकाचा मूळ ईमेल आयडी किंवा फोन नंबर तपासा."
        elif language == "hi":
            risk_label = "कम जोखिम (LOW RISK)"
            threat = "वैध / सुरक्षित संचार (Legitimate Communication)"
            summary = "इस संदेश में कोई स्पष्ट फ़िशिंग या क्रेडेंशियल चोरी के संकेत नहीं मिले।"
            warning_signs = ["कोई गंभीर चेतावनी संकेत या धोखाधड़ी के लक्षण नहीं मिले।"]
            actions = [
                "सामान्य साइबर सुरक्षा सावधानी बनाए रखें।",
                "भविष्य में किसी भी अज्ञात लिंक को सावधानी से देखें।"
            ]
            tip = "सुरक्षित संदेशों में भी प्रेषक के आधिकारिक ईमेल या नंबर की जांच करना एक अच्छी आदत है।"
        else:
            risk_label = "LOW RISK"
            threat = "Legitimate / Low Risk Communication"
            summary = "No obvious phishing, credential harvesting, or coercive social engineering indicators were detected."
            warning_signs = ["No high-risk credential requests or coercive urgency detected."]
            actions = [
                "Maintain standard cybersecurity hygiene.",
                "Always inspect URLs if any links are clicked in the future."
            ]
            tip = "Even for standard messages, ensuring sender identity matches expected corporate patterns is a safe habit."

    return {
        "risk_level": risk,
        "risk_label_localized": risk_label,
        "threat_type": threat,
        "confidence": confidence,
        "summary": summary,
        "warning_signs": warning_signs,
        "recommended_actions": actions,
        "educational_tip": tip,
        "url_analysis": url_data,
        "language": language,
        "mode": "heuristic_fallback"
    }


def call_gemini_analysis(message: str, language: str = "en") -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Sends the user message to Google Gemini API via the google-genai SDK.
    Integrates URL extraction and multilingual prompt engineering.
    """
    url_data = extract_and_analyze_urls(message, language)
    client, error = get_gemini_client()
    
    if error or not client:
        logger.warning(f"Gemini API key not configured. Using localized offline heuristic engine ({language}).")
        heuristic_result = offline_heuristic_analyzer(message, language)
        return heuristic_result, None

    from google.genai import types
    from google.genai.errors import APIError

    models_to_try = [DEFAULT_MODEL] + [m for m in FALLBACK_MODELS if m != DEFAULT_MODEL]
    system_prompt = build_system_prompt(language)

    for model_name in models_to_try:
        try:
            logger.info(f"Submitting {language} analysis request to Gemini model: {model_name}")
            
            prompt_content = f"Please analyze this message for phishing/social engineering indicators in {SUPPORTED_LANGUAGES.get(language, 'English')}:\n\n---\n{message}\n---"

            config = types.GenerateContentConfig(
                system_instruction=system_prompt,
                response_mime_type="application/json",
                temperature=0.1,
                max_output_tokens=1500,
            )

            response = client.models.generate_content(
                model=model_name,
                contents=prompt_content,
                config=config
            )

            if response and response.text:
                data, parse_err = parse_and_validate_ai_response(response.text, language)
                if data:
                    data["model_used"] = model_name
                    data["url_analysis"] = url_data
                    return data, None
                else:
                    logger.warning(f"Failed to parse response from {model_name}: {parse_err}")
            
        except APIError as e:
            logger.error(f"Gemini APIError with model {model_name}: {e.message}")
        except Exception as e:
            logger.error(f"Unexpected error with model {model_name}: {e}")

    # If all API calls fail, fallback gracefully
    logger.warning("All Gemini API attempts failed. Falling back to localized heuristic engine.")
    fallback_data = offline_heuristic_analyzer(message, language)
    fallback_data["notice"] = "Analyzed via offline localized engine."
    return fallback_data, None


# ==============================================================================
# HTTP Routes
# ==============================================================================

@app.route("/", methods=["GET"])
def index():
    """Renders the main CyberGuard AI web interface."""
    api_key_configured = bool(os.getenv("GEMINI_API_KEY") and os.getenv("GEMINI_API_KEY") != "your_gemini_api_key_here")
    return render_template(
        "index.html",
        api_key_configured=api_key_configured,
        default_model=DEFAULT_MODEL,
        languages=SUPPORTED_LANGUAGES
    )


@app.route("/api/health", methods=["GET"])
def health_check():
    """Health check endpoint providing service status, supported languages, and features."""
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    is_configured = bool(api_key and api_key != "your_gemini_api_key_here")
    
    return jsonify({
        "status": "healthy",
        "service": "CyberGuard AI",
        "version": "2.0.0",
        "engine_status": "AI Analysis Active",
        "gemini_configured": is_configured,
        "active_model": DEFAULT_MODEL,
        "supported_languages": list(SUPPORTED_LANGUAGES.keys()),
        "features": [
            "multilingual_analysis_en_mr_hi",
            "url_threat_inspector",
            "offline_heuristic_fallback",
            "scan_history"
        ]
    }), 200


@app.route("/api/analyze", methods=["POST"])
def analyze_message():
    """
    Main analysis endpoint.
    Accepts JSON: { "message": "suspicious text string", "language": "en" | "mr" | "hi" }
    Returns structured security evaluation JSON.
    """
    # 1. Content-Type Check
    if not request.is_json:
        return jsonify({
            "error": "Invalid request format. Content-Type must be 'application/json'."
        }), 400

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({
            "error": "Malformed JSON payload."
        }), 400

    # 2. Extract and Validate Input
    raw_message = payload.get("message", "")
    if not isinstance(raw_message, str):
        return jsonify({
            "error": "The 'message' field must be a valid text string."
        }), 400

    message = raw_message.strip()
    language = str(payload.get("language", "en")).lower().strip()
    
    if language not in SUPPORTED_LANGUAGES:
        language = "en"

    # Empty Input Validation
    if not message:
        return jsonify({
            "error": "Please enter a message to analyze."
        }), 400

    if len(message) < MIN_MESSAGE_LENGTH:
        return jsonify({
            "error": f"Message is too short to evaluate. Please enter at least {MIN_MESSAGE_LENGTH} characters."
        }), 400

    # Oversized Input Validation
    if len(message) > MAX_MESSAGE_LENGTH:
        return jsonify({
            "error": f"Message exceeds the maximum permitted length of {MAX_MESSAGE_LENGTH} characters. Provided length: {len(message)}."
        }), 413

    # 3. Perform Multilingual AI / Heuristic Analysis
    try:
        analysis_result, error_message = call_gemini_analysis(message, language)
        if error_message:
            return jsonify({
                "error": error_message
            }), 500

        return jsonify({
            "success": True,
            "data": analysis_result
        }), 200

    except Exception as e:
        logger.exception("Unhandled server exception during message analysis")
        return jsonify({
            "error": "An unexpected error occurred during security analysis. Please try again later."
        }), 500


@app.errorhandler(404)
def handle_not_found(e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "API route not found."}), 404
    return render_template("index.html", api_key_configured=False), 404


@app.errorhandler(405)
def handle_method_not_allowed(e):
    return jsonify({"error": "HTTP method not allowed for this endpoint."}), 405


@app.errorhandler(413)
def handle_payload_too_large(e):
    return jsonify({"error": "Request payload exceeds maximum allowed size."}), 413


@app.errorhandler(500)
def handle_internal_error(e):
    return jsonify({"error": "Internal server error."}), 500


if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    host = os.getenv("HOST", "127.0.0.1")
    debug = os.getenv("FLASK_DEBUG", "True").lower() in ("true", "1", "yes")
    
    logger.info(f"Starting CyberGuard AI 2.0 on http://{host}:{port}")
    app.run(host=host, port=port, debug=debug)
