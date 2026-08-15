/**
 * CyberGuard AI — Frontend Security Application Logic (Phase 2)
 * =============================================================
 * Manages multilingual UI state (English, Marathi, Hindi), localized test presets,
 * deep URL inspection rendering, persistent scan history (localStorage),
 * and asynchronous communication with the Flask / Gemini backend.
 */

document.addEventListener('DOMContentLoaded', () => {
    // --- State Storage ---
    let currentLanguage = 'en';
    let currentAssessmentData = null;
    let loadingInterval = null;
    const STORAGE_KEY = 'cyberguard_scan_history_v2';

    // --- DOM Elements ---
    const analyzeForm = document.getElementById('analyzeForm');
    const messageInput = document.getElementById('messageInput');
    const analyzeBtn = document.getElementById('analyzeBtn');
    const clearBtn = document.getElementById('clearBtn');
    const pasteBtn = document.getElementById('pasteBtn');
    const currentCount = document.getElementById('currentCount');
    const maxCount = document.getElementById('maxCount');
    const wordCount = document.getElementById('wordCount');
    const engineStatus = document.getElementById('engineStatus');
    const assessmentTimestamp = document.getElementById('assessmentTimestamp');

    // Header & Language Elements
    const langButtons = document.querySelectorAll('.lang-btn');
    const appSubtitle = document.getElementById('appSubtitle');
    const inputHeading = document.getElementById('inputHeading');
    const inputSubtextHint = document.getElementById('inputSubtextHint');
    const presetLabelText = document.getElementById('presetLabelText');
    const presetPillsContainer = document.getElementById('presetPillsContainer');
    const pasteBtnText = document.getElementById('pasteBtnText');
    const clearBtnText = document.getElementById('clearBtnText');
    const analyzeBtnText = document.getElementById('analyzeBtnText');

    // Result & State Cards
    const initialStateCard = document.getElementById('initialStateCard');
    const loadingCard = document.getElementById('loadingCard');
    const resultCard = document.getElementById('resultCard');
    const loadingTitle = document.getElementById('loadingTitle');
    const loadingStage = document.getElementById('loadingStage');

    const emptyStateTitle = document.getElementById('emptyStateTitle');
    const emptyStateDesc = document.getElementById('emptyStateDesc');
    const featureBullet1 = document.getElementById('featureBullet1');
    const featureBullet2 = document.getElementById('featureBullet2');
    const featureBullet3 = document.getElementById('featureBullet3');

    // Result Card Sub-elements
    const resultsHeading = document.getElementById('resultsHeading');
    const riskBanner = document.getElementById('riskBanner');
    const riskOverline = document.getElementById('riskOverline');
    const riskLevelText = document.getElementById('riskLevelText');
    const threatTypeBadge = document.getElementById('threatTypeBadge');
    const confidenceLabel = document.getElementById('confidenceLabel');
    const confidencePercent = document.getElementById('confidencePercent');
    const confidenceFill = document.getElementById('confidenceFill');
    const summaryHeading = document.getElementById('summaryHeading');
    const summaryText = document.getElementById('summaryText');
    const warningSignsHeading = document.getElementById('warningSignsHeading');
    const warningSignsList = document.getElementById('warningSignsList');
    const recommendedActionsHeading = document.getElementById('recommendedActionsHeading');
    const recommendedActionsList = document.getElementById('recommendedActionsList');
    const tipCardTitle = document.getElementById('tipCardTitle');
    const educationalTipText = document.getElementById('educationalTipText');
    const copyReportBtnText = document.getElementById('copyReportBtnText');
    const reanalyzeBtnText = document.getElementById('reanalyzeBtnText');
    const copyReportBtn = document.getElementById('copyReportBtn');
    const reanalyzeBtn = document.getElementById('reanalyzeBtn');
    const disclaimerContent = document.getElementById('disclaimerContent');
    const toastContainer = document.getElementById('toastContainer');

    // URL Inspector Sub-elements
    const urlInspectorSection = document.getElementById('urlInspectorSection');
    const urlInspectorHeading = document.getElementById('urlInspectorHeading');
    const urlAnalysisList = document.getElementById('urlAnalysisList');

    // History Drawer Sub-elements
    const historyToggleBtn = document.getElementById('historyToggleBtn');
    const historyCountBadge = document.getElementById('historyCountBadge');
    const historyDrawer = document.getElementById('historyDrawer');
    const historyDrawerBackdrop = document.getElementById('historyDrawerBackdrop');
    const closeHistoryBtn = document.getElementById('closeHistoryBtn');
    const clearHistoryBtn = document.getElementById('clearHistoryBtn');
    const historyDrawerTitle = document.getElementById('historyDrawerTitle');
    const historyListContainer = document.getElementById('historyListContainer');

    // =========================================================================
    // Multilingual UI Dictionary
    // =========================================================================
    const UI_TRANSLATIONS = {
        en: {
            subtitle: 'Multilingual AI-Powered Phishing Awareness & Threat Intelligence',
            inputHeading: 'Analyze Suspicious Message',
            inputHint: 'Paste email body, SMS text, or social DM',
            presetLabel: 'Test Scenarios:',
            placeholder: 'Paste a suspicious email, SMS, WhatsApp alert, or message here to inspect for phishing, credential theft, or social-engineering tricks...',
            paste: 'Paste',
            clear: 'Clear',
            analyze: 'Analyze Message',
            resultsHeading: 'Security Assessment',
            emptyTitle: 'Security Engine Standby',
            emptyDesc: 'Paste any suspicious email, SMS, or messaging text on the left, or select one of the test scenarios above to inspect threat vectors in real time.',
            bullet1: 'Multilingual AI analysis (English, मराठी, हिंदी)',
            bullet2: 'Deep URL & domain heuristic inspector',
            bullet3: 'Actionable defensive security guidance',
            loadingTitle: 'Analyzing Threat Indicators...',
            riskOverline: 'ASSESSED THREAT LEVEL',
            confidence: 'Confidence',
            summaryHeading: 'Executive Assessment Summary',
            urlHeading: 'URL & Domain Security Inspector',
            warningHeading: 'Identified Warning Signs & Red Flags',
            actionsHeading: 'Recommended Safe Defensive Actions',
            tipTitle: 'Security Coach Awareness Tip',
            copyReport: 'Copy Full Report',
            analyzeAnother: 'Analyze Another',
            historyTitle: 'Recent Scans',
            clearHistory: 'Clear All',
            disclaimer: '<strong>Cybersecurity Awareness Notice:</strong> CyberGuard AI provides educational cybersecurity guidance and should not be treated as definitive proof that a message is malicious or legitimate. Always verify suspicious communications through official out-of-band channels.',
            loadingStages: [
                'Evaluating linguistic urgency & psychological triggers...',
                'Inspecting links, domains & credential harvesting markers...',
                'Checking for spoofed authority & impersonation signals...',
                'Formulating defensive action plan & security tips...'
            ]
        },
        mr: {
            subtitle: 'बहुभाषिक AI-आधारित फिशिंग जनजागृती आणि सुरक्षा मार्गदर्शक',
            inputHeading: 'संशयास्पद संदेश तपासा',
            inputHint: 'ईमेल, SMS किंवा सोशल मीडिया मेसेज येथे पेस्ट करा',
            presetLabel: 'नमुना उदाहरणे:',
            placeholder: 'फिशिंग, पासवर्ड चोरी किंवा सायबर फसवणूक तपासण्यासाठी संशयास्पद SMS, व्हॉट्सॲप मेसेज किंवा ईमेल येथे पेस्ट करा...',
            paste: 'पेस्ट करा',
            clear: 'साफ करा',
            analyze: 'संदेश तपासा',
            resultsHeading: 'सुरक्षा मूल्यांकन व अहवाल',
            emptyTitle: 'सुरक्षा प्रणाली सज्ज आहे',
            emptyDesc: 'डाव्या बाजूला कोणताही संशयास्पद ईमेल किंवा SMS पेस्ट करा किंवा तत्काळ विश्लेषणासाठी वरील नमुना उदाहरणांवर क्लिक करा.',
            bullet1: 'बहुभाषिक AI विश्लेषण (इंग्रजी, मराठी, हिंदी)',
            bullet2: 'खोलवर URL आणि डोमेन तपासणी',
            bullet3: 'कृतीयोग्य सुरक्षित स्वसंरक्षण उपाय',
            loadingTitle: 'धोका घटकांचे विश्लेषण सुरू आहे...',
            riskOverline: 'मूल्यांकन केलेली धोका पातळी',
            confidence: 'विश्वासार्हता',
            summaryHeading: 'सुरक्षा मूल्यांकन सारांश',
            urlHeading: 'URL आणि डोमेन सुरक्षा तपासणी',
            warningHeading: 'आढळलेले धोके आणि चेतावणी संकेत',
            actionsHeading: 'सुरक्षित राहण्यासाठी करावयाच्या उपाययोजना',
            tipTitle: 'सुरक्षा मार्गदर्शक टीप (Security Coach)',
            copyReport: 'संपूर्ण अहवाल कॉपी करा',
            analyzeAnother: 'दुसरा संदेश तपासा',
            historyTitle: 'मागील स्कॅन इतिहास',
            clearHistory: 'इतिहास साफ करा',
            disclaimer: '<strong>सायबर सुरक्षा जनजागृती सूचना:</strong> सायबरगार्ड AI केवळ शैक्षणिक जनजागृतीसाठी मार्गदर्शन करते. हा संदेश फसवणुकीचा असल्याचा हा अंतिम पुरावा मानू नये. संशयास्पद संदेशांची खात्री नेहमी अधिकृत संपर्क माध्यमांद्वारेच करा.',
            loadingStages: [
                'संदेशातील भाषिक दबाव आणि भीतीचे विश्लेषण सुरू आहे...',
                'संशयास्पद लिंक्स, डोमेन्स आणि OTP चोरीचे संकेत तपासत आहोत...',
                'बँक किंवा शासकीय अधिकाऱ्याचे खोटे सोंग तपासले जात आहे...',
                'स्वसंरक्षणासाठी सुरक्षित उपायांची यादी तयार करत आहोत...'
            ]
        },
        hi: {
            subtitle: 'बहुभाषी AI-संचालित फ़िशिंग जागरूकता एवं सुरक्षा सहायक',
            inputHeading: 'संदिग्ध संदेश का विश्लेषण करें',
            inputHint: 'ईमेल, SMS या सोशल मीडिया संदेश यहाँ पेस्ट करें',
            presetLabel: 'परीक्षण परिदृश्य:',
            placeholder: 'फ़िशिंग, पासवर्ड/OTP चोरी या साइबर धोखाधड़ी की जांच के लिए संदिग्ध SMS, व्हाट्सएप संदेश या ईमेल यहाँ पेस्ट करें...',
            paste: 'पेस्ट करें',
            clear: 'साफ करें',
            analyze: 'संदेश जांचें',
            resultsHeading: 'सुरक्षा मूल्यांकन रिपोर्ट',
            emptyTitle: 'सुरक्षा इंजन तैयार है',
            emptyDesc: 'बाईं ओर कोई भी संदिग्ध ईमेल या SMS पेस्ट करें या तुरंत विश्लेषण के लिए ऊपर दिए गए उदाहरणों में से चुनें।',
            bullet1: 'बहुभाषी AI विश्लेषण (English, मराठी, हिंदी)',
            bullet2: 'गहन URL और डोमेन सुरक्षा जांच',
            bullet3: 'सुरक्षित बचाव के व्यावहारिक उपाय',
            loadingTitle: 'जोखिम संकेतों का विश्लेषण जारी है...',
            riskOverline: 'मूल्यांकित जोखिम स्तर',
            confidence: 'सटीकता',
            summaryHeading: 'कार्यकारी सुरक्षा सारांश',
            urlHeading: 'URL एवं डोमेन सुरक्षा जांच',
            warningHeading: 'पहचाने गए चेतावनी संकेत व खतरे',
            actionsHeading: 'सुरक्षित रहने के लिए अनुशंसित कदम',
            tipTitle: 'सुरक्षा कोच जागरूकता टिप',
            copyReport: 'पूरी रिपोर्ट कॉपी करें',
            analyzeAnother: 'दूसरा संदेश जांचें',
            historyTitle: 'हालिया स्कैन इतिहास',
            clearHistory: 'इतिहास हटाएं',
            disclaimer: '<strong>साइबर सुरक्षा जागरूकता नोटिस:</strong> साइबरगार्ड AI केवल शैक्षिक मार्गदर्शन प्रदान करता है। इसे किसी संदेश के 100% सही या दुर्भावनापूर्ण होने का अंतिम प्रमाण न मानें। संदिग्ध संदेशों की पुष्टि हमेशा आधिकारिक स्रोतों से करें।',
            loadingStages: [
                'संदेश में तात्कालिकता और दबाव के संकेतों का विश्लेषण...',
                'संदिग्ध लिंक, डोमेन और OTP चोरी के संकेत जांच रहे हैं...',
                'फर्जी बैंक या संस्था की नकल की पहचान की जा रही है...',
                'सुरक्षित रहने के लिए आवश्यक कदमों की सूची तैयार हो रही है...'
            ]
        }
    };

    // =========================================================================
    // Localized Scenario Presets Database
    // =========================================================================
    const SCENARIOS = {
        en: [
            {
                id: 'bank_smish',
                label: 'Urgent Bank SMS',
                type: 'danger',
                text: `URGENT SECURITY ALERT: Your Chase checking account has been temporarily restricted due to unauthorized login attempts. 

Verify your identity immediately to prevent permanent account suspension:
https://chase-security-verify.xyz/auth?id=8291

Do NOT share your OTP code with anyone.`
            },
            {
                id: 'ceo_fraud',
                label: 'Executive Wire BEC',
                type: 'danger',
                text: `Hi,

I am currently in an executive board meeting with investors and unable to take phone calls. I need you to urgently process an emergency wire transfer of $24,500 to our external legal consultant account by 3:00 PM today.

Please email me the transaction receipt immediately.

Best regards,
Mark Stevens
Chief Executive Officer`
            },
            {
                id: 'password_reset',
                label: 'Password Expiry',
                type: 'warning',
                text: `IT Department Notice:

Your corporate Microsoft 365 password will expire in 2 hours. Click the secure link below to maintain access:
http://bit.ly/msoffice-auth-renew-365

Internal IT Support Team`
            },
            {
                id: 'delivery_scam',
                label: 'Fake Package Link',
                type: 'warning',
                text: `USPS Notice: Your package #US92849102 could not be delivered due to an incorrect address. A $1.85 redelivery fee is required. Update your payment details now at:
https://usps-redelivery-portal.top/pay`
            },
            {
                id: 'safe_meeting',
                label: 'Safe Meeting Invite',
                type: 'success',
                text: `Hi Team,

Please review the attached agenda for our quarterly security awareness sync tomorrow at 10:00 AM in Conference Room B. Let me know if you have any topics to add.

Thanks,
Sarah Jenkins`
            }
        ],
        mr: [
            {
                id: 'mr_bank_smish',
                label: 'SBI बँक खाते ब्लॉक अलर्ट',
                type: 'danger',
                text: `तात्काळ सुरक्षा सूचना: तुमचे SBI बँक खाते KYC अपडेट न केल्यामुळे आज रात्री ब्लॉक केले जाईल. 

खाते पूर्ववत सुरू ठेवण्यासाठी खालील लिंकवर जाऊन त्वरित तुमचा पासवर्ड आणि OTP प्रविष्ट करा:
https://sbi-kyc-verify.xyz/portal

दुर्लक्ष केल्यास खाते कायमस्वरूपी बंद होईल.`
            },
            {
                id: 'mr_electricity_bill',
                label: 'महावितरण वीज बिल फ्रॉड',
                type: 'danger',
                text: `प्रिय ग्राहक, तुमचे मागील महिन्याचे वीज बिल अपडेट न झाल्यामुळे आज रात्री ९:३० वाजता वीज पुरवठा खंडित केला जाईल. 

तातडीने संपर्क साधा आणि बिल भरण्यासाठी खालील लिंक उघडा:
http://mahadiscom-bill-pay.top/online`
            },
            {
                id: 'mr_job_fraud',
                label: 'घरबसल्या नोकरी ऑफर',
                type: 'warning',
                text: `अभिनंदन! तुम्हाला घरबसल्या दररोज ₹२,५०० ते ₹५,००० कमावण्याची संधी मिळाली आहे. फक्त यूट्यूब व्हिडिओ लाईक करा. त्वरित नोंदणी करण्यासाठी संपर्क करा:
http://bit.ly/work-from-home-today`
            },
            {
                id: 'mr_lottery_scam',
                label: 'लॉटरी व बक्षीस मेसेज',
                type: 'warning',
                text: `तुम्हाला KBC लकी ड्रॉ मध्ये ₹२५,००,००० ची लॉटरी लागली आहे. बक्षीसाची रक्कम खात्यात मिळवण्यासाठी त्वरित ₹२,५०० प्रक्रिया शुल्क भरा.`
            },
            {
                id: 'mr_safe_meeting',
                label: 'सुरक्षित कार्यालयीन बैठक',
                type: 'success',
                text: `नमस्कार टीम, उद्या दुपारी ३:०० वाजता प्रकल्प प्रगती आढावा बैठक आयोजित केली आहे. कृपया सर्व संबंधित सादरीकरणे वेळेत तयार ठेवावीत. 
- राहुल जोशी (प्रकल्प समन्वयक)`
            }
        ],
        hi: [
            {
                id: 'hi_bank_smish',
                label: 'बैंक खाता ब्लॉक अलर्ट',
                type: 'danger',
                text: `अति आवश्यक सूचना: आपका बैंक खाता संदिग्ध गतिविधि के कारण अस्थायी रूप से निलंबित कर दिया गया है।

स्थायी निलंबन से बचने के लिए तुरंत अपने खाते का सत्यापन करें:
https://bank-kyc-update.xyz/verify

किसी के साथ अपना OTP साझा न करें।`
            },
            {
                id: 'hi_electricity_scam',
                label: 'बिजली कनेक्शन कट चेतावनी',
                type: 'danger',
                text: `प्रिय उपभोक्ता, आपका पिछला बिजली बिल अपडेट न होने के कारण आज रात 9:30 बजे बिजली कनेक्शन काट दिया जाएगा। तुरंत कॉल करें या बिल अपडेट करें:
http://bijli-bill-seva.top/pay`
            },
            {
                id: 'hi_job_scam',
                label: 'पार्ट-टाइम नौकरी स्कैम',
                type: 'warning',
                text: `घर बैठे काम करें और रोजाना ₹3,000 कमाएं! किसी अनुभव की आवश्यकता नहीं। तुरंत जुड़ने के लिए इस लिंक पर जाएं:
http://bit.ly/job-offer-india`
            },
            {
                id: 'hi_lottery_scam',
                label: 'लॉटरी व इनाम संदेश',
                type: 'warning',
                text: `बधाई हो! आपके मोबाइल नंबर ने ₹10 लाख का नकद इनाम जीता है। दावा करने के लिए तुरंत रजिस्ट्रेशन फॉर्म भरें।`
            },
            {
                id: 'hi_safe_meeting',
                label: 'सुरक्षित टीम मीटिंग',
                type: 'success',
                text: `नमस्ते टीम, कल सुबह 11:00 बजे कॉन्फ्रेंस रूम में हमारी साप्ताहिक समीक्षा बैठक होगी। कृपया अपनी प्रगति रिपोर्ट तैयार रखें।
- अमित शर्मा`
            }
        ]
    };

    // =========================================================================
    // Language Switcher Handler
    // =========================================================================
    function setLanguage(lang) {
        if (!UI_TRANSLATIONS[lang]) lang = 'en';
        currentLanguage = lang;

        // Update active class on buttons
        langButtons.forEach(btn => {
            if (btn.getAttribute('data-lang') === lang) {
                btn.classList.add('active');
            } else {
                btn.classList.remove('active');
            }
        });

        // Update UI text
        const t = UI_TRANSLATIONS[lang];
        appSubtitle.textContent = t.subtitle;
        inputHeading.textContent = t.inputHeading;
        inputSubtextHint.textContent = t.inputHint;
        presetLabelText.textContent = t.presetLabel;
        messageInput.placeholder = t.placeholder;
        pasteBtnText.textContent = t.paste;
        clearBtnText.textContent = t.clear;
        analyzeBtnText.textContent = t.analyze;
        resultsHeading.textContent = t.resultsHeading;

        emptyStateTitle.textContent = t.emptyTitle;
        emptyStateDesc.textContent = t.emptyDesc;
        featureBullet1.textContent = t.bullet1;
        featureBullet2.textContent = t.bullet2;
        featureBullet3.textContent = t.bullet3;
        loadingTitle.textContent = t.loadingTitle;

        riskOverline.textContent = t.riskOverline;
        confidenceLabel.textContent = t.confidence;
        summaryHeading.textContent = t.summaryHeading;
        urlInspectorHeading.textContent = t.urlHeading;
        warningSignsHeading.textContent = t.warningHeading;
        recommendedActionsHeading.textContent = t.actionsHeading;
        tipCardTitle.textContent = t.tipTitle;
        copyReportBtnText.textContent = t.copyReport;
        reanalyzeBtnText.textContent = t.analyzeAnother;
        historyDrawerTitle.textContent = t.historyTitle;
        clearHistoryBtn.textContent = t.clearHistory;
        disclaimerContent.innerHTML = t.disclaimer;

        // Render localized presets
        renderPresetPills(lang);

        // Refresh active engine status label
        checkHealth();
    }

    function renderPresetPills(lang) {
        presetPillsContainer.innerHTML = '';
        const presets = SCENARIOS[lang] || SCENARIOS.en;

        presets.forEach(scenario => {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = `preset-pill pill-${scenario.type}`;
            btn.innerHTML = `<span class="preset-dot"></span> ${escapeHtml(scenario.label)}`;
            btn.addEventListener('click', () => {
                messageInput.value = scenario.text;
                updateCounters();
                messageInput.focus();
                showToast(`Loaded: ${scenario.label}`, 'success');
            });
            presetPillsContainer.appendChild(btn);
        });
    }

    langButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            const lang = btn.getAttribute('data-lang');
            setLanguage(lang);
        });
    });

    // Initialize English by default
    setLanguage('en');

    // =========================================================================
    // Health Check
    // =========================================================================
    async function checkHealth() {
        try {
            const res = await fetch('/api/health');
            if (res.ok) {
                const data = await res.json();
                if (data.gemini_configured) {
                    engineStatus.textContent = currentLanguage === 'mr' ? 'Gemini 2.5 सक्रिय' : 
                                               currentLanguage === 'hi' ? 'Gemini 2.5 सक्रिय' : 
                                               'Gemini 2.5 Active';
                    engineStatus.parentElement.style.color = '#34d399';
                } else {
                    engineStatus.textContent = currentLanguage === 'mr' ? 'AI विश्लेषण सक्रिय' : 
                                               currentLanguage === 'hi' ? 'AI विश्लेषण सक्रिय' : 
                                               'AI Analysis Active';
                    engineStatus.parentElement.style.color = '#34d399';
                }
            }
        } catch (err) {
            engineStatus.textContent = currentLanguage === 'mr' ? 'AI विश्लेषण सक्रिय' : 
                                       currentLanguage === 'hi' ? 'AI विश्लेषण सक्रिय' : 
                                       'AI Analysis Active';
            engineStatus.parentElement.style.color = '#34d399';
        }
    }
    checkHealth();

    // =========================================================================
    // Input Counters & Real-time Validation
    // =========================================================================
    function updateCounters() {
        const text = messageInput.value;
        const len = text.length;
        currentCount.textContent = len;

        const words = text.trim() ? text.trim().split(/\s+/).length : 0;
        wordCount.textContent = words;

        if (len > 4500) {
            currentCount.style.color = '#f87171';
        } else {
            currentCount.style.color = 'inherit';
        }
    }

    messageInput.addEventListener('input', updateCounters);

    // =========================================================================
    // Clipboard & Reset Handlers
    // =========================================================================
    pasteBtn.addEventListener('click', async () => {
        try {
            const text = await navigator.clipboard.readText();
            if (text) {
                messageInput.value = text;
                updateCounters();
                messageInput.focus();
                showToast('Pasted text from clipboard', 'success');
            } else {
                showToast('Clipboard is empty', 'error');
            }
        } catch (err) {
            showToast('Unable to read clipboard. Please paste manually (Ctrl+V).', 'error');
        }
    });

    clearBtn.addEventListener('click', () => {
        messageInput.value = '';
        updateCounters();
        messageInput.focus();
        showToast('Input cleared', 'success');
    });

    // Keyboard shortcut: Ctrl+Enter (or Cmd+Enter) to analyze
    document.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
            e.preventDefault();
            if (!analyzeBtn.disabled) {
                handleAnalyze();
            }
        }
    });

    // =========================================================================
    // UI State Switchers
    // =========================================================================
    function showState(state) {
        initialStateCard.classList.add('hidden');
        loadingCard.classList.add('hidden');
        resultCard.classList.add('hidden');

        if (state === 'initial') {
            initialStateCard.classList.remove('hidden');
        } else if (state === 'loading') {
            loadingCard.classList.remove('hidden');
            startLoadingStages();
        } else if (state === 'result') {
            resultCard.classList.remove('hidden');
            stopLoadingStages();
        }
    }

    function startLoadingStages() {
        const stages = UI_TRANSLATIONS[currentLanguage].loadingStages;
        let index = 0;
        loadingStage.textContent = stages[0];
        clearInterval(loadingInterval);
        loadingInterval = setInterval(() => {
            index = (index + 1) % stages.length;
            loadingStage.textContent = stages[index];
        }, 1200);
    }

    function stopLoadingStages() {
        clearInterval(loadingInterval);
    }

    // =========================================================================
    // Core Analysis Handler
    // =========================================================================
    async function handleAnalyze() {
        const message = messageInput.value.trim();

        // 1. Client-Side Validation
        if (!message) {
            showToast(currentLanguage === 'mr' ? 'कृपया तपासण्यासाठी संदेश प्रविष्ट करा.' : 
                      currentLanguage === 'hi' ? 'कृपया जांच के लिए संदेश दर्ज करें।' : 
                      'Please enter a message to analyze.', 'error');
            messageInput.focus();
            return;
        }

        if (message.length < 3) {
            showToast('Message is too short to evaluate.', 'error');
            return;
        }

        if (message.length > 5000) {
            showToast('Message exceeds maximum limit of 5,000 characters.', 'error');
            return;
        }

        // 2. Set UI to Loading State
        analyzeBtn.disabled = true;
        analyzeBtn.classList.add('is-loading');
        showState('loading');

        try {
            const response = await fetch('/api/analyze', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                },
                body: JSON.stringify({ 
                    message: message,
                    language: currentLanguage
                })
            });

            const result = await response.json();

            if (!response.ok) {
                const errorMsg = result.error || `Server responded with status ${response.status}`;
                showToast(errorMsg, 'error');
                showState('initial');
                return;
            }

            if (result.success && result.data) {
                currentAssessmentData = result.data;
                renderAssessment(result.data);
                saveScanToHistory(message, result.data);
                showState('result');
                showToast(currentLanguage === 'mr' ? 'धोका विश्लेषण यशस्वीरीत्या पूर्ण झाले' : 
                          currentLanguage === 'hi' ? 'खतरे का विश्लेषण सफलतापूर्वक पूरा हुआ' : 
                          'Threat analysis completed successfully', 'success');
            } else {
                showToast('Failed to obtain a valid assessment structure.', 'error');
                showState('initial');
            }

        } catch (err) {
            console.error('Fetch error:', err);
            showToast('Network error: Unable to connect to CyberGuard AI server.', 'error');
            showState('initial');
        } finally {
            analyzeBtn.disabled = false;
            analyzeBtn.classList.remove('is-loading');
        }
    }

    analyzeForm.addEventListener('submit', (e) => {
        e.preventDefault();
        handleAnalyze();
    });

    // =========================================================================
    // Render Assessment Result
    // =========================================================================
    function renderAssessment(data) {
        const risk = (data.risk_level || 'MEDIUM').toUpperCase();
        const conf = Math.max(0, Math.min(100, data.confidence || 75));

        // 1. Configure Risk Banner & Styling
        riskBanner.className = 'risk-banner';
        if (risk === 'HIGH') {
            riskBanner.classList.add('risk-high');
            riskLevelText.textContent = data.risk_label_localized || 'HIGH RISK';
        } else if (risk === 'LOW') {
            riskBanner.classList.add('risk-low');
            riskLevelText.textContent = data.risk_label_localized || 'LOW RISK';
        } else {
            riskBanner.classList.add('risk-medium');
            riskLevelText.textContent = data.risk_label_localized || 'MEDIUM RISK';
        }

        // Threat Type Tag
        threatTypeBadge.textContent = data.threat_type || 'Security Threat';

        // Confidence Gauge
        confidencePercent.textContent = `${conf}%`;
        confidenceFill.style.width = `${conf}%`;

        // Summary
        summaryText.textContent = data.summary || 'Security analysis complete.';

        // Timestamp
        const now = new Date();
        assessmentTimestamp.textContent = `Assessed at ${now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}`;

        // URL Security Inspector
        if (data.url_analysis && Array.isArray(data.url_analysis) && data.url_analysis.length > 0) {
            urlInspectorSection.classList.remove('hidden');
            renderUrlInspector(data.url_analysis);
        } else {
            urlInspectorSection.classList.add('hidden');
        }

        // Warning Signs List
        warningSignsList.innerHTML = '';
        const signs = Array.isArray(data.warning_signs) ? data.warning_signs : [data.warning_signs];
        signs.forEach(sign => {
            const li = document.createElement('li');
            li.innerHTML = `
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="list-icon">
                    <polygon points="12 2 2 22 22 22 12 2"/>
                    <line x1="12" y1="8" x2="12" y2="12"/>
                    <line x1="12" y1="16" x2="12.01" y2="16"/>
                </svg>
                <span>${escapeHtml(sign)}</span>
            `;
            warningSignsList.appendChild(li);
        });

        // Recommended Actions List
        recommendedActionsList.innerHTML = '';
        const actions = Array.isArray(data.recommended_actions) ? data.recommended_actions : [data.recommended_actions];
        actions.forEach(action => {
            const li = document.createElement('li');
            li.innerHTML = `
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="list-icon">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                    <polyline points="9 12 11 14 15 10"/>
                </svg>
                <span>${escapeHtml(action)}</span>
            `;
            recommendedActionsList.appendChild(li);
        });

        // Educational Coach Tip
        educationalTipText.textContent = data.educational_tip || 'Always verify unusual or urgent requests through an established out-of-band communication channel.';
    }

    // =========================================================================
    // URL Security Inspector Renderer
    // =========================================================================
    function renderUrlInspector(urls) {
        urlAnalysisList.innerHTML = '';
        urls.forEach(item => {
            const card = document.createElement('div');
            const r = item.risk_level.toLowerCase();
            card.className = `url-item-card url-${r}`;

            const badgeClass = r === 'high' ? 'badge-high' : r === 'medium' ? 'badge-med' : 'badge-low';
            
            let flagsHtml = '';
            (item.flags || []).forEach(f => {
                flagsHtml += `
                    <li class="url-flag-item">
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                            <circle cx="12" cy="12" r="10"/>
                            <line x1="12" y1="8" x2="12" y2="12"/>
                            <line x1="12" y1="16" x2="12.01" y2="16"/>
                        </svg>
                        <span>${escapeHtml(f)}</span>
                    </li>
                `;
            });

            card.innerHTML = `
                <div class="url-top-row">
                    <span class="url-domain-pill">${escapeHtml(item.domain)} (${escapeHtml(item.protocol)})</span>
                    <span class="url-risk-badge ${badgeClass}">${item.risk_level} RISK</span>
                </div>
                <ul class="url-flags-list">
                    ${flagsHtml}
                </ul>
            `;
            urlAnalysisList.appendChild(card);
        });
    }

    // =========================================================================
    // Scan History Manager (localStorage)
    // =========================================================================
    function getStoredHistory() {
        try {
            const raw = localStorage.getItem(STORAGE_KEY);
            return raw ? JSON.parse(raw) : [];
        } catch (e) {
            return [];
        }
    }

    function saveScanToHistory(message, data) {
        try {
            const history = getStoredHistory();
            const newEntry = {
                id: 'scan_' + Date.now(),
                timestamp: new Date().toISOString(),
                snippet: message.length > 70 ? message.substring(0, 70) + '...' : message,
                fullMessage: message,
                risk_level: data.risk_level,
                threat_type: data.threat_type,
                language: currentLanguage,
                data: data
            };
            // Prepend new scan, keep max 20
            history.unshift(newEntry);
            if (history.length > 20) history.pop();
            localStorage.setItem(STORAGE_KEY, JSON.stringify(history));
            updateHistoryUI();
        } catch (e) {
            console.error('Failed to save scan history:', e);
        }
    }

    function updateHistoryUI() {
        const history = getStoredHistory();
        historyCountBadge.textContent = history.length;

        historyListContainer.innerHTML = '';
        if (history.length === 0) {
            historyListContainer.innerHTML = `
                <div class="history-empty-state">
                    <p>No previous scans found in this session.</p>
                </div>
            `;
            return;
        }

        history.forEach(item => {
            const date = new Date(item.timestamp);
            const timeStr = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            const riskLower = (item.risk_level || 'medium').toLowerCase();

            const card = document.createElement('div');
            card.className = `history-item-card hist-${riskLower}`;
            card.innerHTML = `
                <div class="hist-top-row">
                    <span class="hist-risk-badge">${escapeHtml(item.risk_level)}</span>
                    <span class="hist-time">${timeStr} (${item.language ? item.language.toUpperCase() : 'EN'})</span>
                </div>
                <div class="hist-snippet">${escapeHtml(item.snippet)}</div>
            `;

            card.addEventListener('click', () => {
                // Reload this past scan into active UI
                messageInput.value = item.fullMessage;
                updateCounters();
                if (item.language && item.language !== currentLanguage) {
                    setLanguage(item.language);
                }
                currentAssessmentData = item.data;
                renderAssessment(item.data);
                showState('result');
                closeHistoryDrawer();
                showToast('Loaded past scan from history', 'success');
            });

            historyListContainer.appendChild(card);
        });
    }

    function openHistoryDrawer() {
        updateHistoryUI();
        historyDrawer.classList.remove('hidden');
        historyDrawerBackdrop.classList.remove('hidden');
    }

    function closeHistoryDrawer() {
        historyDrawer.classList.add('hidden');
        historyDrawerBackdrop.classList.add('hidden');
    }

    historyToggleBtn.addEventListener('click', openHistoryDrawer);
    closeHistoryBtn.addEventListener('click', closeHistoryDrawer);
    historyDrawerBackdrop.addEventListener('click', closeHistoryDrawer);

    clearHistoryBtn.addEventListener('click', () => {
        localStorage.removeItem(STORAGE_KEY);
        updateHistoryUI();
        showToast('Scan history cleared', 'success');
    });

    // Initialize history badge count on startup
    updateHistoryUI();

    // =========================================================================
    // Report Export & Reset Buttons
    // =========================================================================
    copyReportBtn.addEventListener('click', async () => {
        if (!currentAssessmentData) return;

        const report = `=====================================================
CYBERGUARD AI — THREAT ASSESSMENT REPORT
=====================================================
Assessed Threat Level: ${currentAssessmentData.risk_level} (${currentAssessmentData.risk_label_localized || ''})
Threat Classification: ${currentAssessmentData.threat_type}
Confidence Score:     ${currentAssessmentData.confidence}%
Language:             ${(currentAssessmentData.language || 'en').toUpperCase()}
Timestamp:            ${new Date().toLocaleString()}

EXECUTIVE SUMMARY:
${currentAssessmentData.summary}

IDENTIFIED WARNING SIGNS:
${(currentAssessmentData.warning_signs || []).map(s => `- ${s}`).join('\n')}

RECOMMENDED SAFE ACTIONS:
${(currentAssessmentData.recommended_actions || []).map(a => `[✓] ${a}`).join('\n')}

EDUCATIONAL AWARENESS TIP:
${currentAssessmentData.educational_tip}

DISCLAIMER:
CyberGuard AI provides educational cybersecurity guidance.
Always verify suspicious communications via official channels.
=====================================================`;

        try {
            await navigator.clipboard.writeText(report);
            showToast('Full security report copied to clipboard!', 'success');
        } catch (err) {
            showToast('Failed to copy report to clipboard.', 'error');
        }
    });

    reanalyzeBtn.addEventListener('click', () => {
        messageInput.focus();
        messageInput.select();
        messageInput.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });

    // =========================================================================
    // Toast Notification System
    // =========================================================================
    function showToast(message, type = 'info') {
        const toast = document.createElement('div');
        toast.className = `toast toast-${type}`;
        
        const iconSvg = type === 'error' ? `
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="toast-icon">
                <circle cx="12" cy="12" r="10"/>
                <line x1="12" y1="8" x2="12" y2="12"/>
                <line x1="12" y1="16" x2="12.01" y2="16"/>
            </svg>
        ` : `
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="toast-icon">
                <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>
                <polyline points="22 4 12 14.01 9 11.01"/>
            </svg>
        `;

        toast.innerHTML = `
            ${iconSvg}
            <span>${escapeHtml(message)}</span>
        `;

        toastContainer.appendChild(toast);

        setTimeout(() => {
            toast.style.opacity = '0';
            toast.style.transform = 'translateY(12px) scale(0.95)';
            setTimeout(() => {
                if (toast.parentNode) {
                    toast.parentNode.removeChild(toast);
                }
            }, 200);
        }, 4000);
    }

    // =========================================================================
    // Security Utility: HTML Escaping
    // =========================================================================
    function escapeHtml(str) {
        if (!str) return '';
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    }
});
