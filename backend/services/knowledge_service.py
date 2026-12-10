"""Curated cybersecurity education content: Specialisation modules, Safety Profiles, Awareness Hub, and Emergency Help."""

SPECIALISATION_MODULES = [
    {
        "id": "upi-banking",
        "title": "UPI & Banking Fraud Intelligence",
        "subtitle": "Protect against fake payment requests, PIN/OTP theft, fake bank alerts, and QR traps.",
        "icon": "credit-card",
        "highlights": [
            "Fake payment / collect requests disguised as refunds",
            "UPI PIN & OTP theft via screen-sharing or fake KYC links",
            "Fake SMS bank debit/credit alerts",
            "QR-code scams claiming you must scan to receive money",
        ],
        "key_rule": "You NEVER need to enter your UPI PIN or scan a QR code to RECEIVE money.",
        "scenarios": [
            {
                "title": "The 'Scan QR to Receive OLX/Marketplace Payment' Trap",
                "message": "Buyer says: 'I am sending Rs 8,500 now, just scan this QR code and enter your UPI PIN to accept the payment in your account.'",
                "red_flags": ["Asks to scan QR to receive funds", "Requests UPI PIN entry", "Creates rush to complete transaction"],
                "safe_action": "Decline immediately. Receiving money via UPI never requires scanning a QR code or entering a PIN.",
            },
            {
                "title": "Fake KYC Expiry Bank SMS",
                "message": "Dear Customer, your SBI YONO account will be suspended within 24 hours. Update PAN/KYC immediately at http://sbi-kyc-help.xyz",
                "red_flags": ["Urgent suspension threat", "Unofficial .xyz domain", "Impersonates bank alert"],
                "safe_action": "Ignore the link. Open the official bank app directly or verify at your branch.",
            },
        ],
        "checklist": [
            "Never share OTP, ATM PIN, CVV, or UPI PIN with anyone.",
            "Disable international transactions on cards when not travelling.",
            "Verify SMS sender IDs and always check your actual bank app balance before assuming a credit alert is real.",
        ],
    },
    {
        "id": "job-education",
        "title": "Job & Education Scam Protection",
        "subtitle": "Spot fake internships, work-from-home task scams, scholarship traps, and admission fraud.",
        "icon": "briefcase",
        "highlights": [
            "Fake internships asking for 'training' or 'laptop deposit' fees",
            "Telegram/WhatsApp part-time 'like & review' task scams",
            "Fraudulent government or merit scholarship portals",
            "Fake college/university management-quota admission guarantees",
        ],
        "key_rule": "Genuine employers and recognised scholarship bodies do not charge candidates upfront security or registration fees.",
        "scenarios": [
            {
                "title": "WhatsApp/Telegram Paid Task Escalation",
                "message": "Earn Rs 2,500 daily liking YouTube videos! Complete 3 tasks, then deposit Rs 5,000 in our VIP merchant task to unlock Rs 12,000 payout.",
                "red_flags": ["Unsolicited messaging app job offer", "Unrealistic daily pay", "Asks you to deposit money to 'unlock' earnings"],
                "safe_action": "Stop immediately. Do not send prepaid 'task deposits'—this is a classic advance-fee trap.",
            },
            {
                "title": "Fake Scholarship / Admission Processing Fee",
                "message": "Congratulations! You are selected for National Student Merit Scholarship Rs 45,000. Pay Rs 1,499 verification fee via UPI before 5 PM.",
                "red_flags": ["Short payment deadline", "Personal UPI ID instead of official .gov.in portal", "No verified application history"],
                "safe_action": "Check only official portals such as scholarships.gov.in or your university office.",
            },
        ],
        "checklist": [
            "Verify recruiter emails against the company's official domain (beware of @gmail.com HR offers).",
            "Never pay money to get an interview, offer letter, or internship certificate.",
            "Confirm university admissions strictly through official counselling portals.",
        ],
    },
    {
        "id": "social-whatsapp",
        "title": "Social Media & WhatsApp Fraud",
        "subtitle": "Recognise hacked-friend impersonation, fake profiles, lottery hoaxes, and hijacked chats.",
        "icon": "message-circle",
        "highlights": [
            "Impersonation of friends/relatives asking for urgent emergency UPI transfers",
            "Fake brand giveaways & KBC/WhatsApp lottery messages",
            "6-digit WhatsApp verification code hijacking",
            "Malicious '.apk' wedding invite or courier files",
        ],
        "key_rule": "Never forward a 6-digit WhatsApp verification code or install unknown APK files sent in chat.",
        "scenarios": [
            {
                "title": "Friend/Boss Impersonation Emergency",
                "message": "Hi, my UPI is temporarily blocked and I'm stuck at the hospital. Please send Rs 15,000 to this friend's number right now, I'll return tonight.",
                "red_flags": ["Urgent emotional pressure", "Different UPI/bank number", "Refuses or avoids a live voice call"],
                "safe_action": "Call your friend or relative on their saved phone number before sending a single rupee.",
            },
            {
                "title": "Fake APK File ('Wedding Card' or 'Traffic Challan')",
                "message": "Please download 'E-Challan_Verify.apk' or 'Wedding_Invitation.apk' to view details.",
                "red_flags": ["Executable .apk file instead of PDF/image", "Forwarded from unknown or compromised contact"],
                "safe_action": "Never install APK files from WhatsApp or SMS; they can steal SMS OTPs silently.",
            },
        ],
        "checklist": [
            "Enable Two-Step Verification (6-digit PIN) inside WhatsApp Settings -> Account.",
            "Periodically inspect WhatsApp -> Linked Devices and log out of unknown browsers.",
            "Never share any 6-digit SMS registration code with anyone.",
        ],
    },
    {
        "id": "voice-deepfake",
        "title": "Voice & Deepfake Awareness",
        "subtitle": "Evaluate suspicious voice calls, AI-cloned relative emergencies, and fake authority threats.",
        "icon": "mic",
        "highlights": [
            "Urgent 'relative in accident/arrest' calls using emotional panic",
            "Fake police, customs, or 'digital arrest' video/voice calls",
            "Transcript analysis for impersonation and coercion language",
            "Honest limitation: Satark AI never claims to prove AI voice cloning without reliable evidence",
        ],
        "key_rule": "If a caller creates panic and demands secrecy or immediate payment, hang up and verify via a known trusted number.",
        "scenarios": [
            {
                "title": "Simulated Family Emergency Voice Call",
                "message": "Voice sounds like a relative crying: 'I met with an accident, phone battery is dying, transfer Rs 30,000 to the inspector's UPI now and don't tell parents.'",
                "red_flags": ["Demands secrecy and extreme urgency", "Different phone number", "Immediate digital payment request"],
                "safe_action": "Hang up and call your family member directly on their usual saved number.",
            },
            {
                "title": "Fake 'Digital Arrest' Customs / Police Call",
                "message": "Automated IVR -> 'Inspector' says a parcel with illegal items was linked to your Aadhaar and demands staying on Skype/video call.",
                "red_flags": ["Threatens immediate arrest over video call", "Asks for 'verification transfer' to RBI/secret account"],
                "safe_action": "Indian law enforcement NEVER conducts 'digital arrests' or collects bail/verification fees over UPI/bank transfers.",
            },
        ],
        "checklist": [
            "Agree on a simple family safety question/code word for genuine emergencies.",
            "Keep social media voice/video clips private where possible.",
            "Remember: acoustic cues alone do not prove or rule out AI synthesis—verify identity out-of-band.",
        ],
    },
    {
        "id": "shopping-investment",
        "title": "Shopping & Investment Scam Protection",
        "subtitle": "Avoid fake e-commerce storefronts, unrealistic discounts, and fraudulent trading schemes.",
        "icon": "shopping-bag",
        "highlights": [
            "Clone shopping sites offering flagship electronics at 80-90% off",
            "Prepaid-only checkouts that disappear after UPI payment",
            "WhatsApp/Telegram 'VIP stock tip' and fake trading dashboards",
            "Advance-payment 'customs release' or courier scams",
        ],
        "key_rule": "If a deal or guaranteed investment return sounds too good to be true, verify independently before paying.",
        "scenarios": [
            {
                "title": "Fake Social Media Ad Store (90% Off)",
                "message": "Festive Mega Clearance! Branded shoes worth Rs 9,999 for Rs 499—prepaid UPI only, timer expires in 04:12!",
                "red_flags": ["Unrealistic discount", "Fake countdown timer", "No Cash-on-Delivery, no verifiable business address/GST"],
                "safe_action": "Check the domain age/spelling and buy only from established official websites or apps.",
            },
            {
                "title": "Fake High-Return Stock / Crypto Group",
                "message": "Join our VIP Institutional Block Trading app for 15% guaranteed weekly profit. Deposit via personal bank accounts.",
                "red_flags": ["Guaranteed returns", "App downloaded via APK instead of Play Store/App Store", "Deposits to rotating personal accounts"],
                "safe_action": "Verify advisor credentials on SEBI's official website and never install unofficial trading APKs.",
            },
        ],
        "checklist": [
            "Verify SEBI registration before following investment advice.",
            "Prefer official app stores and reputable payment gateways with buyer protection.",
            "Beware of fake tracking numbers and advance 'customs clearance' fees.",
        ],
    },
    {
        "id": "senior-citizen",
        "title": "Senior Citizen Protection",
        "subtitle": "Clear, calm, easy-to-read guidance against pension, KYC, electricity, and impersonation scams.",
        "icon": "heart-handshake",
        "highlights": [
            "Large-text, plain-language warning guides",
            "Electricity bill disconnection & gas connection threats",
            "Fake pension KYC / life-certificate ('Jeevan Pramaan') scams",
            "Screen-sharing app (AnyDesk / TeamViewer) bank-draining traps",
        ],
        "key_rule": "Never install AnyDesk, TeamViewer, or QuickSupport when asked by an unknown caller claiming to help with banking or pension.",
        "scenarios": [
            {
                "title": "Electricity Disconnection Tonight Threat",
                "message": "Dear Consumer, your electricity power will be disconnected tonight at 9:30 PM because your previous month bill was not updated. Call officer: 98XXXXXXXX.",
                "red_flags": ["Threatens sudden disconnection at night", "Asks to call a personal mobile number", "Often follows up asking to install screen-sharing app"],
                "safe_action": "Check your official electricity board app or printed bill helpline—never call mobile numbers from threat SMS.",
            },
            {
                "title": "Fake Bank Pension / Life Certificate Helper",
                "message": "Caller claims to be from your pension bank branch and asks for debit card number and OTP to update your annual life certificate.",
                "red_flags": ["Requests card digits or OTP by phone", "Asks you to read out SMS codes"],
                "safe_action": "Hang up calmly. Visit your bank branch or use official Jeevan Pramaan / Doorstep Banking channels.",
            },
        ],
        "checklist": [
            "Keep your bank's real branch phone number written down near your phone.",
            "Never share OTPs or allow remote screen access to callers.",
            "Ask a trusted family member or use Satark AI Scanner whenever an urgent message arrives.",
        ],
    },
]

PROFILE_TIPS = {
    "student": {
        "label": "Student",
        "summary": "Tips tailored to common scams reported by college & university students.",
        "note": "Selected profile guides educational tips only; it does not assume your personal risk level.",
        "tips": [
            "Watch out for fake paid internships or 'campus ambassador' offers that charge registration or kit fees.",
            "Verify merit scholarships strictly on official portals (such as scholarships.gov.in) rather than WhatsApp forwards.",
            "Be cautious of instant loan apps requesting full phone contacts and photo gallery permissions.",
            "Avoid part-time 'like/subscribe/review' Telegram tasks asking you to deposit money to unlock higher payouts.",
        ],
    },
    "working_professional": {
        "label": "Working Professional",
        "summary": "Tips focused on workplace impersonation, tax/KYC lures, and investment scams.",
        "note": "Selected profile guides educational tips only; it does not assume your personal risk level.",
        "tips": [
            "Verify urgent CEO/manager gift-card or emergency transfer emails via an independent call or workplace chat.",
            "Be skeptical of unsolicited WhatsApp/Telegram stock-tip or crypto groups promising guaranteed returns.",
            "Check income tax refund or EPFO alerts only inside official .gov.in portals—never through SMS links.",
            "Do not install unknown APK files disguised as courier updates or traffic challans on your work/personal phone.",
        ],
    },
    "senior_citizen": {
        "label": "Senior Citizen",
        "summary": "Simple, easy-to-follow safety reminders for banking, utility bills, and phone calls.",
        "note": "Selected profile guides educational tips only; it does not assume your personal risk level.",
        "tips": [
            "Never share OTPs, ATM PINs, or pension details over a phone call—real bank staff never ask for them.",
            "Ignore SMS threats saying electricity or gas will be cut tonight; check your official utility app or call a family member.",
            "Never download screen-sharing apps (like AnyDesk or TeamViewer) when asked by someone on a phone call.",
            "If someone threatens you on video call claiming to be police or customs ('digital arrest'), hang up immediately and call 1930 or family.",
        ],
    },
    "business_owner": {
        "label": "Business Owner",
        "summary": "Guidance on vendor impersonation, fake payment screenshots, and GST/invoice fraud.",
        "note": "Selected profile guides educational tips only; it does not assume your personal risk level.",
        "tips": [
            "Verify incoming UPI/NEFT payments directly inside your bank app or soundbox—never rely solely on a customer's payment screenshot.",
            "Double-check vendor bank-account-change requests over a previously known phone number.",
            "Train staff never to scan QR codes or approve UPI collect requests to 'receive' business payouts.",
            "Monitor GST/MSME/current-account alerts regularly and restrict admin access on shared shop devices.",
        ],
    },
    "general_user": {
        "label": "General User",
        "summary": "Essential everyday digital safety habits for messaging, UPI, links, and privacy.",
        "note": "Selected profile guides educational tips only; it does not assume your personal risk level.",
        "tips": [
            "Pause before clicking urgent links about KYC expiry, prize wins, or parcel customs holds.",
            "Enable Two-Factor Authentication (2FA) on email, WhatsApp, and social media accounts.",
            "Keep UPI PINs and OTPs strictly private; you never enter a PIN to receive money.",
            "Use Masked Aadhaar when sharing ID copies with non-essential services.",
        ],
    },
}

AWARENESS_HUB_ARTICLES = [
    {
        "id": "phishing",
        "title": "What is Phishing?",
        "read_time": "2 min read",
        "summary": "Phishing uses fake emails, SMS, or lookalike websites to trick you into entering passwords, OTPs, or card details.",
        "example": "An SMS saying 'Your bank account is frozen, verify at sbi-update-kyc.xyz' leading to a fake login page.",
        "warning_signs": [
            "Misspelled or unusual domain names (e.g., bank-verify.xyz instead of bank's official domain)",
            "Urgent threats of account closure or legal action",
            "Requests for OTPs, PINs, or full card numbers",
        ],
        "safety_tips": [
            "Type the official website yourself or open the official mobile app.",
            "Inspect the full URL before entering any login or payment information.",
        ],
    },
    {
        "id": "upi-fraud",
        "title": "What is UPI Fraud?",
        "read_time": "3 min read",
        "summary": "UPI fraud tricks users into authorizing an outgoing payment while believing they are receiving money or a cashback.",
        "example": "A buyer sends a 'Collect Request' or QR code and tells you to enter your UPI PIN to receive payment.",
        "warning_signs": [
            "Any request asking you to enter your UPI PIN to receive funds",
            "QR codes shared on WhatsApp for 'cashback' or 'refunds'",
            "Fake payment confirmation screenshots without an actual balance credit",
        ],
        "safety_tips": [
            "UPI PIN is ONLY for sending money—never for receiving money.",
            "Always check your bank balance or UPI app history directly to confirm receipt.",
        ],
    },
    {
        "id": "otp-fraud",
        "title": "What is OTP Fraud?",
        "read_time": "2 min read",
        "summary": "One-Time Passwords (OTPs) confirm high-risk actions like banking transfers, card payments, or account takeovers.",
        "example": "A caller claims to be a courier agent or bank representative and asks for a 6-digit code 'to cancel an order' or 'complete KYC'.",
        "warning_signs": [
            "Caller asks you to read out an SMS code",
            "SMS arrives for a transaction or WhatsApp login you did not start",
            "Caller asks you to install screen-mirroring apps so they can 'assist' you",
        ],
        "safety_tips": [
            "Read the full SMS text carefully—it states what the OTP actually authorizes.",
            "Never share any OTP with anyone, regardless of who they claim to be.",
        ],
    },
    {
        "id": "fake-job-scams",
        "title": "How Do Fake Job Scams Work?",
        "read_time": "3 min read",
        "summary": "Scammers offer easy remote work, high salaries, or prestigious internships, then extract upfront fees or task deposits.",
        "example": "Telegram groups paying Rs 150 for initial video likes, then demanding Rs 5,000-50,000 prepaid 'merchant tasks'.",
        "warning_signs": [
            "Job offers via WhatsApp/Telegram without formal interviews",
            "Requests for registration, background-check, or training fees",
            "Recruiters using free personal email IDs instead of corporate domains",
        ],
        "safety_tips": [
            "Never pay money to earn money or secure a job offer.",
            "Verify openings on the company's official careers page.",
        ],
    },
    {
        "id": "fake-investment-scams",
        "title": "How Do Fake Investment Scams Work?",
        "read_time": "3 min read",
        "summary": "Fraudsters lure victims into fake stock, IPO, or crypto apps showing fabricated profits until large sums are deposited.",
        "example": "A social media ad adds you to a 'VIP trading academy' using a cloned trading app where withdrawals are later blocked for 'tax fees'.",
        "warning_signs": [
            "Promises of guaranteed daily or weekly profits",
            "Instructions to download trading apps via APK links instead of official app stores",
            "Deposits routed to random individual bank accounts or changing UPI IDs",
        ],
        "safety_tips": [
            "Verify investment advisors and brokers on SEBI's official registry.",
            "Be wary of withdrawal fees demanded to release supposed profits.",
        ],
    },
    {
        "id": "impersonation-scams",
        "title": "How Do Impersonation Scams Work?",
        "read_time": "3 min read",
        "summary": "Scammers pretend to be police, customs, bank officials, or even distressed friends and relatives to force rapid action.",
        "example": "A video caller in a fake uniform claims your Aadhaar was used in an illegal parcel and threatens 'digital arrest' unless you transfer verification funds.",
        "warning_signs": [
            "Demands to stay continuously on a video/voice call and tell nobody",
            "Claims that transferring money proves your innocence",
            "Urgent friend-in-trouble texts asking to pay an unfamiliar UPI ID",
        ],
        "safety_tips": [
            "No Indian police or government agency conducts 'digital arrests' or collects security deposits online.",
            "Hang up and call the person or official office on a verified independent number.",
        ],
    },
    {
        "id": "suspicious-links",
        "title": "How Can Users Identify Suspicious Links?",
        "read_time": "2 min read",
        "summary": "Carefully reading the domain name from right to left before the first slash reveals who really owns a link.",
        "example": "In 'https://sbi.kyc-update.support-login.xyz/auth', the real domain is 'support-login.xyz', NOT 'sbi.co.in'.",
        "warning_signs": [
            "Brand names placed in subdomains (e.g., hdfc.verify-now.top)",
            "Shortened URLs hiding the destination",
            "HTTP (no lock icon) or raw IP addresses like http://192.0.2.1/login",
        ],
        "safety_tips": [
            "Look at the word immediately before '.com', '.in', '.gov.in', or '.co.in'.",
            "Test suspicious links in Satark AI's URL Scanner before opening.",
        ],
    },
    {
        "id": "after-losing-money",
        "title": "What Should Someone Do After Losing Money Online?",
        "read_time": "3 min read",
        "summary": "Speed matters in the 'golden hour' after online financial fraud. Immediate reporting helps freeze funds before they are withdrawn.",
        "example": "Calling 1930 and alerting your bank within minutes can help put a lien on fraudulent recipient accounts.",
        "warning_signs": [
            "Beware of 'recovery agents' on social media claiming they can hack back your lost money for a fee—that is a second scam.",
        ],
        "safety_tips": [
            "1. Call 1930 immediately (India Cyber Financial Fraud Helpline).",
            "2. Call your bank's official fraud helpline to freeze cards/accounts and record a dispute.",
            "3. File a detailed complaint at https://cybercrime.gov.in/ with transaction IDs and screenshots.",
            "4. Preserve all chats, phone numbers, URLs, and bank reference numbers.",
        ],
    },
]

EMERGENCY_HELP_DATA = {
    "country": "India",
    "critical_notice": "If financial credentials, OTPs, or money have been compromised, contact your bank IMMEDIATELY using the official phone number on your bank card or official website, and dial 1930.",
    "helplines": [
        {
            "name": "National Cyber Financial Fraud Helpline",
            "number": "1930",
            "availability": "24 x 7",
            "description": "Report online financial fraud (UPI, bank transfer, card, phishing loss) immediately to trigger bank-to-bank fund freeze requests.",
            "url": "https://cybercrime.gov.in/",
        },
        {
            "name": "National Cyber Crime Reporting Portal",
            "number": "https://cybercrime.gov.in/",
            "availability": "Online 24 x 7",
            "description": "Official Government of India portal to file complaints for cyber financial fraud, identity theft, social media abuse, and document/photo misuse.",
            "url": "https://cybercrime.gov.in/",
        },
        {
            "name": "UIDAI Aadhaar Helpline",
            "number": "1947",
            "availability": "Official UIDAI Support",
            "description": "Guidance for Aadhaar biometric lock/unlock and checking authentication history via myaadhaar.uidai.gov.in.",
            "url": "https://myaadhaar.uidai.gov.in/",
        },
        {
            "name": "National Emergency Number",
            "number": "112",
            "availability": "24 x 7",
            "description": "Immediate police assistance for physical threats, ongoing blackmail, or urgent local emergencies.",
            "url": None,
        },
    ],
    "bank_contact_guidance": [
        "Use ONLY the customer care number printed on the back of your debit/credit card or listed on your bank's official website.",
        "Never search 'bank customer care number' on random search ads or social media—scammers frequently plant fake helpline numbers.",
        "Ask your bank to immediately block/hotlist compromised cards, freeze netbanking/UPI if needed, and log a fraud dispute reference number.",
    ],
    "evidence_preservation": [
        "Take clear screenshots of suspicious chats, caller numbers, UPI IDs, and fraudulent websites before deleting or blocking.",
        "Save bank SMS alerts, UTR / transaction reference numbers, and account statement extracts.",
        "Keep full email headers if the scam happened over email.",
        "Do NOT delete financial transaction records or format your phone until evidence is safely backed up.",
    ],
}
