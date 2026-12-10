"""Real-time URL inspection (DNS, TLS certificate, redirect & Google Safe Browsing) and Phone intelligence service."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import certifi
import httpx

from backend.config import settings
from backend.schemas import LanguageCode, ScanAnalysisResponse

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "rb.gy",
    "cutt.ly",
    "is.gd",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
}

SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "click",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "loan",
    "work",
    "zip",
    "mov",
    "icu",
    "cfd",
    "sbs",
}

OFFICIAL_BRAND_DOMAINS = {
    "sbi": {"onlinesbi.sbi", "sbi.co.in", "bank.sbi"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "axis": {"axisbank.com"},
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "gpay": {"pay.google.com", "google.com"},
    "uidai": {"uidai.gov.in", "myaadhaar.uidai.gov.in"},
    "aadhaar": {"uidai.gov.in", "myaadhaar.uidai.gov.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "epfo": {"epfindia.gov.in"},
    "irctc": {"irctc.co.in"},
    "cybercrime": {"cybercrime.gov.in"},
    "rbi": {"rbi.org.in"},
    "npci": {"npci.org.in"},
}

PHISHING_PATH_KEYWORDS = {
    "kyc",
    "verify",
    "verification",
    "login",
    "signin",
    "update-pan",
    "aadhaar-update",
    "reward",
    "cashback",
    "claim",
    "refund",
    "suspend",
    "unblock",
    "otp",
    "pin",
    "apk",
}

VERIFIED_HELPLINES = {
    "1930": "National Cyber Crime Financial Fraud Helpline (India)",
    "112": "National Emergency Helpline (India)",
    "100": "Police Emergency Helpline (India)",
    "1091": "Women Helpline (India)",
    "1098": "Childline Helpline (India)",
    "1947": "UIDAI Aadhaar Official Toll-Free Helpline",
    "155260": "Legacy Cyber Fraud Helpline (now unified with 1930)",
    "1800112211": "SBI Official Toll-Free Helpline (verify via sbi.co.in)",
}

COUNTRY_PREFIXES = {
    "91": "India (+91)",
    "1": "USA / Canada (+1)",
    "44": "United Kingdom (+44)",
    "971": "UAE (+971)",
    "65": "Singapore (+65)",
    "92": "Pakistan (+92)",
    "855": "Cambodia (+855)",
    "95": "Myanmar (+95)",
    "856": "Laos (+856)",
    "234": "Nigeria (+234)",
}


def _host_matches_official(host: str, official_domains: set[str]) -> bool:
    return any(host == dom or host.endswith("." + dom) for dom in official_domains)


def _is_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return not (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )
    except ValueError:
        return False


def _inspect_dns_sync(host: str) -> tuple[bool, list[str], bool]:
    """Resolve DNS in real time. Returns (resolved, public_ips, has_blocked_private_ip)."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        ips = sorted({info[4][0] for info in infos if info and info[4]})
        if not ips:
            return False, [], False
        public_ips = [ip for ip in ips if _is_public_ip(ip)]
        has_private = any(not _is_public_ip(ip) for ip in ips)
        return True, public_ips, has_private
    except Exception:
        return False, [], False


def _inspect_tls_sync(host: str) -> dict:
    """Perform real-time TLS handshake on port 443 to inspect certificate issuer and age."""
    ctx = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((host, 443), timeout=3.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                issuer_parts = dict(x[0] for x in cert.get("issuer", ()))
                issuer_org = issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown CA"
                not_before_str = cert.get("notBefore")
                age_days = None
                if not_before_str:
                    nb = datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    age_days = (datetime.now(timezone.utc) - nb).days
                return {
                    "tls_valid": True,
                    "issuer": issuer_org,
                    "age_days": age_days,
                    "error": None,
                }
    except ssl.SSLCertVerificationError as exc:
        return {"tls_valid": False, "issuer": None, "age_days": None, "error": f"TLS certificate verification failed: {exc.reason}"}
    except Exception:
        return {"tls_valid": None, "issuer": None, "age_days": None, "error": "Port 443 TLS check timed out or unreachable"}


async def _probe_http_redirect(url: str) -> dict:
    """Safely inspect HTTP status and single-hop redirect location without downloading body."""
    try:
        async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
            resp = await client.head(url, headers={"User-Agent": "SatarkAI-URLScanner/1.0"})
            if resp.status_code == 405:
                async with client.stream("GET", url, headers={"User-Agent": "SatarkAI-URLScanner/1.0"}) as get_resp:
                    return {
                        "status_code": get_resp.status_code,
                        "location": get_resp.headers.get("location"),
                        "hsts": "strict-transport-security" in get_resp.headers,
                    }
            return {
                "status_code": resp.status_code,
                "location": resp.headers.get("location"),
                "hsts": "strict-transport-security" in resp.headers,
            }
    except Exception:
        return {"status_code": None, "location": None, "hsts": False}


async def _check_google_safe_browsing(url: str) -> tuple[str, list[str]]:
    """Query Google Safe Browsing API v4 if configured."""
    if not settings.safe_browsing_enabled:
        return ("Safe Browsing API key not set; real-time DNS, TLS certificate & redirect checks used.", [])

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={settings.safe_browsing_api_key}"
    payload = {
        "client": {"clientId": "satarkai", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.post(endpoint, json=payload)
            if resp.status_code != 200:
                return (f"Safe Browsing API returned HTTP {resp.status_code}; real-time DNS/TLS checks applied.", [])
            data = resp.json()
            matches = data.get("matches", [])
            if matches:
                threats = sorted({m.get("threatType", "THREAT_MATCH") for m in matches})
                return ("Flagged by Google Safe Browsing.", threats)
            return ("Checked via Google Safe Browsing (no active threat listing at check time).", [])
    except Exception:
        return ("Safe Browsing lookup timed out; real-time DNS/TLS checks applied.", [])


async def analyze_url(raw_url: str, language: LanguageCode = "en") -> ScanAnalysisResponse:
    """Validate URL syntax, inspect phishing patterns, and run live DNS/TLS/redirect checks."""
    candidate = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "https://" + candidate

    parsed = urlparse(candidate)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return ScanAnalysisResponse(
            scan_type="url",
            risk_level="MEDIUM",
            scam_category="INVALID_OR_MALFORMED_URL",
            confidence="HIGH",
            warning_signs=["URL structure could not be parsed safely as an http/https web address."],
            suspicious_patterns=["Malformed URL"],
            explanation="The entered text does not look like a valid standard web link. Treat unexpected or malformed links with caution.",
            recommended_actions=[
                "Do not open malformed or unfamiliar links.",
                "Verify the official website address directly through a trusted search or official app.",
            ],
            evidence_sufficient=False,
            insufficient_evidence_note="URL syntax is invalid; real-time lookup could not be performed.",
            external_verification_status="Invalid URL syntax",
            analysis_mode="SATARK_AI_ENGINE",
            disclaimer="A URL check cannot guarantee a website is legitimate. Never enter OTPs, UPI PINs, or banking passwords on unverified pages.",
        )

    host = (parsed.hostname or "").lower()
    if not host or "." not in host:
        return ScanAnalysisResponse(
            scan_type="url",
            risk_level="MEDIUM",
            scam_category="INVALID_OR_MALFORMED_URL",
            confidence="MEDIUM",
            warning_signs=["Missing standard domain name in URL."],
            suspicious_patterns=["No valid domain suffix"],
            explanation="The link lacks a valid domain name and cannot be verified.",
            recommended_actions=["Do not open this link or submit personal details."],
            evidence_sufficient=False,
            insufficient_evidence_note="Incomplete domain name provided.",
            external_verification_status="Invalid domain format",
            analysis_mode="SATARK_AI_ENGINE",
            disclaimer="Absence of threat indicators does not guarantee website safety.",
        )

    warning_signs: list[str] = []
    patterns: list[str] = []
    score = 0

    if parsed.scheme == "http":
        warning_signs.append("Uses unencrypted HTTP instead of HTTPS.")
        patterns.append("Unencrypted HTTP protocol")
        score += 2

    if "@" in parsed.netloc:
        warning_signs.append("Contains '@' inside the authority section, a common redirect deception trick.")
        patterns.append("Credential/redirect '@' obfuscation")
        score += 4

    is_ip_literal = False
    try:
        ipaddress.ip_address(host)
        is_ip_literal = True
        warning_signs.append("Uses a raw IP address instead of a registered domain name.")
        patterns.append("Raw IP host")
        score += 4
    except ValueError:
        pass

    if "xn--" in host:
        warning_signs.append("Contains Punycode ('xn--'), which can disguise lookalike international characters.")
        patterns.append("IDN homograph / Punycode")
        score += 3

    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        warning_signs.append(f"Uses high-risk top-level domain '.{tld}' frequently seen in disposable scam pages.")
        patterns.append(f"High-risk TLD .{tld}")
        score += 2

    if host in URL_SHORTENERS:
        warning_signs.append("Uses a URL shortener that hides the final destination website.")
        patterns.append("Shortened URL")
        score += 2

    if host.count(".") >= 3 and not is_ip_literal:
        warning_signs.append("Unusually deep subdomain chain, often used to mimic trusted brands.")
        patterns.append("Excessive subdomains")
        score += 2

    for brand, official_set in OFFICIAL_BRAND_DOMAINS.items():
        if brand in host and not _host_matches_official(host, official_set):
            warning_signs.append(
                f"References '{brand}' in the domain name, but does not match official {brand.upper()} domains ({', '.join(sorted(official_set))})."
            )
            patterns.append(f"Lookalike brand impersonation ({brand})")
            score += 5

    lower_full = candidate.lower()
    matched_keywords = [kw for kw in PHISHING_PATH_KEYWORDS if kw in lower_full]
    if matched_keywords:
        warning_signs.append(
            f"Contains sensitive action keywords often used in phishing lures: {', '.join(matched_keywords[:4])}."
        )
        patterns.append("Phishing lure keywords in URL")
        score += 2

    # --- Real-time Network Checks (SSRF-protected) ---
    rt_notes: list[str] = []
    if is_ip_literal and not _is_public_ip(host):
        rt_notes.append("Private/local network IP address blocked from outbound probe.")
    else:
        dns_ok, public_ips, has_private = await asyncio.to_thread(_inspect_dns_sync, host)
        if has_private and not public_ips:
            rt_notes.append("Domain resolved to a non-public IP; outbound probe skipped for safety.")
        elif not dns_ok:
            rt_notes.append("Real-time DNS: domain did not resolve (offline, mistyped, or already taken down).")
        else:
            rt_notes.append(f"Real-time DNS: resolved ({len(public_ips)} public IP).")
            tls_info = await asyncio.to_thread(_inspect_tls_sync, host)
            if tls_info["tls_valid"] is False:
                score += 4
                warning_signs.append(tls_info["error"])
                patterns.append("Invalid SSL/TLS certificate")
                rt_notes.append("Real-time TLS: certificate validation failed.")
            elif tls_info["tls_valid"] is True:
                age = tls_info["age_days"]
                rt_notes.append(f"Real-time TLS: valid certificate by {tls_info['issuer']} (issued {age} days ago)." if age is not None else f"Real-time TLS: valid certificate by {tls_info['issuer']}.")
                if age is not None and age <= 14:
                    score += 2
                    warning_signs.append(f"TLS certificate was issued very recently ({age} days ago), common for newly spun-up scam pages.")
                    patterns.append("Freshly issued TLS certificate")

            probe = await _probe_http_redirect(candidate)
            if probe["status_code"] is not None:
                rt_notes.append(f"HTTP probe: status {probe['status_code']}.")
                if probe["location"]:
                    loc_host = (urlparse(probe["location"]).hostname or "").lower()
                    if loc_host and loc_host != host:
                        warning_signs.append(f"Redirects to external destination '{loc_host}'.")
                        patterns.append("Cross-domain redirect")
                        score += 1
                        for brand, official_set in OFFICIAL_BRAND_DOMAINS.items():
                            if brand in loc_host and not _host_matches_official(loc_host, official_set):
                                warning_signs.append(f"Redirect target '{loc_host}' appears to impersonate {brand.upper()}.")
                                score += 4

    gsb_status, ext_threats = await _check_google_safe_browsing(candidate)
    if ext_threats:
        warning_signs.append(f"Flagged by Google Safe Browsing for: {', '.join(ext_threats)}.")
        patterns.extend(ext_threats)
        score += 6

    ext_status = f"{gsb_status} | {' '.join(rt_notes)}".strip(" |")

    if score >= 5:
        risk_level = "HIGH"
        category = "PHISHING_OR_BRAND_IMPERSONATION"
        confidence = "HIGH" if ext_threats or score >= 7 else "MEDIUM"
        explanation = (
            f"Multiple high-risk URL indicators were detected on '{host}', suggesting possible phishing or brand impersonation."
        )
    elif score >= 2:
        risk_level = "MEDIUM"
        category = "SUSPICIOUS_URL_INDICATORS"
        confidence = "MEDIUM"
        explanation = (
            f"Some caution indicators were observed on '{host}'. Verify the domain carefully before interacting."
        )
    else:
        risk_level = "LOW"
        category = "NO_OBVIOUS_RED_FLAGS"
        confidence = "MEDIUM" if rt_notes else "LOW"
        explanation = (
            f"No obvious phishing red flags were detected on '{host}' during structural and live DNS/TLS checks. "
            "However, even valid-certificate websites can still be fraudulent—always verify independently."
        )

    evidence_sufficient = score >= 2 or bool(ext_threats) or bool(rt_notes)
    insufficient_note = None
    if score < 2 and not settings.safe_browsing_enabled:
        insufficient_note = (
            "No structural or TLS red flags appeared, but without full brand ownership verification, never assume an unfamiliar website is safe."
        )

    actions = [
        "Open official banking, UPI, and government portals only by typing known addresses or using official apps.",
        "Never enter OTPs, UPI PINs, Aadhaar/PAN details, or card CVVs on links received via SMS or WhatsApp.",
    ]
    if risk_level == "HIGH":
        actions.insert(0, "Do not open or forward this link. Close the tab if you already clicked it.")

    return ScanAnalysisResponse(
        scan_type="url",
        risk_level=risk_level,
        scam_category=category,
        confidence=confidence,
        warning_signs=warning_signs or ["No obvious structural URL anomalies detected in live inspection."],
        suspicious_patterns=patterns,
        explanation=explanation,
        recommended_actions=actions,
        evidence_sufficient=evidence_sufficient,
        insufficient_evidence_note=insufficient_note,
        external_verification_status=ext_status,
        analysis_mode="SATARK_AI_ENGINE",
        disclaimer="Satark AI never guarantees that a URL is completely safe. Always verify the exact domain before entering any personal data.",
    )


def _normalize_phone(raw_phone: str) -> str:
    cleaned = re.sub(r"[\s\-().]", "", raw_phone.strip())
    if re.fullmatch(r"[6-9]\d{9}", cleaned):
        return "+91" + cleaned
    if re.fullmatch(r"0[6-9]\d{9}", cleaned):
        return "+91" + cleaned[1:]
    if re.fullmatch(r"91[6-9]\d{9}", cleaned):
        return "+" + cleaned
    return cleaned


def analyze_phone_number(
    raw_phone: str, context: str = "", language: LanguageCode = "en"
) -> ScanAnalysisResponse:
    """Analyze phone number numbering plan, official helpline status, and call behavior without false accusations."""
    normalized = _normalize_phone(raw_phone)
    digits_only = re.sub(r"\D", "", normalized)

    if len(digits_only) < 3 or len(digits_only) > 15:
        return ScanAnalysisResponse(
            scan_type="phone",
            risk_level="LOW",
            scam_category="INVALID_PHONE_FORMAT",
            confidence="LOW",
            warning_signs=["Phone number format does not match standard local or international numbering."],
            suspicious_patterns=["Invalid length/format"],
            explanation="Please enter a valid phone number (e.g., 10-digit Indian mobile number, +91XXXXXXXXXX, or official helpline shortcode).",
            recommended_actions=["Double-check the phone number before looking it up."],
            evidence_sufficient=False,
            insufficient_evidence_note="Invalid phone number format; numbering inspection cannot be performed.",
            external_verification_status="Invalid phone format",
            analysis_mode="SATARK_AI_ENGINE",
            disclaimer="Satark AI does not accuse any phone number of fraud without verified supporting evidence.",
        )

    if digits_only in VERIFIED_HELPLINES:
        return ScanAnalysisResponse(
            scan_type="phone",
            risk_level="LOW",
            scam_category="OFFICIAL_HELPLINE_REFERENCE",
            confidence="HIGH",
            warning_signs=[],
            suspicious_patterns=[],
            explanation=f"'{digits_only}' matches the official public helpline reference: {VERIFIED_HELPLINES[digits_only]}. Note that scammers can spoof caller IDs, so never share OTPs or PINs on incoming calls.",
            recommended_actions=[
                "If someone called you claiming to be from this helpline and asked for OTP/PIN/money, disconnect and dial the official number yourself.",
                "Never share OTPs, UPI PINs, or remote-screen access on any incoming call.",
            ],
            evidence_sufficient=True,
            external_verification_status="Verified Official Public Helpline Directory",
            analysis_mode="SATARK_AI_ENGINE",
            disclaimer="Caller IDs can be spoofed. When in doubt, hang up and dial the official number independently.",
        )

    # Identify numbering plan metadata
    numbering_notes: list[str] = []
    suspicious_patterns: list[str] = []
    if digits_only.startswith("140") and len(digits_only) == 10:
        numbering_notes.append("Matches India TRAI 140-series registered telemarketing format (promotional/sales calls).")
    elif digits_only.startswith("1600") and len(digits_only) in {10, 11}:
        numbering_notes.append("Matches India RBI/TRAI 1600-series transactional & banking service call prefix.")
    elif normalized.startswith("+91") and len(digits_only) == 12:
        numbering_notes.append("Standard Indian 10-digit mobile number (+91). Legitimate banks, police, and government agencies do NOT conduct KYC updates or legal arrests from personal 10-digit mobile numbers.")
    elif digits_only.startswith("1800"):
        numbering_notes.append("Toll-free format (1800). Verify the number against the official company website before trusting it.")
    else:
        for code, country_label in COUNTRY_PREFIXES.items():
            if digits_only.startswith(code) and len(digits_only) >= 10:
                numbering_notes.append(f"International prefix detected: {country_label}.")
                if code != "91":
                    suspicious_patterns.append(f"International caller prefix (+{code})")
                break

    # Analyze caller behavior from user's context
    context_lower = (context or "").lower()
    context_flags: list[str] = []
    actions = [
        "Never judge safety solely by caller ID or whether a number is listed online.",
        "Never share OTPs, UPI PINs, Aadhaar/PAN photos, or screen-sharing access with unknown callers.",
        "If the caller claims to be from your bank, police, or courier company, hang up and dial the official published number yourself.",
    ]

    if any(k in context_lower for k in ("otp", "pin", "cvv", "kyc", "pan", "aadhaar", "block")):
        context_flags.append("Call context indicates credential/KYC harvesting (OTP, PIN, or urgent account block claim).")
        suspicious_patterns.append("OTP / KYC request")
    if any(k in context_lower for k in ("anydesk", "teamviewer", "quicksupport", "screen share", "apk")):
        context_flags.append("Call context mentions remote screen-sharing or APK installation—a critical bank-draining red flag.")
        suspicious_patterns.append("Remote access / APK trap")
        actions.insert(0, "Do NOT install AnyDesk, TeamViewer, QuickSupport, or any APK sent by a caller.")
    if any(k in context_lower for k in ("customs", "parcel", "drugs", "police", "cbi", "ncb", "digital arrest", "warrant", "trai")):
        context_flags.append("Call context matches 'Digital Arrest' / fake customs or police extortion tactics.")
        suspicious_patterns.append("Authority impersonation")
        actions.insert(0, "Indian police, TRAI, and customs NEVER conduct 'digital arrests' or demand verification transfers over calls.")
    if any(k in context_lower for k in ("electricity", "power cut", "disconnect", "gas")):
        context_flags.append("Call context matches utility bill disconnection threat scam.")
        suspicious_patterns.append("Utility disconnection threat")

    has_strong_context_risk = len(context_flags) >= 1
    if len(context_flags) >= 2 or any("Remote access" in p or "Authority" in p or "OTP" in p for p in suspicious_patterns):
        risk_level = "HIGH" if has_strong_context_risk else "LOW"
        category = "SUSPICIOUS_CALL_BEHAVIOR_DETECTED"
        confidence = "MEDIUM"
    elif numbering_notes and "International" in numbering_notes[0] and context_lower:
        risk_level = "MEDIUM"
        category = "UNVERIFIED_INTERNATIONAL_CALLER"
        confidence = "LOW"
    else:
        risk_level = "LOW"
        category = "UNVERIFIED_NUMBER_INSUFFICIENT_INTEL"
        confidence = "LOW"

    all_warnings = context_flags + numbering_notes
    explanation = (
        f"Numbering check for {normalized}: {' '.join(numbering_notes)} "
        + (
            "Based on the call behavior you described, strong fraud warning indicators are present—treat this interaction as high risk."
            if risk_level == "HIGH"
            else "There is no verified public telecom fraud record attached to this raw number alone. Absence of a report never guarantees a caller is genuine—always evaluate what the caller asked for."
        )
    )

    return ScanAnalysisResponse(
        scan_type="phone",
        risk_level=risk_level,
        scam_category=category,
        confidence=confidence,
        warning_signs=all_warnings or ["No verified threat record available for this standalone number."],
        suspicious_patterns=suspicious_patterns,
        explanation=explanation,
        recommended_actions=actions,
        evidence_sufficient=has_strong_context_risk,
        insufficient_evidence_note=(
            None
            if has_strong_context_risk
            else "No standalone caller database can verify whether an ordinary 10-digit mobile number is safe or fraudulent. Describe what the caller said in the context box for deeper analysis."
        ),
        external_verification_status="Satark AI Numbering-Plan & Behavior Analysis (no unsupported accusations made)",
        analysis_mode="SATARK_AI_ENGINE",
        disclaimer="Satark AI never labels a phone number fraudulent without supporting evidence, and never guarantees an unlisted caller is safe.",
    )
