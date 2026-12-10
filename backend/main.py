"""Main FastAPI application for Satark AI."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.config import BASE_DIR, settings
from backend.database import db
from backend.schemas import (
    DetectiveIncidentRequest,
    DetectiveReportResponse,
    LanguageCode,
    LoginRequest,
    PhoneScanRequest,
    ProfileUpdateRequest,
    RegisterRequest,
    ScanAnalysisResponse,
    TextScanRequest,
    URLScanRequest,
)
from backend.security import (
    create_session_token,
    enforce_rate_limit,
    hash_password,
    redact_sensitive_text,
    validate_and_load_image,
    validate_audio_upload,
    verify_password,
    verify_session_token,
)
from backend.services.ai_service import analyze_scam_content, analyze_voice_recording
from backend.services.detective_service import run_detective_investigation
from backend.services.knowledge_service import (
    AWARENESS_HUB_ARTICLES,
    EMERGENCY_HELP_DATA,
    PROFILE_TIPS,
    SPECIALISATION_MODULES,
)
from backend.services.ocr_service import extract_text_from_screenshot
from backend.services.url_phone_service import analyze_phone_number, analyze_url

FRONTEND_DIR = BASE_DIR / "frontend"

app = FastAPI(
    title="Satark AI API",
    description="Satark AI – Your AI-Powered Digital Safety Partner",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8000", "http://localhost:8000"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-Guest-Id"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "public, max-age=60"
    return response


def _resolve_owner_id(
    authorization: Optional[str] = Header(default=None),
    x_guest_id: Optional[str] = Header(default=None),
) -> tuple[str, Optional[dict]]:
    """Resolve authenticated user ID or scoped guest session ID."""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        payload = verify_session_token(token)
        if payload:
            user = db.get_user_by_id(payload["sub"])
            if user:
                return user["id"], user
    guest = (x_guest_id or "").strip()
    if guest and len(guest) <= 64 and guest.replace("-", "").isalnum():
        return f"guest-{guest}", None
    return "guest-default", None


def _require_authenticated_user(authorization: Optional[str] = Header(default=None)) -> dict:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Authentication required.")
    token = authorization.split(" ", 1)[1].strip()
    payload = verify_session_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Session expired or invalid. Please sign in again.")
    user = db.get_user_by_id(payload["sub"])
    if not user:
        raise HTTPException(status_code=401, detail="User account not found.")
    return user


# --- Health & System Status ---
@app.get("/api/health")
async def health_check():
    return {
        "status": "ok",
        "app": settings.app_name,
        "ai_mode": "LIVE_GEMINI" if settings.ai_live_enabled else "SATARK_AI_ENGINE",
        "safe_browsing_mode": "LIVE_API" if settings.safe_browsing_enabled else "LIVE_DNS_TLS",
    }


# --- Authentication & Personal Safety Profiles ---
@app.post("/api/auth/register")
async def register_user(req: RegisterRequest, request: Request):
    enforce_rate_limit(request, "auth")
    if db.get_user_by_email(req.email):
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    user = db.create_user(
        full_name=req.full_name,
        email=req.email,
        password_hash=hash_password(req.password),
        profile_type=req.profile_type,
    )
    token = create_session_token(user["id"], user["email"])
    return {"token": token, "user": user}


@app.post("/api/auth/login")
async def login_user(req: LoginRequest, request: Request):
    enforce_rate_limit(request, "auth")
    user_row = db.get_user_by_email(req.email)
    if not user_row or not verify_password(req.password, user_row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    user = {
        "id": user_row["id"],
        "full_name": user_row["full_name"],
        "email": user_row["email"],
        "profile_type": user_row["profile_type"],
        "created_at": user_row["created_at"],
    }
    token = create_session_token(user["id"], user["email"])
    return {"token": token, "user": user}


@app.get("/api/auth/me")
async def get_me(user: dict = Depends(_require_authenticated_user)):
    return {"user": user}


@app.put("/api/profile")
async def update_profile(req: ProfileUpdateRequest, user: dict = Depends(_require_authenticated_user)):
    updated = db.update_user_profile(user["id"], req.profile_type)
    return {"user": updated, "profile_guidance": PROFILE_TIPS[req.profile_type]}


# --- AI Scam Scanner Endpoints ---
@app.post("/api/scan/text", response_model=ScanAnalysisResponse)
async def scan_text(
    req: TextScanRequest,
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_guest_id: Optional[str] = Header(default=None),
):
    enforce_rate_limit(request, "scan")
    owner_id, _ = _resolve_owner_id(authorization, x_guest_id)
    result = await analyze_scam_content(
        content=req.content,
        scan_type="text",
        channel=req.channel,
        language=req.language,
    )
    if req.save_to_history:
        safe_snippet, _ = redact_sensitive_text(req.content[:140])
        scan_id = db.add_scan_record(
            owner_id=owner_id,
            scan_type="text",
            scam_category=result.scam_category,
            risk_level=result.risk_level,
            short_summary=f"{result.explanation} (Snippet: {safe_snippet})",
            analysis_mode=result.analysis_mode,
            details={
                "warning_signs": result.warning_signs,
                "recommended_actions": result.recommended_actions,
                "confidence": result.confidence,
            },
        )
        result.scan_id = scan_id
    return result


@app.post("/api/scan/screenshot", response_model=ScanAnalysisResponse)
async def scan_screenshot(
    request: Request,
    file: UploadFile = File(...),
    language: LanguageCode = Form(default="en"),
    fallback_text: str = Form(default=""),
    save_to_history: bool = Form(default=True),
    authorization: Optional[str] = Header(default=None),
    x_guest_id: Optional[str] = Header(default=None),
):
    enforce_rate_limit(request, "scan_upload")
    owner_id, _ = _resolve_owner_id(authorization, x_guest_id)
    image_bytes, fmt = await validate_and_load_image(file)

    extracted_text, ocr_engine = extract_text_from_screenshot(image_bytes, fmt)
    combined_text = extracted_text.strip() or fallback_text.strip()

    if not combined_text:
        return ScanAnalysisResponse(
            scan_type="screenshot",
            risk_level="LOW",
            scam_category="OCR_TEXT_NOT_FOUND",
            confidence="LOW",
            warning_signs=[
                "No readable text could be extracted automatically from this screenshot.",
            ],
            suspicious_patterns=[],
            explanation=(
                "The image passed safety validation (and was NOT stored on the server), "
                "but automated OCR could not read clear text from it. Please paste or type the visible message text into the Text Scanner or fallback box to analyze it."
            ),
            recommended_actions=[
                "Copy or type the text shown in the screenshot into the text box below and re-run analysis.",
                "Never click suspicious links shown in screenshots.",
            ],
            evidence_sufficient=False,
            insufficient_evidence_note="No readable text extracted from the screenshot; cannot confirm safety or scam status.",
            extracted_text="",
            ocr_engine=ocr_engine,
            analysis_mode="SATARK_AI_ENGINE",
            disclaimer="Uploaded screenshots are processed in memory only and never stored. Absence of extracted text does not indicate safety.",
        )

    result = await analyze_scam_content(
        content=combined_text,
        scan_type="screenshot",
        channel="screenshot",
        language=language,
        extracted_text=extracted_text or combined_text,
        ocr_engine=ocr_engine,
    )
    if save_to_history:
        scan_id = db.add_scan_record(
            owner_id=owner_id,
            scan_type="screenshot",
            scam_category=result.scam_category,
            risk_level=result.risk_level,
            short_summary=f"Screenshot OCR ({ocr_engine}): {result.explanation}",
            analysis_mode=result.analysis_mode,
            details={
                "warning_signs": result.warning_signs,
                "recommended_actions": result.recommended_actions,
                "ocr_engine": ocr_engine,
            },
        )
        result.scan_id = scan_id
    return result


@app.post("/api/scan/url", response_model=ScanAnalysisResponse)
async def scan_url(
    req: URLScanRequest,
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_guest_id: Optional[str] = Header(default=None),
):
    enforce_rate_limit(request, "scan")
    owner_id, _ = _resolve_owner_id(authorization, x_guest_id)
    result = await analyze_url(req.url, language=req.language)
    if req.save_to_history:
        scan_id = db.add_scan_record(
            owner_id=owner_id,
            scan_type="url",
            scam_category=result.scam_category,
            risk_level=result.risk_level,
            short_summary=result.explanation,
            analysis_mode=result.analysis_mode,
            details={
                "warning_signs": result.warning_signs,
                "recommended_actions": result.recommended_actions,
                "external_verification_status": result.external_verification_status,
            },
        )
        result.scan_id = scan_id
    return result


@app.post("/api/scan/phone", response_model=ScanAnalysisResponse)
async def scan_phone(
    req: PhoneScanRequest,
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_guest_id: Optional[str] = Header(default=None),
):
    enforce_rate_limit(request, "scan")
    owner_id, _ = _resolve_owner_id(authorization, x_guest_id)
    result = analyze_phone_number(req.phone_number, context=req.context or "", language=req.language)
    if req.save_to_history:
        scan_id = db.add_scan_record(
            owner_id=owner_id,
            scan_type="phone",
            scam_category=result.scam_category,
            risk_level=result.risk_level,
            short_summary=result.explanation,
            analysis_mode=result.analysis_mode,
            details={
                "warning_signs": result.warning_signs,
                "recommended_actions": result.recommended_actions,
                "external_verification_status": result.external_verification_status,
            },
        )
        result.scan_id = scan_id
    return result


@app.post("/api/scan/voice", response_model=ScanAnalysisResponse)
async def scan_voice(
    request: Request,
    transcript: str = Form(default=""),
    language: LanguageCode = Form(default="en"),
    file: Optional[UploadFile] = File(default=None),
    authorization: Optional[str] = Header(default=None),
    x_guest_id: Optional[str] = Header(default=None),
):
    enforce_rate_limit(request, "scan_upload")
    owner_id, _ = _resolve_owner_id(authorization, x_guest_id)
    fname = None
    fsize = 0
    if file is not None and file.filename:
        raw_audio, _ = await validate_audio_upload(file)
        fname = file.filename
        fsize = len(raw_audio)
    elif not transcript.strip():
        raise HTTPException(
            status_code=400,
            detail="Please provide a voice transcript or upload a valid audio recording (WAV, MP3, OGG, M4A, WEBM).",
        )

    result = await analyze_voice_recording(
        transcript=transcript,
        filename=fname,
        file_size_bytes=fsize,
        language=language,
    )
    scan_id = db.add_scan_record(
        owner_id=owner_id,
        scan_type="voice",
        scam_category=result.scam_category,
        risk_level=result.risk_level,
        short_summary=result.explanation,
        analysis_mode=result.analysis_mode,
        details={
            "warning_signs": result.warning_signs,
            "recommended_actions": result.recommended_actions,
        },
    )
    result.scan_id = scan_id
    return result


# --- Detective AI Emergency Endpoint ---
@app.post("/api/detective/analyze", response_model=DetectiveReportResponse)
async def detective_analyze(
    req: DetectiveIncidentRequest,
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_guest_id: Optional[str] = Header(default=None),
):
    enforce_rate_limit(request, "detective")
    owner_id, _ = _resolve_owner_id(authorization, x_guest_id)
    report = await run_detective_investigation(req)
    if req.save_to_history:
        report_id = db.add_detective_report(
            owner_id=owner_id,
            potential_risk_level=report.potential_risk_level,
            platform=req.platform,
            exposed_items=req.exposed_items,
            incident_summary=report.incident_summary,
            report=report.model_dump(),
        )
        report.report_id = report_id
        db.add_scan_record(
            owner_id=owner_id,
            scan_type="detective",
            scam_category=f"DATA_EXPOSURE_{req.platform.upper()}",
            risk_level=report.potential_risk_level,
            short_summary=f"Detective AI Emergency Assessment ({len(req.exposed_items)} data type(s) on {req.platform})",
            analysis_mode=report.analysis_mode,
            details={
                "exposed_info_types": report.exposed_info_types,
                "immediate_actions": report.immediate_actions,
            },
        )
    return report


@app.get("/api/detective/reports")
async def get_detective_reports(
    authorization: Optional[str] = Header(default=None),
    x_guest_id: Optional[str] = Header(default=None),
):
    owner_id, _ = _resolve_owner_id(authorization, x_guest_id)
    return {"reports": db.list_detective_reports(owner_id)}


# --- Scan History Endpoints ---
@app.get("/api/history")
async def get_scan_history(
    authorization: Optional[str] = Header(default=None),
    x_guest_id: Optional[str] = Header(default=None),
):
    owner_id, user = _resolve_owner_id(authorization, x_guest_id)
    records = db.list_scan_history(owner_id)
    return {
        "owner_scope": "account" if user else "guest_session",
        "privacy_notice": (
            "Satark AI minimizes stored data: uploaded screenshots, audio files, OTPs, PINs, and full card/Aadhaar/PAN numbers "
            "are redacted or discarded immediately after analysis. You can delete any record at any time."
        ),
        "items": records,
    }


@app.delete("/api/history/{scan_id}")
async def delete_scan_history_item(
    scan_id: str,
    authorization: Optional[str] = Header(default=None),
    x_guest_id: Optional[str] = Header(default=None),
):
    owner_id, _ = _resolve_owner_id(authorization, x_guest_id)
    deleted = db.delete_scan_record(owner_id, scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan history entry not found for your session/account.")
    return {"deleted": True, "scan_id": scan_id}


@app.delete("/api/history")
async def clear_scan_history(
    authorization: Optional[str] = Header(default=None),
    x_guest_id: Optional[str] = Header(default=None),
):
    owner_id, _ = _resolve_owner_id(authorization, x_guest_id)
    count = db.clear_scan_history(owner_id)
    return {"cleared": count}


# --- Knowledge Content Endpoints ---
@app.get("/api/content/specialisations")
async def get_specialisations():
    return {"modules": SPECIALISATION_MODULES}


@app.get("/api/content/profiles")
async def get_profiles():
    return {"profiles": PROFILE_TIPS}


@app.get("/api/content/awareness")
async def get_awareness_hub():
    return {"articles": AWARENESS_HUB_ARTICLES}


@app.get("/api/content/emergency")
async def get_emergency_help():
    return EMERGENCY_HELP_DATA


# --- Static Frontend Serving ---
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/{full_path:path}")
async def serve_spa(full_path: str):
    if full_path.startswith("api/"):
        return JSONResponse({"detail": "API endpoint not found."}, status_code=404)
    index_file = FRONTEND_DIR / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return JSONResponse({"message": "Satark AI API is running. Frontend assets not yet built."})
