"""Pydantic schemas for Satark AI API requests and validated responses."""

from __future__ import annotations

from typing import Literal, Optional
from pydantic import BaseModel, Field, field_validator


RiskLevel = Literal["LOW", "MEDIUM", "HIGH"]
ConfidenceLevel = Literal["LOW", "MEDIUM", "HIGH"]
UserProfileType = Literal[
    "student",
    "working_professional",
    "senior_citizen",
    "business_owner",
    "general_user",
]
LanguageCode = Literal["en", "hi", "ta", "te", "bn", "mr"]


class TextScanRequest(BaseModel):
    content: str = Field(..., min_length=5, max_length=6000)
    channel: Literal["sms", "whatsapp", "email", "social_media", "other"] = "whatsapp"
    language: LanguageCode = "en"
    save_to_history: bool = True
    consent_acknowledged: bool = True

    @field_validator("content")
    @classmethod
    def strip_content(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 5:
            raise ValueError("Please enter at least 5 characters for analysis.")
        return cleaned


class URLScanRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    language: LanguageCode = "en"
    save_to_history: bool = True

    @field_validator("url")
    @classmethod
    def normalize_url(cls, value: str) -> str:
        return value.strip()


class PhoneScanRequest(BaseModel):
    phone_number: str = Field(..., min_length=3, max_length=25)
    context: Optional[str] = Field(default="", max_length=500)
    language: LanguageCode = "en"
    save_to_history: bool = True

    @field_validator("phone_number")
    @classmethod
    def clean_phone(cls, value: str) -> str:
        return value.strip()


class ScanAnalysisResponse(BaseModel):
    scan_id: Optional[str] = None
    scan_type: Literal["text", "screenshot", "url", "phone", "voice"]
    risk_level: RiskLevel
    scam_category: str
    confidence: ConfidenceLevel
    warning_signs: list[str]
    suspicious_patterns: list[str] = Field(default_factory=list)
    explanation: str
    regional_explanation: Optional[str] = None
    recommended_actions: list[str]
    evidence_sufficient: bool = True
    insufficient_evidence_note: Optional[str] = None
    extracted_text: Optional[str] = None
    ocr_engine: Optional[str] = None
    external_verification_status: Optional[str] = None
    sensitive_redaction_warning: Optional[str] = None
    analysis_mode: Literal["LIVE_GEMINI", "SATARK_AI_ENGINE"]
    disclaimer: str


class DetectiveIncidentRequest(BaseModel):
    exposed_items: list[
        Literal[
            "aadhaar",
            "pan",
            "bank_account",
            "card_details",
            "otp_or_password",
            "upi_info",
            "personal_photos",
            "private_documents",
            "other_sensitive",
        ]
    ] = Field(..., min_length=1)
    platform: Literal["whatsapp", "email", "website_form", "social_media", "other"]
    situation: Literal[
        "sent_unsure_viewed",
        "recipient_viewed",
        "recipient_downloaded",
        "not_sure",
    ]
    incident_summary: str = Field(..., min_length=5, max_length=2000)
    financial_loss_occurred: bool = False
    language: LanguageCode = "en"
    save_to_history: bool = True


class PlatformGuidanceItem(BaseModel):
    title: str
    supported_action: str
    limitation_note: str
    steps: list[str]


class OfficialContactItem(BaseModel):
    name: str
    contact: str
    purpose: str
    url: Optional[str] = None


class DetectiveReportResponse(BaseModel):
    report_id: Optional[str] = None
    incident_summary: str
    exposed_info_types: list[str]
    potential_risk_level: RiskLevel
    accounts_at_risk: list[str]
    immediate_actions: list[str]
    platform_deletion_guidance: list[PlatformGuidanceItem]
    account_security_steps: list[str]
    blocking_reporting_steps: list[str]
    specialised_guidance: list[dict]
    official_organizations: list[OfficialContactItem]
    follow_up_checklist: list[str]
    technical_limitations: list[str]
    regional_summary: Optional[str] = None
    analysis_mode: Literal["LIVE_GEMINI", "SATARK_AI_ENGINE"]
    created_at: str


class RegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=80)
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    profile_type: UserProfileType = "general_user"

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if "@" not in cleaned or "." not in cleaned.split("@")[-1]:
            raise ValueError("Please provide a valid email address.")
        return cleaned


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def clean_email(cls, value: str) -> str:
        return value.strip().lower()


class ProfileUpdateRequest(BaseModel):
    profile_type: UserProfileType


class VoiceAnalysisRequest(BaseModel):
    transcript: str = Field(default="", max_length=6000)
    language: LanguageCode = "en"
