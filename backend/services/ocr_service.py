"""OCR extraction service for uploaded scam screenshots with image enhancement."""

from __future__ import annotations

import base64
import io
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Tuple

import httpx
from PIL import Image, ImageOps

from backend.config import settings


def _enhance_image_for_ocr(image_bytes: bytes) -> bytes:
    """Upscale small screenshots and improve contrast in memory for sharper OCR."""
    with Image.open(io.BytesIO(image_bytes)) as img:
        gray = ImageOps.grayscale(img)
        w, h = gray.size
        if w < 1400:
            scale = max(2, min(3, 1400 // max(w, 1)))
            gray = gray.resize((w * scale, h * scale), Image.Resampling.LANCZOS)
        enhanced = ImageOps.autocontrast(gray, cutoff=1)
        out = io.BytesIO()
        enhanced.save(out, format="PNG")
        return out.getvalue()


def _run_windows_winrt_ocr(image_bytes: bytes, ext: str) -> str:
    """Use Windows built-in WinRT OCR engine on a short-lived temp file, deleted immediately."""
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(suffix=f".{ext.lower()}", delete=False) as tmp:
            tmp.write(image_bytes)
            tmp_path = Path(tmp.name)

        ps_script = f"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {{
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
}})[0]
function Await($WinRtTask, $ResultType) {{
    $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
    $netTask = $asTask.Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    $netTask.Result
}}
$file = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync('{str(tmp_path).replace("'", "''")}')) ([Windows.Storage.StorageFile])
$stream = Await ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bitmap = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
$result = Await ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
$stream.Dispose()
Write-Output $result.Text
"""
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
        return ""
    except Exception:
        return ""
    finally:
        if tmp_path and tmp_path.exists():
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _run_gemini_vision_ocr(image_bytes: bytes, fmt: str) -> str:
    """Use Gemini multimodal REST API for OCR if GEMINI_API_KEY is configured."""
    if not settings.ai_live_enabled:
        return ""
    try:
        mime = f"image/{'jpeg' if fmt.upper() == 'JPEG' else fmt.lower()}"
        endpoint = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{settings.gemini_model}:generateContent?key={settings.gemini_api_key}"
        )
        payload = {
            "contents": [
                {
                    "role": "user",
                    "parts": [
                        {
                            "inlineData": {
                                "mimeType": mime,
                                "data": base64.b64encode(image_bytes).decode("ascii"),
                            }
                        },
                        {
                            "text": "Transcribe all visible text from this screenshot verbatim, preserving order. Return plain text only, without adding commentary."
                        },
                    ],
                }
            ]
        }
        with httpx.Client(timeout=15.0) as client:
            resp = client.post(endpoint, json=payload)
            resp.raise_for_status()
            data = resp.json()
        return data["candidates"][0]["content"]["parts"][0]["text"].strip()
    except Exception:
        return ""


def extract_text_from_screenshot(image_bytes: bytes, fmt: str) -> Tuple[str, str]:
    """Extract text from screenshot bytes in memory (never stored permanently).

    Returns (extracted_text, engine_label).
    """
    if settings.ai_live_enabled:
        gemini_text = _run_gemini_vision_ocr(image_bytes, fmt)
        if gemini_text:
            return gemini_text, "Gemini Vision OCR"

    try:
        enhanced_bytes = _enhance_image_for_ocr(image_bytes)
        enhanced_text = _run_windows_winrt_ocr(enhanced_bytes, "png")
    except Exception:
        enhanced_text = ""

    raw_text = _run_windows_winrt_ocr(image_bytes, "png" if fmt == "PNG" else "jpg")
    best_text = enhanced_text if len(enhanced_text) >= len(raw_text) else raw_text
    if best_text:
        return best_text, "Satark AI Local OCR (WinRT)"

    return "", "No Readable Text Detected"
