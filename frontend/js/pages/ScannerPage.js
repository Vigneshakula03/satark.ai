import { apiRequest } from "../api.js";
import { AnalysisResultCard } from "../components/AnalysisResultCard.js";
import {
  AlertShieldIcon,
  FileTextIcon,
  ImageIcon,
  LinkIcon,
  PhoneIcon,
  SearchScanIcon,
} from "../icons.js";

const { useState, useEffect } = window.React;
const html = window.htm.bind(window.React.createElement);

const TEXT_SAMPLES = [
  {
    label: "Fake KYC Bank SMS",
    channel: "sms",
    text: "URGENT: Your SBI YONO account will be suspended within 24 hours due to pending PAN KYC. Update immediately at http://sbi-kyc-verify.xyz or share OTP with helpline.",
  },
  {
    label: "UPI QR Receive Trap",
    channel: "whatsapp",
    text: "Hello sir I am paying Rs 9500 for your listing. Please scan this QR code on PhonePe and enter your UPI PIN to receive the amount urgently.",
  },
  {
    label: "Telegram Job Task Scam",
    channel: "whatsapp",
    text: "Earn Rs 3000 daily part time liking YouTube videos! Pay Rs 1000 registration security deposit on our VIP Telegram group to unlock offer letter.",
  },
];

export function ScannerPage({ initialTab = "text", navigate }) {
  const [tab, setTab] = useState(initialTab);
  const [language, setLanguage] = useState("en");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  // Text form
  const [channel, setChannel] = useState("whatsapp");
  const [textInput, setTextInput] = useState("");

  // Screenshot form
  const [imageFile, setImageFile] = useState(null);
  const [imagePreview, setImagePreview] = useState("");
  const [fallbackOcrText, setFallbackOcrText] = useState("");

  // URL form
  const [urlInput, setUrlInput] = useState("");

  // Phone form
  const [phoneInput, setPhoneInput] = useState("");
  const [phoneContext, setPhoneContext] = useState("");

  useEffect(() => {
    if (initialTab) setTab(initialTab);
  }, [initialTab]);

  const switchTab = (next) => {
    setTab(next);
    setError("");
    setResult(null);
  };

  const handleTextScan = async (e) => {
    e.preventDefault();
    setError("");
    setResult(null);
    setLoading(true);
    try {
      const data = await apiRequest("/api/scan/text", {
        method: "POST",
        body: JSON.stringify({
          content: textInput,
          channel,
          language,
          save_to_history: true,
        }),
      });
      setResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleFileChange = (e) => {
    const file = e.target.files?.[0];
    setError("");
    if (!file) {
      setImageFile(null);
      setImagePreview("");
      return;
    }
    const validTypes = ["image/png", "image/jpeg", "image/jpg", "image/webp"];
    if (!validTypes.includes(file.type)) {
      setError("Only PNG, JPG, or WEBP screenshot images are allowed.");
      e.target.value = "";
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setError("Screenshot exceeds the 5 MB file size limit.");
      e.target.value = "";
      return;
    }
    setImageFile(file);
    const reader = new FileReader();
    reader.onload = () => setImagePreview(String(reader.result || ""));
    reader.readAsDataURL(file);
  };

  const handleScreenshotScan = async (e) => {
    e.preventDefault();
    if (!imageFile) {
      setError("Please select a PNG, JPG, or WEBP screenshot first.");
      return;
    }
    setError("");
    setResult(null);
    setLoading(true);
    try {
      const fd = new FormData();
      fd.append("file", imageFile);
      fd.append("language", language);
      fd.append("fallback_text", fallbackOcrText);
      fd.append("save_to_history", "true");
      const data = await apiRequest("/api/scan/screenshot", {
        method: "POST",
        body: fd,
      });
      setResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleUrlScan = async (e) => {
    e.preventDefault();
    setError("");
    setResult(null);
    setLoading(true);
    try {
      const data = await apiRequest("/api/scan/url", {
        method: "POST",
        body: JSON.stringify({ url: urlInput, language, save_to_history: true }),
      });
      setResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handlePhoneScan = async (e) => {
    e.preventDefault();
    setError("");
    setResult(null);
    setLoading(true);
    try {
      const data = await apiRequest("/api/scan/phone", {
        method: "POST",
        body: JSON.stringify({
          phone_number: phoneInput,
          context: phoneContext,
          language,
          save_to_history: true,
        }),
      });
      setResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return html`
    <div className="container page-section">
      <div className="section-header">
        <h1>AI Scam Scanner</h1>
        <p>
          Analyze suspicious messages, uploaded screenshots, website links, or phone numbers. Never
          enter your real OTP, UPI PIN, bank password, or full card number.
        </p>
      </div>

      <div className="alert alert-info">
        <${AlertShieldIcon} size=${18} />
        <div>
          <strong>Safety & Privacy Rule:</strong> Uploaded screenshots are processed in memory and
          discarded immediately. Untrusted message content is strictly sandboxed from AI system
          rules.
        </div>
      </div>

      <div className="card">
        <div
          style=${{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "12px",
            marginBottom: "18px",
          }}
        >
          <div className="tabs" style=${{ marginBottom: 0 }}>
            <button
              className=${`tab-btn ${tab === "text" ? "active" : ""}`}
              onClick=${() => switchTab("text")}
            >
              <${FileTextIcon} size=${16} /> Text Scanner
            </button>
            <button
              className=${`tab-btn ${tab === "screenshot" ? "active" : ""}`}
              onClick=${() => switchTab("screenshot")}
            >
              <${ImageIcon} size=${16} /> Screenshot OCR
            </button>
            <button
              className=${`tab-btn ${tab === "url" ? "active" : ""}`}
              onClick=${() => switchTab("url")}
            >
              <${LinkIcon} size=${16} /> URL Scanner
            </button>
            <button
              className=${`tab-btn ${tab === "phone" ? "active" : ""}`}
              onClick=${() => switchTab("phone")}
            >
              <${PhoneIcon} size=${16} /> Phone Checker
            </button>
          </div>

          <div style=${{ display: "flex", alignItems: "center", gap: "8px" }}>
            <label htmlFor="scan-lang" className="muted" style=${{ fontSize: "0.85rem" }}>
              Explanation Language:
            </label>
            <select
              id="scan-lang"
              className="select"
              style=${{ width: "auto", padding: "7px 12px" }}
              value=${language}
              onChange=${(e) => setLanguage(e.target.value)}
            >
              <option value="en">English</option>
              <option value="hi">Hindi (हिन्दी)</option>
              <option value="ta">Tamil (தமிழ்)</option>
              <option value="te">Telugu (తెలుగు)</option>
              <option value="bn">Bengali (বাংলা)</option>
              <option value="mr">Marathi (मराठी)</option>
            </select>
          </div>
        </div>

        <!-- A. TEXT SCANNER -->
        ${tab === "text" &&
        html`
          <form onSubmit=${handleTextScan}>
            <div style=${{ marginBottom: "12px", display: "flex", gap: "8px", flexWrap: "wrap" }}>
              <span className="muted" style=${{ fontSize: "0.85rem", alignSelf: "center" }}>
                Try sample:
              </span>
              ${TEXT_SAMPLES.map(
                (sample, idx) => html`
                  <button
                    key=${idx}
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick=${() => {
                      setChannel(sample.channel);
                      setTextInput(sample.text);
                    }}
                  >
                    ${sample.label}
                  </button>
                `
              )}
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="msg-channel">Message Source</label>
              <select
                id="msg-channel"
                className="select"
                value=${channel}
                onChange=${(e) => setChannel(e.target.value)}
              >
                <option value="whatsapp">WhatsApp / Chat</option>
                <option value="sms">SMS</option>
                <option value="email">Email</option>
                <option value="social_media">Social Media DM / Comment</option>
                <option value="other">Other Conversation</option>
              </select>
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="msg-content">
                Paste Suspicious Message (do not include your real OTP, PIN, or password)
              </label>
              <textarea
                id="msg-content"
                className="textarea"
                placeholder="Paste the suspicious SMS, WhatsApp text, email, or offer here..."
                value=${textInput}
                onChange=${(e) => setTextInput(e.target.value)}
                required
                minLength=${5}
              />
            </div>

            <button className="btn btn-primary" type="submit" disabled=${loading}>
              <${SearchScanIcon} size=${18} />
              ${loading ? "Analyzing Message..." : "Analyze Message with AI"}
            </button>
          </form>
        `}

        <!-- B. SCREENSHOT OCR SCANNER -->
        ${tab === "screenshot" &&
        html`
          <form onSubmit=${handleScreenshotScan}>
            <div className="form-group">
              <label className="form-label" htmlFor="screenshot-input">
                Upload Suspicious Screenshot (PNG, JPG, WEBP · Max 5 MB)
              </label>
              <input
                id="screenshot-input"
                type="file"
                accept=".png,.jpg,.jpeg,.webp,image/png,image/jpeg,image/webp"
                className="input"
                onChange=${handleFileChange}
              />
            </div>

            ${imagePreview &&
            html`
              <div style=${{ marginBottom: "14px" }}>
                <img
                  src=${imagePreview}
                  alt="Uploaded screenshot preview"
                  style=${{
                    maxHeight: "220px",
                    borderRadius: "10px",
                    border: "1px solid var(--border-subtle)",
                  }}
                />
              </div>
            `}

            <div className="form-group">
              <label className="form-label" htmlFor="ocr-fallback">
                Optional Visible Text Backup (used only if automatic OCR cannot read stylized fonts)
              </label>
              <textarea
                id="ocr-fallback"
                className="textarea"
                style=${{ minHeight: "80px" }}
                placeholder="Optional: paste any visible text if image is blurry..."
                value=${fallbackOcrText}
                onChange=${(e) => setFallbackOcrText(e.target.value)}
              />
            </div>

            <button className="btn btn-primary" type="submit" disabled=${loading}>
              <${ImageIcon} size=${18} />
              ${loading ? "Extracting Text & Analyzing..." : "Extract OCR & Analyze Screenshot"}
            </button>
          </form>
        `}

        <!-- C. URL SCANNER -->
        ${tab === "url" &&
        html`
          <form onSubmit=${handleUrlScan}>
            <div style=${{ marginBottom: "12px", display: "flex", gap: "8px", flexWrap: "wrap" }}>
              <span className="muted" style=${{ fontSize: "0.85rem", alignSelf: "center" }}>
                Sample URLs:
              </span>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick=${() => setUrlInput("http://sbi-kyc-update.support-login.xyz/verify")}
              >
                Lookalike Phishing Link
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick=${() => setUrlInput("https://cybercrime.gov.in/")}
              >
                Official Portal Example
              </button>
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="url-input">Suspicious Website URL</label>
              <input
                id="url-input"
                type="text"
                className="input"
                placeholder="e.g. https://example-verify-kyc.xyz/login"
                value=${urlInput}
                onChange=${(e) => setUrlInput(e.target.value)}
                required
              />
            </div>

            <button className="btn btn-primary" type="submit" disabled=${loading}>
              <${LinkIcon} size=${18} />
              ${loading ? "Inspecting URL..." : "Inspect Website Link"}
            </button>
          </form>
        `}

        <!-- D. PHONE CHECKER -->
        ${tab === "phone" &&
        html`
          <form onSubmit=${handlePhoneScan}>
            <div style=${{ marginBottom: "12px", display: "flex", gap: "8px", flexWrap: "wrap" }}>
              <span className="muted" style=${{ fontSize: "0.85rem", alignSelf: "center" }}>
                Quick Test Cases:
              </span>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick=${() => {
                  setPhoneInput("+919876543210");
                  setPhoneContext("Caller claimed to be bank KYC officer and asked me to install AnyDesk and share OTP.");
                }}
              >
                Suspicious KYC + AnyDesk Call
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick=${() => {
                  setPhoneInput("1409123456");
                  setPhoneContext("");
                }}
              >
                TRAI Telemarketer (140...)
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick=${() => {
                  setPhoneInput("1930");
                  setPhoneContext("");
                }}
              >
                Official Helpline (1930)
              </button>
            </div>

            <div className="grid-2">
              <div className="form-group">
                <label className="form-label" htmlFor="phone-input">Phone Number</label>
                <input
                  id="phone-input"
                  type="text"
                  className="input"
                  placeholder="e.g. +91 98XXXXXXXX or 1930"
                  value=${phoneInput}
                  onChange=${(e) => setPhoneInput(e.target.value)}
                  required
                />
              </div>
              <div className="form-group">
                <label className="form-label" htmlFor="phone-context">
                  Optional Call Context (What did the caller ask?)
                </label>
                <input
                  id="phone-context"
                  type="text"
                  className="input"
                  placeholder="e.g. Asked to install AnyDesk or share OTP"
                  value=${phoneContext}
                  onChange=${(e) => setPhoneContext(e.target.value)}
                />
              </div>
            </div>

            <button className="btn btn-primary" type="submit" disabled=${loading}>
              <${PhoneIcon} size=${18} />
              ${loading ? "Checking Threat Intel..." : "Check Phone Number"}
            </button>
          </form>
        `}

        ${loading &&
        html`
          <div className="loader-box" role="status">
            <div className="spinner"></div>
            <div>
              <strong>Running Satark AI Security Inspection...</strong>
              <div className="muted" style=${{ fontSize: "0.85rem" }}>
                Checking scam indicators, redacting sensitive patterns, and preparing safe guidance.
              </div>
            </div>
          </div>
        `}

        ${error &&
        html`
          <div className="alert alert-danger" style=${{ marginTop: "16px" }}>
            <${AlertShieldIcon} size=${18} />
            <div>${error}</div>
          </div>
        `}
      </div>

      <${AnalysisResultCard}
        result=${result}
        onOpenDetective=${() => navigate("detective")}
      />
    </div>
  `;
}
