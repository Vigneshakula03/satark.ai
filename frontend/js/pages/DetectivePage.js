import { apiRequest } from "../api.js";
import { RiskBadge } from "../components/AnalysisResultCard.js";
import { AlertShieldIcon, LockIcon, PhoneIcon, ShieldIcon } from "../icons.js";

const { useState } = window.React;
const html = window.htm.bind(window.React.createElement);

const EXPOSED_OPTIONS = [
  { id: "aadhaar", label: "Aadhaar card" },
  { id: "pan", label: "PAN card" },
  { id: "bank_account", label: "Bank account information" },
  { id: "card_details", label: "Debit or credit card details" },
  { id: "otp_or_password", label: "OTP or password" },
  { id: "upi_info", label: "UPI information" },
  { id: "personal_photos", label: "Personal photographs" },
  { id: "private_documents", label: "Private documents" },
  { id: "other_sensitive", label: "Other sensitive information" },
];

export function DetectivePage({ navigate }) {
  const [exposedItems, setExposedItems] = useState(["aadhaar"]);
  const [platform, setPlatform] = useState("whatsapp");
  const [situation, setSituation] = useState("sent_unsure_viewed");
  const [summary, setSummary] = useState("");
  const [financialLoss, setFinancialLoss] = useState(false);
  const [language, setLanguage] = useState("en");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [report, setReport] = useState(null);
  const [checkedActions, setCheckedActions] = useState({});
  const [activeCardGuide, setActiveCardGuide] = useState("assistant");

  const toggleItem = (id) => {
    setExposedItems((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const toggleChecklist = (key) => {
    setCheckedActions((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    if (exposedItems.length === 0) {
      setError("Please select at least one type of information that was exposed.");
      return;
    }
    setLoading(true);
    setReport(null);
    setCheckedActions({});
    try {
      const data = await apiRequest("/api/detective/analyze", {
        method: "POST",
        body: JSON.stringify({
          exposed_items: exposedItems,
          platform,
          situation,
          incident_summary: summary,
          financial_loss_occurred: financialLoss,
          language,
          save_to_history: true,
        }),
      });
      setReport(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const fillEmergencyExample = () => {
    setExposedItems(["aadhaar", "otp_or_password", "bank_account"]);
    setPlatform("whatsapp");
    setSituation("recipient_viewed");
    setFinancialLoss(false);
    setSummary(
      "A caller pretending to be bank KYC support asked me to send my Aadhaar photo and an SMS code on WhatsApp. I realized right after sending that it might be a scam."
    );
  };

  return html`
    <div className="container page-section">
      <!-- EMERGENCY MODE HEADER -->
      <div className="card card-emergency" style=${{ marginBottom: "24px" }}>
        <div
          style=${{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "flex-start",
            flexWrap: "wrap",
            gap: "16px",
          }}
        >
          <div>
            <span className="badge badge-high" style=${{ marginBottom: "10px" }}>
              DETECTIVE AI · EMERGENCY MODE
            </span>
            <h1 style=${{ margin: "4px 0 6px" }}>Your Data. Your Protection.</h1>
            <p style=${{ margin: 0, color: "var(--text-secondary)", fontSize: "1.05rem" }}>
              <strong>"Accidentally Shared Your Data? Let Detective AI Guide Your Next Move."</strong>
            </p>
          </div>
          <div style=${{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
            <button className="btn btn-outline btn-sm" onClick=${fillEmergencyExample}>
              Load Example Scenario
            </button>
            <button className="btn btn-emergency btn-sm" onClick=${() => navigate("emergency")}>
              <${PhoneIcon} size=${16} /> Call 1930 / Cybercrime Help
            </button>
          </div>
        </div>

        <div className="alert alert-warning" style=${{ marginTop: "16px", marginBottom: 0 }}>
          <${AlertShieldIcon} size=${18} />
          <div>
            <strong>Honest Technical Limitation:</strong> Detective AI can NEVER remotely delete
            files from a scammer's phone, email inbox, or WhatsApp account, and can NEVER remotely
            block someone from viewing, copying, or downloading a file already delivered to them.
            Instead, it guides you through real platform-supported recall options and immediate
            account-security actions.
          </div>
        </div>
      </div>

      <!-- 5 EMERGENCY MODE CARDS -->
      <div className="grid-3" style=${{ marginBottom: "28px" }}>
        <div
          className=${`card card-hover ${activeCardGuide === "assistant" ? "card-emergency" : ""}`}
          style=${{ cursor: "pointer" }}
          onClick=${() => setActiveCardGuide("assistant")}
        >
          <span className="badge badge-high">1</span>
          <h3 style=${{ margin: "10px 0 6px" }}>Data Exposure Assistant</h3>
          <p className="muted" style=${{ margin: 0, fontSize: "0.88rem" }}>
            Complete the incident form below to assess accounts at risk and receive a tailored
            damage-control checklist.
          </p>
        </div>

        <div
          className=${`card card-hover ${activeCardGuide === "removal" ? "card-emergency" : ""}`}
          style=${{ cursor: "pointer" }}
          onClick=${() => setActiveCardGuide("removal")}
        >
          <span className="badge badge-medium">2</span>
          <h3 style=${{ margin: "10px 0 6px" }}>Message Removal Guide</h3>
          <p className="muted" style=${{ margin: 0, fontSize: "0.88rem" }}>
            Use WhatsApp 'Delete for everyone' or Instagram 'Unsend' where supported—without false
            guarantees.
          </p>
        </div>

        <div
          className=${`card card-hover ${activeCardGuide === "security" ? "card-emergency" : ""}`}
          style=${{ cursor: "pointer" }}
          onClick=${() => setActiveCardGuide("security")}
        >
          <span className="badge badge-info">3</span>
          <h3 style=${{ margin: "10px 0 6px" }}>Account Security Assistant</h3>
          <p className="muted" style=${{ margin: 0, fontSize: "0.88rem" }}>
            Revoke unknown sessions, change passwords, lock UIDAI Aadhaar biometrics, and freeze
            cards via official bank lines.
          </p>
        </div>

        <div
          className=${`card card-hover ${activeCardGuide === "block" ? "card-emergency" : ""}`}
          style=${{ cursor: "pointer" }}
          onClick=${() => setActiveCardGuide("block")}
        >
          <span className="badge badge-info">4</span>
          <h3 style=${{ margin: "10px 0 6px" }}>Block & Report Guide</h3>
          <p className="muted" style=${{ margin: 0, fontSize: "0.88rem" }}>
            Screenshot chat profiles, numbers, and transaction IDs BEFORE blocking and reporting inside
            the platform.
          </p>
        </div>

        <div
          className="card card-hover card-emergency"
          style=${{ cursor: "pointer" }}
          onClick=${() => navigate("emergency")}
        >
          <span className="badge badge-high">5</span>
          <h3 style=${{ margin: "10px 0 6px" }}>Emergency Cybercrime Support</h3>
          <p className="muted" style=${{ margin: 0, fontSize: "0.88rem" }}>
            India Helpline <strong>1930</strong> & Portal <strong>cybercrime.gov.in</strong> — act
            fast if money or financial credentials were exposed.
          </p>
        </div>
      </div>

      ${activeCardGuide !== "assistant" &&
      html`
        <div className="card" style=${{ marginBottom: "24px", borderColor: "var(--border-blue)" }}>
          ${activeCardGuide === "removal" &&
          html`
            <h3 style=${{ marginTop: 0 }}>Message Removal Quick Guide</h3>
            <ul className="clean-list">
              <li>
                <strong>WhatsApp:</strong> Long-press the message or file -> Delete -> choose{" "}
                <em>Delete for everyone</em> (never tap 'Delete for me'). Keep screenshots first if
                needed as evidence.
              </li>
              <li>
                <strong>Instagram / Telegram:</strong> Use <em>Unsend</em> or{" "}
                <em>Delete for both</em> immediately.
              </li>
              <li>
                <strong>Email:</strong> Standard consumer emails (Gmail, Yahoo) cannot be recalled
                once delivered—focus immediately on changing passwords and securing accounts.
              </li>
            </ul>
          `}
          ${activeCardGuide === "security" &&
          html`
            <h3 style=${{ marginTop: 0 }}>Account Security Quick Steps</h3>
            <ul className="clean-list">
              <li>
                Change compromised passwords immediately and enable Two-Factor Authentication (2FA).
              </li>
              <li>
                Check <strong>WhatsApp Linked Devices</strong> and email active sessions—log out of
                any unknown device.
              </li>
              <li>
                If Aadhaar was shared, lock biometrics on{" "}
                <a href="https://myaadhaar.uidai.gov.in/" target="_blank" rel="noopener noreferrer">
                  myaadhaar.uidai.gov.in
                </a>
                .
              </li>
              <li>
                If bank/card/UPI details were exposed, call your bank's official card-back number
                right away.
              </li>
            </ul>
          `}
          ${activeCardGuide === "block" &&
          html`
            <h3 style=${{ marginTop: 0 }}>Block & Report Quick Guide</h3>
            <ul className="clean-list">
              <li>
                <strong>Preserve Evidence First:</strong> Screenshot the sender's phone number,
                profile URL, UPI ID, and full chat before deleting or blocking.
              </li>
              <li>
                <strong>Block & Report in App:</strong> Open contact info -> Block and Report inside
                WhatsApp, Instagram, or email.
              </li>
              <li>
                <strong>Report Officially:</strong> Dial <strong>1930</strong> (India financial
                fraud) and file at{" "}
                <a href="https://cybercrime.gov.in/" target="_blank" rel="noopener noreferrer">
                  https://cybercrime.gov.in/
                </a>
                .
              </li>
            </ul>
          `}
        </div>
      `}

      <!-- EMERGENCY DATA EXPOSURE FORM -->
      <div className="card">
        <h2 style=${{ marginTop: 0 }}>
          Did You Accidentally Share Your Personal Information?
        </h2>
        <p className="muted" style=${{ marginTop: 0 }}>
          Do <strong>NOT</strong> upload or type your actual OTPs, passwords, PINs, or full card /
          account numbers here. Simply select what category of information was exposed.
        </p>

        <form onSubmit=${handleSubmit}>
          <div className="form-group">
            <label className="form-label">1. What information was exposed? (Select all that apply)</label>
            <div className="checkbox-grid">
              ${EXPOSED_OPTIONS.map((opt) => {
                const selected = exposedItems.includes(opt.id);
                return html`
                  <label key=${opt.id} className=${`check-pill ${selected ? "selected" : ""}`}>
                    <input
                      type="checkbox"
                      checked=${selected}
                      onChange=${() => toggleItem(opt.id)}
                    />
                    <span>${opt.label}</span>
                  </label>
                `;
              })}
            </div>
          </div>

          <div className="grid-3">
            <div className="form-group">
              <label className="form-label" htmlFor="det-platform">2. Where was it shared?</label>
              <select
                id="det-platform"
                className="select"
                value=${platform}
                onChange=${(e) => setPlatform(e.target.value)}
              >
                <option value="whatsapp">WhatsApp</option>
                <option value="email">Email</option>
                <option value="website_form">Website or online form</option>
                <option value="social_media">Social media</option>
                <option value="other">Other platform / SMS / Call</option>
              </select>
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="det-situation">3. Current situation</label>
              <select
                id="det-situation"
                className="select"
                value=${situation}
                onChange=${(e) => setSituation(e.target.value)}
              >
                <option value="sent_unsure_viewed">Sent but not sure if viewed</option>
                <option value="recipient_viewed">Recipient has viewed it</option>
                <option value="recipient_downloaded">Recipient may have downloaded it</option>
                <option value="not_sure">Not sure what happened</option>
              </select>
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="det-lang">Report language</label>
              <select
                id="det-lang"
                className="select"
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

          <div className="form-group">
            <label className="form-label" htmlFor="det-summary">
              4. Briefly describe what happened (do not include real OTPs, PINs, or passwords)
            </label>
            <textarea
              id="det-summary"
              className="textarea"
              placeholder="Example: Someone pretending to be courier customer care asked me to submit an online form and share my PAN photo..."
              value=${summary}
              onChange=${(e) => setSummary(e.target.value)}
              required
              minLength=${5}
            />
          </div>

          <div className="form-group">
            <label className="check-pill" style=${{ maxWidth: "460px" }}>
              <input
                type="checkbox"
                checked=${financialLoss}
                onChange=${(e) => setFinancialLoss(e.target.checked)}
              />
              <span>Money has already been debited or an unauthorised transaction occurred</span>
            </label>
          </div>

          <button className="btn btn-emergency" type="submit" disabled=${loading}>
            <${LockIcon} size=${18} />
            ${loading
              ? "Generating Emergency Protection Report..."
              : "Generate Personalised Protection Report"}
          </button>
        </form>

        ${loading &&
        html`
          <div className="loader-box" role="status">
            <div className="spinner"></div>
            <div>
              <strong>Detective AI is assessing exposure risk & official protection steps...</strong>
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

      <!-- PERSONALISED EMERGENCY PROTECTION REPORT -->
      ${report &&
      html`
        <div
          className=${`card result-card risk-${report.potential_risk_level}`}
          style=${{ marginTop: "24px" }}
        >
          <div
            style=${{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "10px",
              marginBottom: "16px",
            }}
          >
            <div>
              <span className="badge badge-high" style=${{ marginRight: "8px" }}>
                EMERGENCY PROTECTION REPORT
              </span>
              <${RiskBadge} level=${report.potential_risk_level} />
            </div>
            <span
              className=${`badge ${
                report.analysis_mode === "LIVE_GEMINI" ? "badge-low" : "badge-info"
              }`}
            >
              ${report.analysis_mode === "LIVE_GEMINI" ? "Gemini AI Live" : "Satark AI Engine"}
            </span>
          </div>

          <div className="grid-2" style=${{ marginBottom: "18px" }}>
            <div>
              <h3 style=${{ margin: "0 0 6px" }}>Incident Summary</h3>
              <p className="muted" style=${{ margin: 0 }}>${report.incident_summary}</p>
              <div style=${{ marginTop: "10px", display: "flex", gap: "6px", flexWrap: "wrap" }}>
                ${report.exposed_info_types.map(
                  (t, i) => html`<span key=${i} className="badge badge-info">${t}</span>`
                )}
              </div>
            </div>

            <div>
              <h3 style=${{ margin: "0 0 6px" }}>Accounts & Services Potentially at Risk</h3>
              <ul className="clean-list">
                ${report.accounts_at_risk.map((a, i) => html`<li key=${i}>${a}</li>`)}
              </ul>
            </div>
          </div>

          ${report.regional_summary &&
          html`
            <div className="alert alert-info">
              <div>
                <strong>Regional Language Guidance:</strong> ${report.regional_summary}
              </div>
            </div>
          `}

          <!-- Immediate Action Checklist -->
          <div
            style=${{
              background: "rgba(239, 68, 68, 0.08)",
              border: "1px solid rgba(239, 68, 68, 0.3)",
              borderRadius: "12px",
              padding: "16px",
              marginBottom: "18px",
            }}
          >
            <h3 style=${{ margin: "0 0 10px" }}>Immediate Action Checklist (Your Manual Progress)</h3>
            ${report.immediate_actions.map((step, idx) => {
              const key = `imm-${idx}`;
              return html`
                <label
                  key=${key}
                  style=${{
                    display: "flex",
                    alignItems: "flex-start",
                    gap: "10px",
                    marginBottom: "8px",
                    cursor: "pointer",
                  }}
                >
                  <input
                    type="checkbox"
                    checked=${!!checkedActions[key]}
                    onChange=${() => toggleChecklist(key)}
                    style=${{ marginTop: "4px" }}
                  />
                  <span
                    style=${{
                      textDecoration: checkedActions[key] ? "line-through" : "none",
                      color: checkedActions[key] ? "var(--text-muted)" : "var(--text-primary)",
                    }}
                  >
                    ${step}
                  </span>
                </label>
              `;
            })}
          </div>

          <!-- Platform-Specific Removal / Recall Guidance -->
          <h3 style=${{ margin: "0 0 10px" }}>Platform-Specific Deletion & Containment Guide</h3>
          ${report.platform_deletion_guidance.map(
            (pg, i) => html`
              <div
                key=${i}
                style=${{
                  background: "rgba(5, 11, 24, 0.65)",
                  border: "1px solid var(--border-subtle)",
                  borderRadius: "12px",
                  padding: "14px 16px",
                  marginBottom: "12px",
                }}
              >
                <strong>${pg.title}</strong>
                <p className="muted" style=${{ margin: "6px 0", fontSize: "0.88rem" }}>
                  <strong>Supported Option:</strong> ${pg.supported_action}
                </p>
                <p style=${{ margin: "6px 0", fontSize: "0.88rem", color: "#fcd34d" }}>
                  <strong>Important Limitation:</strong> ${pg.limitation_note}
                </p>
                <ul className="clean-list">
                  ${pg.steps.map((s, j) => html`<li key=${j}>${s}</li>`)}
                </ul>
              </div>
            `
          )}

          <!-- Specialised Protection Guidance -->
          ${report.specialised_guidance &&
          report.specialised_guidance.length > 0 &&
          html`
            <h3 style=${{ margin: "18px 0 10px" }}>Specialised Data Protection Guidance</h3>
            <div className="grid-2" style=${{ marginBottom: "16px" }}>
              ${report.specialised_guidance.map(
                (spec, idx) => html`
                  <div
                    key=${idx}
                    style=${{
                      background: "rgba(5, 11, 24, 0.65)",
                      border: "1px solid var(--border-blue)",
                      borderRadius: "12px",
                      padding: "14px 16px",
                    }}
                  >
                    <strong>${spec.topic}</strong>
                    <p className="muted" style=${{ fontSize: "0.86rem", margin: "6px 0 8px" }}>
                      ${spec.summary}
                    </p>
                    <ul className="clean-list">
                      ${spec.actions.map((act, k) => html`<li key=${k}>${act}</li>`)}
                    </ul>
                  </div>
                `
              )}
            </div>
          `}

          <div className="grid-2" style=${{ marginBottom: "16px" }}>
            <div>
              <h3 style=${{ margin: "0 0 8px" }}>Account Security Recommendations</h3>
              <ul className="clean-list">
                ${report.account_security_steps.map((s, i) => html`<li key=${i}>${s}</li>`)}
              </ul>
            </div>
            <div>
              <h3 style=${{ margin: "0 0 8px" }}>Blocking & Reporting Instructions</h3>
              <ul className="clean-list">
                ${report.blocking_reporting_steps.map((s, i) => html`<li key=${i}>${s}</li>`)}
              </ul>
            </div>
          </div>

          <h3 style=${{ margin: "12px 0 8px" }}>Official Emergency Contact Information</h3>
          <div className="grid-2" style=${{ marginBottom: "16px" }}>
            ${report.official_organizations.map(
              (org, i) => html`
                <div
                  key=${i}
                  style=${{
                    background: "rgba(5, 11, 24, 0.65)",
                    border: "1px solid var(--border-subtle)",
                    borderRadius: "10px",
                    padding: "12px 14px",
                  }}
                >
                  <strong>${org.name}</strong>
                  <div style=${{ color: "var(--accent-cyan)", fontWeight: 700, margin: "4px 0" }}>
                    ${org.contact}
                  </div>
                  <div className="muted" style=${{ fontSize: "0.86rem" }}>${org.purpose}</div>
                </div>
              `
            )}
          </div>

          <h3 style=${{ margin: "12px 0 8px" }}>Follow-Up Safety Checklist</h3>
          <ul className="clean-list" style=${{ marginBottom: "16px" }}>
            ${report.follow_up_checklist.map((item, i) => html`<li key=${i}>${item}</li>`)}
          </ul>

          <div className="alert alert-warning" style=${{ marginBottom: 0 }}>
            <${ShieldIcon} size=${18} />
            <div>
              <strong>Transparency Notice:</strong>
              <ul className="clean-list" style=${{ marginTop: "4px" }}>
                ${report.technical_limitations.map((lim, i) => html`<li key=${i}>${lim}</li>`)}
              </ul>
            </div>
          </div>
        </div>
      `}
    </div>
  `;
}
