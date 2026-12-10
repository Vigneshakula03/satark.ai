import { AlertShieldIcon, ShieldIcon } from "../icons.js";

const html = window.htm.bind(window.React.createElement);

export function RiskBadge({ level }) {
  const cls =
    level === "HIGH" ? "badge-high" : level === "MEDIUM" ? "badge-medium" : "badge-low";
  const label =
    level === "HIGH"
      ? "HIGH RISK"
      : level === "MEDIUM"
      ? "MEDIUM RISK"
      : "LOW OBSERVED RISK";
  return html`<span className=${`badge ${cls}`}>${label}</span>`;
}

export function AnalysisResultCard({ result, onOpenDetective }) {
  if (!result) return null;

  return html`
    <div className=${`card result-card risk-${result.risk_level}`}>
      <div
        style=${{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: "10px",
          marginBottom: "14px",
        }}
      >
        <div style=${{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
          <${RiskBadge} level=${result.risk_level} />
          <span className="badge badge-info">${result.scam_category.replaceAll("_", " ")}</span>
          <span className="badge badge-info">Confidence: ${result.confidence}</span>
        </div>
        <span
          className=${`badge ${
            result.analysis_mode === "LIVE_GEMINI" ? "badge-low" : "badge-info"
          }`}
        >
          ${result.analysis_mode === "LIVE_GEMINI" ? "Gemini AI Live" : "Satark AI Engine"}
        </span>
      </div>

      ${result.sensitive_redaction_warning &&
      html`
        <div className="alert alert-danger">
          <${AlertShieldIcon} size=${18} />
          <div>${result.sensitive_redaction_warning}</div>
        </div>
      `}

      ${!result.evidence_sufficient &&
      html`
        <div className="alert alert-warning">
          <${AlertShieldIcon} size=${18} />
          <div>
            <strong>Insufficient Evidence Warning:</strong>
            ${" "}
            ${result.insufficient_evidence_note ||
            "Available evidence is insufficient to confirm whether this is safe or fraudulent. Absence of warning signs never guarantees safety."}
          </div>
        </div>
      `}

      <h3 style=${{ margin: "0 0 8px" }}>Assessment Summary</h3>
      <p style=${{ margin: "0 0 14px", color: "var(--text-secondary)" }}>${result.explanation}</p>

      ${result.regional_explanation &&
      html`
        <div className="alert alert-info">
          <div>
            <strong>Regional Language Summary:</strong>
            <div style=${{ marginTop: "4px" }}>${result.regional_explanation}</div>
          </div>
        </div>
      `}

      ${result.external_verification_status &&
      html`
        <p className="muted" style=${{ fontSize: "0.86rem", marginBottom: "14px" }}>
          <strong>External Verification Status:</strong> ${result.external_verification_status}
        </p>
      `}

      ${result.extracted_text &&
      html`
        <div style=${{ marginBottom: "16px" }}>
          <strong style=${{ fontSize: "0.9rem" }}>
            Extracted Text (${result.ocr_engine || "OCR"}):
          </strong>
          <pre
            style=${{
              background: "rgba(5, 11, 24, 0.85)",
              border: "1px solid var(--border-subtle)",
              borderRadius: "8px",
              padding: "12px",
              whiteSpace: "pre-wrap",
              fontSize: "0.85rem",
              color: "var(--text-secondary)",
              marginTop: "6px",
            }}
          >
${result.extracted_text}</pre
          >
        </div>
      `}

      <div className="grid-2" style=${{ marginTop: "12px" }}>
        <div>
          <h4 style=${{ margin: "0 0 6px" }}>Suspicious Patterns & Reasons</h4>
          <ul className="clean-list">
            ${(result.warning_signs || []).map((item, idx) => html`<li key=${idx}>${item}</li>`)}
          </ul>
          ${result.suspicious_patterns &&
          result.suspicious_patterns.length > 0 &&
          html`
            <div style=${{ display: "flex", flexWrap: "wrap", gap: "6px", marginTop: "10px" }}>
              ${result.suspicious_patterns.map(
                (p, i) => html`<span key=${i} className="badge badge-info">${p}</span>`
              )}
            </div>
          `}
        </div>

        <div>
          <h4 style=${{ margin: "0 0 6px" }}>Recommended Safety Actions</h4>
          <ul className="clean-list">
            ${(result.recommended_actions || []).map(
              (act, idx) => html`<li key=${idx}>${act}</li>`
            )}
          </ul>
        </div>
      </div>

      <div
        style=${{
          marginTop: "18px",
          paddingTop: "14px",
          borderTop: "1px solid var(--border-subtle)",
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: "12px",
        }}
      >
        <span className="muted" style=${{ fontSize: "0.82rem", maxWidth: "680px" }}>
          <${ShieldIcon} size=${14} /> ${result.disclaimer}
        </span>
        ${onOpenDetective &&
        html`
          <button className="btn btn-emergency btn-sm" onClick=${onOpenDetective}>
            Already Shared Data? Open Detective AI
          </button>
        `}
      </div>
    </div>
  `;
}
