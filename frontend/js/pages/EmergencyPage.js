import { AlertShieldIcon, LockIcon, PhoneIcon, ShieldIcon } from "../icons.js";

const html = window.htm.bind(window.React.createElement);

export function EmergencyPage({ emergencyData, navigate }) {
  if (!emergencyData) {
    return html`<div className="container page-section">Loading emergency guidance...</div>`;
  }

  return html`
    <div className="container page-section">
      <div className="card card-emergency" style=${{ marginBottom: "24px" }}>
        <span className="badge badge-high" style=${{ marginBottom: "10px" }}>
          OFFICIAL EMERGENCY SUPPORT · INDIA
        </span>
        <h1 style=${{ margin: "4px 0 10px" }}>Emergency Cybercrime Help</h1>
        <p style=${{ margin: "0 0 14px", color: "var(--text-secondary)", fontSize: "1.03rem" }}>
          ${emergencyData.critical_notice}
        </p>
        <div style=${{ display: "flex", gap: "12px", flexWrap: "wrap" }}>
          <a
            href="https://cybercrime.gov.in/"
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-emergency"
          >
            Open National Cyber Crime Portal (cybercrime.gov.in)
          </a>
          <button className="btn btn-outline" onClick=${() => navigate("detective")}>
            <${LockIcon} size=${16} /> Open Detective AI Damage Control
          </button>
        </div>
      </div>

      <h2 style=${{ marginBottom: "14px" }}>Verified Official Helplines & Portals</h2>
      <div className="grid-2" style=${{ marginBottom: "28px" }}>
        ${(emergencyData.helplines || []).map(
          (item, i) => html`
            <div key=${i} className="card">
              <div style=${{ display: "flex", justifyContent: "space-between", gap: "8px" }}>
                <strong style=${{ fontSize: "1.05rem" }}>${item.name}</strong>
                <span className="badge badge-info">${item.availability}</span>
              </div>
              <div
                style=${{
                  fontSize: "1.35rem",
                  fontWeight: 800,
                  color: "var(--accent-cyan)",
                  margin: "10px 0 8px",
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <${PhoneIcon} size=${20} />
                ${item.url
                  ? html`
                      <a href=${item.url} target="_blank" rel="noopener noreferrer">
                        ${item.number}
                      </a>
                    `
                  : item.number}
              </div>
              <p className="muted" style=${{ margin: 0, fontSize: "0.92rem" }}>
                ${item.description}
              </p>
            </div>
          `
        )}
      </div>

      <div className="grid-2">
        <div className="card">
          <div style=${{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "8px" }}>
            <${AlertShieldIcon} size=${20} />
            <h2 style=${{ margin: 0, fontSize: "1.2rem" }}>Official Bank Contact Guidance</h2>
          </div>
          <ul className="clean-list">
            ${(emergencyData.bank_contact_guidance || []).map(
              (line, idx) => html`<li key=${idx}>${line}</li>`
            )}
          </ul>
        </div>

        <div className="card">
          <div style=${{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "8px" }}>
            <${ShieldIcon} size=${20} />
            <h2 style=${{ margin: 0, fontSize: "1.2rem" }}>Evidence Preservation Guidance</h2>
          </div>
          <ul className="clean-list">
            ${(emergencyData.evidence_preservation || []).map(
              (line, idx) => html`<li key=${idx}>${line}</li>`
            )}
          </ul>
        </div>
      </div>
    </div>
  `;
}
