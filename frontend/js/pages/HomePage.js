import {
  AlertShieldIcon,
  BookOpenIcon,
  ImageIcon,
  LinkIcon,
  LockIcon,
  PhoneIcon,
  SearchScanIcon,
  ShieldIcon,
} from "../icons.js";

const html = window.htm.bind(window.React.createElement);

export function HomePage({
  navigate,
  profilesData,
  selectedProfile,
  onSelectProfile,
  specialisations,
}) {
  const currentProfile = profilesData[selectedProfile] || profilesData.general_user;

  return html`
    <div className="container page-section">
      <!-- HERO SECTION -->
      <section className="hero">
        <div>
          <div className="hero-kicker">
            <${ShieldIcon} size=${16} />
            <span>Satark AI – Your AI-Powered Digital Safety Partner</span>
          </div>
          <h1>Your Digital Safety Starts Here.</h1>
          <p className="hero-sub">
            Satark AI uses Artificial Intelligence to help identify digital fraud, protect sensitive
            information and guide you towards safer online decisions.
          </p>
          <div className="hero-cta">
            <button className="btn btn-primary" onClick=${() => navigate("scanner")}>
              <${SearchScanIcon} size=${18} />
              Scan a Scam
            </button>
            <button className="btn btn-emergency" onClick=${() => navigate("detective")}>
              <${AlertShieldIcon} size=${18} />
              Open Detective AI
            </button>
            <button className="btn btn-outline" onClick=${() => navigate("emergency")}>
              Emergency Help (1930)
            </button>
          </div>
          <p className="muted" style=${{ fontSize: "0.9rem" }}>
            Tagline: <strong>"Detect. Defend. Recover."</strong> — Built in
            plain language for students, families, senior citizens, and everyday smartphone users.
          </p>
        </div>

        <div className="hero-visual">
          <div className="hero-logo-card">
            <img
              src="/static/assets/satark-ai-logo.jpg"
              alt="Satark AI – Detect. Defend. Recover. Your AI-Powered Digital Safety Partner"
            />
          </div>
          <div style=${{ marginTop: "14px", textAlign: "center" }}>
            <span className="badge badge-low">Privacy-First: Never Enter Real OTPs or PINs</span>
          </div>
        </div>
      </section>

      <!-- PROMINENT EMERGENCY PROTECTION BANNER -->
      <section className="card card-emergency" style=${{ marginBottom: "32px" }}>
        <div
          style=${{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "16px",
          }}
        >
          <div style=${{ maxWidth: "720px" }}>
            <span className="badge badge-high" style=${{ marginBottom: "8px" }}>
              SIGNATURE SPECIALISATION · EMERGENCY PROTECTION
            </span>
            <h2 style=${{ margin: "4px 0 6px" }}>
              Detective AI — Accidentally Shared Your Data?
            </h2>
            <p style=${{ margin: 0, color: "var(--text-secondary)" }}>
              Get an immediate, honest damage-control action plan for Aadhaar, PAN, bank details,
              OTPs, UPI, or private photos—plus platform deletion limits, official UIDAI/bank
              steps, and cybercrime reporting guidance.
            </p>
          </div>
          <div style=${{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
            <button className="btn btn-emergency" onClick=${() => navigate("detective")}>
              Launch Emergency Protection
            </button>
            <button className="btn btn-outline" onClick=${() => navigate("emergency")}>
              India Helpline: 1930
            </button>
          </div>
        </div>
      </section>

      <!-- WHAT IS SATARK AI & MAIN FEATURE CARDS -->
      <section style=${{ marginBottom: "42px" }}>
        <div className="section-header">
          <h2>What Satark AI Helps You Do</h2>
          <p>
            Verify suspicious messages, screenshots, links, and numbers—or respond calmly if you
            already shared sensitive information.
          </p>
        </div>

        <div className="grid-4">
          <div className="card card-hover" style=${{ cursor: "pointer" }} onClick=${() => navigate("scanner")}>
            <${SearchScanIcon} size=${26} />
            <h3 style=${{ margin: "12px 0 6px", fontSize: "1.05rem" }}>AI Text Scanner</h3>
            <p className="muted" style=${{ fontSize: "0.9rem", margin: 0 }}>
              Check suspicious SMS, WhatsApp messages, emails, and job/loan offers for fraud cues.
            </p>
          </div>

          <div className="card card-hover" style=${{ cursor: "pointer" }} onClick=${() => navigate("scanner", { tab: "screenshot" })}>
            <${ImageIcon} size=${26} />
            <h3 style=${{ margin: "12px 0 6px", fontSize: "1.05rem" }}>Screenshot OCR</h3>
            <p className="muted" style=${{ fontSize: "0.9rem", margin: 0 }}>
              Upload a screenshot to extract visible text safely in memory and analyze scam patterns.
            </p>
          </div>

          <div className="card card-hover" style=${{ cursor: "pointer" }} onClick=${() => navigate("scanner", { tab: "url" })}>
            <${LinkIcon} size=${26} />
            <h3 style=${{ margin: "12px 0 6px", fontSize: "1.05rem" }}>Link & Phone Check</h3>
            <p className="muted" style=${{ fontSize: "0.9rem", margin: 0 }}>
              Inspect lookalike banking URLs and verify phone numbers against available threat intel.
            </p>
          </div>

          <div className="card card-hover" style=${{ cursor: "pointer" }} onClick=${() => navigate("detective")}>
            <${LockIcon} size=${26} />
            <h3 style=${{ margin: "12px 0 6px", fontSize: "1.05rem" }}>Detective AI</h3>
            <p className="muted" style=${{ fontSize: "0.9rem", margin: 0 }}>
              Emergency damage-control checklist if Aadhaar, PAN, OTP, UPI, or photos were exposed.
            </p>
          </div>
        </div>
      </section>

      <!-- PERSONAL SAFETY PROFILE SELECTOR -->
      <section className="card" style=${{ marginBottom: "42px" }}>
        <div
          style=${{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "flex-start",
            flexWrap: "wrap",
            gap: "16px",
            marginBottom: "16px",
          }}
        >
          <div>
            <h2 style=${{ margin: "0 0 4px" }}>Personal Safety Profile</h2>
            <p className="muted" style=${{ margin: 0, fontSize: "0.92rem" }}>
              Choose a profile to view relevant digital safety tips. Profile choice customises
              learning tips only and makes no assumptions about your personal security risk.
            </p>
          </div>
          <div style=${{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            ${Object.entries(profilesData).map(
              ([key, info]) => html`
                <button
                  key=${key}
                  className=${`tab-btn ${selectedProfile === key ? "active" : ""}`}
                  onClick=${() => onSelectProfile(key)}
                >
                  ${info.label}
                </button>
              `
            )}
          </div>
        </div>

        ${currentProfile &&
        html`
          <div
            style=${{
              background: "rgba(5, 11, 24, 0.55)",
              borderRadius: "12px",
              padding: "16px 18px",
              border: "1px solid var(--border-subtle)",
            }}
          >
            <div style=${{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: "8px" }}>
              <strong>${currentProfile.label} Safety Tips</strong>
              <span className="muted" style=${{ fontSize: "0.82rem" }}>${currentProfile.note}</span>
            </div>
            <p className="muted" style=${{ margin: "6px 0 10px", fontSize: "0.9rem" }}>
              ${currentProfile.summary}
            </p>
            <ul className="clean-list">
              ${currentProfile.tips.map((tip, i) => html`<li key=${i}>${tip}</li>`)}
            </ul>
          </div>
        `}
      </section>

      <!-- SPECIALISATION CARDS -->
      <section style=${{ marginBottom: "42px" }}>
        <div
          style=${{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "flex-end",
            flexWrap: "wrap",
            gap: "12px",
            marginBottom: "20px",
          }}
        >
          <div>
            <h2 style=${{ margin: "0 0 6px" }}>Cybersecurity Specialisation Modules</h2>
            <p className="muted" style=${{ margin: 0 }}>
              Real-world scam patterns and plain-language protection guides across six key areas.
            </p>
          </div>
          <button className="btn btn-outline btn-sm" onClick=${() => navigate("specialisations")}>
            Explore All Modules
          </button>
        </div>

        <div className="grid-3">
          ${(specialisations || []).map(
            (mod) => html`
              <div
                key=${mod.id}
                className="card card-hover"
                style=${{ cursor: "pointer" }}
                onClick=${() => navigate("specialisations", { moduleId: mod.id })}
              >
                <span className="badge badge-info" style=${{ marginBottom: "10px" }}>
                  Specialisation
                </span>
                <h3 style=${{ margin: "0 0 8px", fontSize: "1.08rem" }}>${mod.title}</h3>
                <p className="muted" style=${{ fontSize: "0.9rem", margin: "0 0 12px" }}>
                  ${mod.subtitle}
                </p>
                <span style=${{ color: "var(--accent-cyan)", fontSize: "0.86rem", fontWeight: 600 }}>
                  View scenarios & checklist →
                </span>
              </div>
            `
          )}
        </div>
      </section>

      <!-- HOW IT WORKS & BENEFITS -->
      <section className="grid-2" style=${{ marginBottom: "42px" }}>
        <div className="card">
          <h2 style=${{ marginTop: 0 }}>How Satark AI Works</h2>
          <ol className="clean-list" style=${{ paddingLeft: "20px" }}>
            <li>
              <strong>Submit Suspicious Evidence:</strong> Paste a message, upload a screenshot,
              check a link, or describe an accidental data exposure.
            </li>
            <li>
              <strong>AI & Structural Inspection:</strong> Satark AI checks scam indicators using
              Gemini AI (when configured) or honest heuristic verification, while keeping raw
              credentials unstored.
            </li>
            <li>
              <strong>Understand & Act Safely:</strong> Get colour-coded risk indicators, plain or
              regional language explanations, and practical safety next steps.
            </li>
          </ol>
        </div>

        <div className="card">
          <h2 style=${{ marginTop: 0 }}>Why Families & Students Trust Satark AI</h2>
          <ul className="clean-list">
            <li>
              <strong>Honest Transparency:</strong> Never pretends something is "100% safe" just
              because no red flags matched, and never invents fake verification.
            </li>
            <li>
              <strong>Realistic Emergency Control:</strong> Detective AI explains actual supported
              recall limits and directs you to official UIDAI, banking, and 1930 resources.
            </li>
            <li>
              <strong>Built for Privacy:</strong> Automatic redaction of OTP/PIN/card patterns and
              zero permanent retention of uploaded screenshots.
            </li>
          </ul>
        </div>
      </section>

      <!-- AWARENESS & EMERGENCY HELP STRIP -->
      <section className="grid-2">
        <div className="card">
          <div style=${{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "8px" }}>
            <${BookOpenIcon} size=${22} />
            <h3 style=${{ margin: 0 }}>Quick Cybersecurity Tips</h3>
          </div>
          <ul className="clean-list">
            <li>Never enter your UPI PIN or scan a QR code to receive money.</li>
            <li>Indian police and customs never conduct "digital arrests" on video calls.</li>
            <li>Enable 2-Step Verification on WhatsApp and email accounts.</li>
          </ul>
          <button
            className="btn btn-outline btn-sm"
            style=${{ marginTop: "14px" }}
            onClick=${() => navigate("awareness")}
          >
            Visit Scam Awareness Hub
          </button>
        </div>

        <div className="card card-emergency">
          <div style=${{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "8px" }}>
            <${PhoneIcon} size=${22} />
            <h3 style=${{ margin: 0 }}>Emergency Cybercrime Support (India)</h3>
          </div>
          <p style=${{ color: "var(--text-secondary)", margin: "0 0 12px" }}>
            Lost money online or compromised banking credentials? Call your bank immediately, dial{" "}
            <strong>1930</strong>, and report at <strong>https://cybercrime.gov.in/</strong>.
          </p>
          <button className="btn btn-emergency btn-sm" onClick=${() => navigate("emergency")}>
            Open Emergency Help Directory
          </button>
        </div>
      </section>
    </div>
  `;
}
