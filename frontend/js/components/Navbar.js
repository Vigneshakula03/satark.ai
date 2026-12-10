import { AlertShieldIcon, MenuIcon, UserIcon } from "../icons.js";

const html = window.htm.bind(window.React.createElement);

const NAV_ITEMS = [
  { id: "home", label: "Home" },
  { id: "scanner", label: "AI Scam Scanner" },
  { id: "detective", label: "Detective AI", special: true },
  { id: "specialisations", label: "Specialisations" },
  { id: "awareness", label: "Scam Awareness Hub" },
  { id: "history", label: "Scan History" },
  { id: "emergency", label: "Emergency Help" },
];

export function Navbar({ activePage, navigate, user, menuOpen, setMenuOpen, systemStatus }) {
  const handleNav = (page) => {
    setMenuOpen(false);
    navigate(page);
  };

  return html`
    <div className="top-emergency-strip">
      <${AlertShieldIcon} size=${16} />
      <span>
        <strong>Emergency Protection:</strong> Accidentally shared OTP, Aadhaar, PAN, or bank details?
      </span>
      <button className="strip-btn" onClick=${() => handleNav("detective")}>
        Open Detective AI
      </button>
      <button className="strip-btn" onClick=${() => handleNav("emergency")}>
        India Cyber Helpline: 1930
      </button>
    </div>

    <header className="navbar">
      <div className="container nav-inner">
        <button className="brand" onClick=${() => handleNav("home")} aria-label="Satark AI Home">
          <img
            src="/static/assets/satark-ai-shield.png"
            alt="Satark AI Logo"
            className="brand-logo-img"
          />
          <div>
            <span className="brand-title">Satark AI</span>
            <span className="brand-sub">Detect. Defend. Recover.</span>
          </div>
        </button>

        <nav className=${`nav-links ${menuOpen ? "open" : ""}`} aria-label="Main navigation">
          ${NAV_ITEMS.map(
            (item) => html`
              <button
                key=${item.id}
                className=${`nav-btn ${activePage === item.id ? "active" : ""} ${
                  item.special ? "detective-pill" : ""
                }`}
                onClick=${() => handleNav(item.id)}
              >
                ${item.label}
              </button>
            `
          )}
          <button
            className=${`nav-btn ${activePage === "auth" ? "active" : ""}`}
            onClick=${() => handleNav("auth")}
          >
            <span style=${{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
              <${UserIcon} size=${15} />
              ${user ? user.full_name.split(" ")[0] : "Login / Sign Up"}
            </span>
          </button>
        </nav>

        <div className="nav-actions">
          ${systemStatus &&
          html`
            <span
              className=${`badge ${
                systemStatus.ai_mode === "LIVE_GEMINI" ? "badge-low" : "badge-info"
              }`}
              title="Real-time protection engine status"
            >
              ${systemStatus.ai_mode === "LIVE_GEMINI" ? "Gemini AI Live" : "Real-Time Engine"}
            </span>
          `}
          <button
            className="mobile-menu-toggle"
            onClick=${() => setMenuOpen(!menuOpen)}
            aria-label="Toggle navigation menu"
            aria-expanded=${menuOpen}
          >
            <${MenuIcon} size=${20} />
          </button>
        </div>
      </div>
    </header>
  `;
}
