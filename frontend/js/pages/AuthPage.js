import { apiRequest, setToken } from "../api.js";
import { AlertShieldIcon, ShieldIcon, UserIcon } from "../icons.js";

const { useState } = window.React;
const html = window.htm.bind(window.React.createElement);

export function AuthPage({
  user,
  setUser,
  profilesData,
  selectedProfile,
  onSelectProfile,
  navigate,
}) {
  const [mode, setMode] = useState("login");
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [profileType, setProfileType] = useState(selectedProfile || "general_user");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setMessage("");
    setLoading(true);
    try {
      const endpoint = mode === "login" ? "/api/auth/login" : "/api/auth/register";
      const payload =
        mode === "login"
          ? { email, password }
          : { full_name: fullName, email, password, profile_type: profileType };
      const data = await apiRequest(endpoint, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      setToken(data.token);
      setUser(data.user);
      if (data.user?.profile_type) {
        onSelectProfile(data.user.profile_type, false);
      }
      setMessage(
        mode === "login"
          ? "Signed in successfully."
          : "Account created and signed in successfully."
      );
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleLogout = () => {
    setToken("");
    setUser(null);
    setMessage("Signed out safely.");
  };

  if (user) {
    const profileTips = profilesData[selectedProfile] || profilesData.general_user;
    return html`
      <div className="container page-section">
        <div className="card" style=${{ maxWidth: "760px", margin: "0 auto" }}>
          <div
            style=${{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "12px",
              marginBottom: "16px",
            }}
          >
            <div style=${{ display: "flex", alignItems: "center", gap: "12px" }}>
              <div className="brand-icon">
                <${UserIcon} size=${20} />
              </div>
              <div>
                <h1 style=${{ margin: 0, fontSize: "1.4rem" }}>${user.full_name}</h1>
                <span className="muted">${user.email}</span>
              </div>
            </div>
            <button className="btn btn-outline btn-sm" onClick=${handleLogout}>
              Sign Out
            </button>
          </div>

          ${message && html`<div className="alert alert-success">${message}</div>`}

          <div className="form-group">
            <label className="form-label">Your Personal Safety Profile</label>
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

          ${profileTips &&
          html`
            <div
              style=${{
                background: "rgba(5, 11, 24, 0.65)",
                border: "1px solid var(--border-subtle)",
                borderRadius: "12px",
                padding: "16px",
                marginBottom: "18px",
              }}
            >
              <strong>${profileTips.label} Awareness Tips</strong>
              <p className="muted" style=${{ fontSize: "0.85rem", margin: "4px 0 8px" }}>
                ${profileTips.note}
              </p>
              <ul className="clean-list">
                ${profileTips.tips.map((t, i) => html`<li key=${i}>${t}</li>`)}
              </ul>
            </div>
          `}

          <div style=${{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
            <button className="btn btn-primary" onClick=${() => navigate("history")}>
              View My Scan History
            </button>
            <button className="btn btn-outline" onClick=${() => navigate("scanner")}>
              Open AI Scam Scanner
            </button>
          </div>
        </div>
      </div>
    `;
  }

  return html`
    <div className="container page-section">
      <div className="card" style=${{ maxWidth: "520px", margin: "0 auto" }}>
        <div style=${{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "12px" }}>
          <${ShieldIcon} size=${24} />
          <h1 style=${{ margin: 0, fontSize: "1.55rem" }}>
            ${mode === "login" ? "Sign In to Satark AI" : "Create Your Satark AI Account"}
          </h1>
        </div>
        <p className="muted" style=${{ marginTop: 0 }}>
          Save your Personal Safety Profile and manage your own scan history securely.
        </p>

        <div className="tabs">
          <button
            className=${`tab-btn ${mode === "login" ? "active" : ""}`}
            onClick=${() => {
              setMode("login");
              setError("");
            }}
          >
            Login
          </button>
          <button
            className=${`tab-btn ${mode === "register" ? "active" : ""}`}
            onClick=${() => {
              setMode("register");
              setError("");
            }}
          >
            Sign Up
          </button>
        </div>

        <form onSubmit=${handleSubmit}>
          ${mode === "register" &&
          html`
            <div className="form-group">
              <label className="form-label" htmlFor="auth-name">Full Name</label>
              <input
                id="auth-name"
                type="text"
                className="input"
                placeholder="e.g. Priya Verma"
                value=${fullName}
                onChange=${(e) => setFullName(e.target.value)}
                required
                minLength=${2}
              />
            </div>
          `}

          <div className="form-group">
            <label className="form-label" htmlFor="auth-email">Email Address</label>
            <input
              id="auth-email"
              type="email"
              className="input"
              placeholder="you@example.com"
              value=${email}
              onChange=${(e) => setEmail(e.target.value)}
              required
            />
          </div>

          <div className="form-group">
            <label className="form-label" htmlFor="auth-pass">
              Password ${mode === "register" ? "(minimum 8 characters)" : ""}
            </label>
            <input
              id="auth-pass"
              type="password"
              className="input"
              placeholder="Enter password"
              value=${password}
              onChange=${(e) => setPassword(e.target.value)}
              required
              minLength=${mode === "register" ? 8 : 1}
            />
          </div>

          ${mode === "register" &&
          html`
            <div className="form-group">
              <label className="form-label" htmlFor="auth-profile">Personal Safety Profile</label>
              <select
                id="auth-profile"
                className="select"
                value=${profileType}
                onChange=${(e) => setProfileType(e.target.value)}
              >
                ${Object.entries(profilesData).map(
                  ([k, info]) => html`<option key=${k} value=${k}>${info.label}</option>`
                )}
              </select>
            </div>
          `}

          <button className="btn btn-primary" type="submit" style=${{ width: "100%" }} disabled=${loading}>
            ${loading
              ? "Please wait..."
              : mode === "login"
              ? "Sign In"
              : "Create Account"}
          </button>
        </form>

        ${error &&
        html`
          <div className="alert alert-danger" style=${{ marginTop: "14px" }}>
            <${AlertShieldIcon} size=${18} />
            <div>${error}</div>
          </div>
        `}
      </div>
    </div>
  `;
}
