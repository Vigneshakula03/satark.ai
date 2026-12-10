import { apiRequest } from "../api.js";
import { RiskBadge } from "../components/AnalysisResultCard.js";
import { HistoryIcon, ShieldIcon, TrashIcon } from "../icons.js";

const { useState, useEffect } = window.React;
const html = window.htm.bind(window.React.createElement);

export function HistoryPage({ user, navigate }) {
  const [items, setItems] = useState([]);
  const [scope, setScope] = useState("guest_session");
  const [privacyNotice, setPrivacyNotice] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadHistory = async () => {
    setLoading(true);
    setError("");
    try {
      const data = await apiRequest("/api/history");
      setItems(data.items || []);
      setScope(data.owner_scope || "guest_session");
      setPrivacyNotice(data.privacy_notice || "");
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadHistory();
  }, [user]);

  const handleDelete = async (scanId) => {
    try {
      await apiRequest(`/api/history/${scanId}`, { method: "DELETE" });
      setItems((prev) => prev.filter((item) => item.id !== scanId));
    } catch (err) {
      setError(err.message);
    }
  };

  const handleClearAll = async () => {
    try {
      await apiRequest("/api/history", { method: "DELETE" });
      setItems([]);
    } catch (err) {
      setError(err.message);
    }
  };

  const formatDate = (iso) => {
    try {
      return new Date(iso).toLocaleString();
    } catch {
      return iso;
    }
  };

  return html`
    <div className="container page-section">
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
          <h1 style=${{ margin: "0 0 6px" }}>Scan History</h1>
          <p className="muted" style=${{ margin: 0 }}>
            Viewing history for:{" "}
            <strong>
              ${scope === "account" && user
                ? `${user.full_name} (${user.email})`
                : "Current Browser Guest Session"}
            </strong>
          </p>
        </div>

        <div style=${{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
          <button className="btn btn-outline btn-sm" onClick=${loadHistory}>
            <${HistoryIcon} size=${15} /> Refresh
          </button>
          ${items.length > 0 &&
          html`
            <button className="btn btn-ghost btn-sm" onClick=${handleClearAll}>
              <${TrashIcon} size=${15} /> Clear All History
            </button>
          `}
        </div>
      </div>

      ${privacyNotice &&
      html`
        <div className="alert alert-info">
          <${ShieldIcon} size=${18} />
          <div>
            <strong>Privacy & Data Minimization:</strong> ${privacyNotice}
          </div>
        </div>
      `}

      ${!user &&
      html`
        <div className="alert alert-warning">
          <div>
            You are currently viewing your temporary guest session history.{" "}
            <button
              className="btn btn-ghost btn-sm"
              style=${{ marginLeft: "6px" }}
              onClick=${() => navigate("auth")}
            >
              Sign in / Create Account
            </button>{" "}
            to manage a personal account history.
          </div>
        </div>
      `}

      ${error && html`<div className="alert alert-danger">${error}</div>`}

      <div className="card">
        ${loading
          ? html`
              <div className="loader-box">
                <div className="spinner"></div>
                <span>Loading your scan history...</span>
              </div>
            `
          : items.length === 0
          ? html`
              <div style=${{ textAlign: "center", padding: "28px 10px" }}>
                <p className="muted" style=${{ marginBottom: "14px" }}>
                  No saved scans in this ${scope === "account" ? "account" : "session"} yet.
                </p>
                <button className="btn btn-primary" onClick=${() => navigate("scanner")}>
                  Run Your First Scam Scan
                </button>
              </div>
            `
          : html`
              <div className="table-wrap">
                <table className="history-table">
                  <thead>
                    <tr>
                      <th>Date & Time</th>
                      <th>Scan Type</th>
                      <th>Scam Category</th>
                      <th>Risk Level</th>
                      <th>Short Analysis Summary</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${items.map(
                      (item) => html`
                        <tr key=${item.id}>
                          <td style=${{ whiteSpace: "nowrap" }}>${formatDate(item.created_at)}</td>
                          <td>
                            <span className="badge badge-info">
                              ${String(item.scan_type).toUpperCase()}
                            </span>
                          </td>
                          <td>${String(item.scam_category).replaceAll("_", " ")}</td>
                          <td>
                            <${RiskBadge} level=${item.risk_level} />
                          </td>
                          <td style=${{ maxWidth: "420px", color: "var(--text-secondary)" }}>
                            ${item.short_summary}
                          </td>
                          <td>
                            <button
                              className="btn btn-ghost btn-sm"
                              onClick=${() => handleDelete(item.id)}
                              aria-label="Delete scan record"
                            >
                              <${TrashIcon} size=${15} /> Delete
                            </button>
                          </td>
                        </tr>
                      `
                    )}
                  </tbody>
                </table>
              </div>
            `}
      </div>
    </div>
  `;
}
