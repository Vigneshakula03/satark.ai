import { BookOpenIcon, SearchScanIcon } from "../icons.js";

const { useState } = window.React;
const html = window.htm.bind(window.React.createElement);

export function AwarenessPage({ articles, navigate }) {
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState(null);

  const filtered = (articles || []).filter((a) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return (
      a.title.toLowerCase().includes(q) ||
      a.summary.toLowerCase().includes(q) ||
      a.example.toLowerCase().includes(q)
    );
  });

  return html`
    <div className="container page-section">
      <div className="section-header">
        <h1>Scam Awareness Hub</h1>
        <p>
          Plain-language guides with real examples, warning signs, and practical safety habits for
          students, families, and senior citizens.
        </p>
      </div>

      <div className="card" style=${{ marginBottom: "24px", padding: "16px 20px" }}>
        <div style=${{ display: "flex", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
          <${SearchScanIcon} size=${18} />
          <input
            type="text"
            className="input"
            style=${{ flex: 1, minWidth: "220px" }}
            placeholder="Search topics (e.g. UPI, OTP, phishing, job, investment, links)..."
            value=${query}
            onChange=${(e) => setQuery(e.target.value)}
            aria-label="Search Scam Awareness Hub articles"
          />
          <button className="btn btn-primary btn-sm" onClick=${() => navigate("scanner")}>
            Test a Message in Scanner
          </button>
        </div>
      </div>

      <div className="grid-2">
        ${filtered.map((art) => {
          const expanded = selectedId === art.id;
          return html`
            <article key=${art.id} className="card card-hover">
              <div
                style=${{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginBottom: "8px",
                }}
              >
                <span className="badge badge-info">
                  <${BookOpenIcon} size=${13} /> ${art.read_time}
                </span>
              </div>
              <h2 style=${{ margin: "6px 0 8px", fontSize: "1.22rem" }}>${art.title}</h2>
              <p style=${{ color: "var(--text-secondary)", marginTop: 0 }}>${art.summary}</p>

              <div
                style=${{
                  background: "rgba(5, 11, 24, 0.7)",
                  border: "1px solid var(--border-subtle)",
                  borderRadius: "10px",
                  padding: "10px 12px",
                  fontSize: "0.88rem",
                  marginBottom: "12px",
                }}
              >
                <strong>Real-World Example:</strong> ${art.example}
              </div>

              ${expanded
                ? html`
                    <div style=${{ marginBottom: "12px" }}>
                      <strong>Warning Signs:</strong>
                      <ul className="clean-list" style=${{ marginBottom: "10px" }}>
                        ${art.warning_signs.map((w, i) => html`<li key=${i}>${w}</li>`)}
                      </ul>
                      <strong>Safety Tips:</strong>
                      <ul className="clean-list">
                        ${art.safety_tips.map((t, i) => html`<li key=${i}>${t}</li>`)}
                      </ul>
                    </div>
                  `
                : null}

              <button
                className="btn btn-outline btn-sm"
                onClick=${() => setSelectedId(expanded ? null : art.id)}
              >
                ${expanded ? "Hide Warning Signs & Tips" : "Read Warning Signs & Safety Tips"}
              </button>
            </article>
          `;
        })}
      </div>

      ${filtered.length === 0 &&
      html`
        <div className="card" style=${{ textAlign: "center", marginTop: "20px" }}>
          No awareness articles matched "${query}". Try searching "UPI", "OTP", or "links".
        </div>
      `}
    </div>
  `;
}
