import { apiRequest } from "../api.js";
import { AnalysisResultCard } from "../components/AnalysisResultCard.js";
import { AlertShieldIcon, MicIcon, ShieldIcon } from "../icons.js";

const { useState, useEffect } = window.React;
const html = window.htm.bind(window.React.createElement);

export function SpecialisationsPage({ modules, initialModuleId, navigate }) {
  const [selectedId, setSelectedId] = useState(
    initialModuleId || (modules[0] && modules[0].id) || "upi-banking"
  );

  // Voice & Deepfake interactive analyzer state
  const [audioFile, setAudioFile] = useState(null);
  const [transcript, setTranscript] = useState("");
  const [voiceLoading, setVoiceLoading] = useState(false);
  const [voiceError, setVoiceError] = useState("");
  const [voiceResult, setVoiceResult] = useState(null);

  useEffect(() => {
    if (initialModuleId) setSelectedId(initialModuleId);
  }, [initialModuleId]);

  const activeModule = modules.find((m) => m.id === selectedId) || modules[0];

  const handleVoiceSubmit = async (e) => {
    e.preventDefault();
    setVoiceError("");
    setVoiceResult(null);
    setVoiceLoading(true);
    try {
      const fd = new FormData();
      fd.append("transcript", transcript);
      fd.append("language", "en");
      if (audioFile) {
        fd.append("file", audioFile);
      }
      const data = await apiRequest("/api/scan/voice", {
        method: "POST",
        body: fd,
      });
      setVoiceResult(data);
    } catch (err) {
      setVoiceError(err.message);
    } finally {
      setVoiceLoading(false);
    }
  };

  if (!activeModule) {
    return html`<div className="container page-section">Loading specialisations...</div>`;
  }

  return html`
    <div className="container page-section">
      <div className="section-header">
        <h1>Specialisation Modules</h1>
        <p>
          Explore dedicated protection guides, example scam scenarios, and checklists across six
          everyday digital risk categories.
        </p>
      </div>

      <div className="tabs">
        ${modules.map(
          (m) => html`
            <button
              key=${m.id}
              className=${`tab-btn ${m.id === activeModule.id ? "active" : ""}`}
              onClick=${() => {
                setSelectedId(m.id);
                setVoiceResult(null);
                setVoiceError("");
              }}
            >
              ${m.title}
            </button>
          `
        )}
      </div>

      <!-- Dedicated Module Information View -->
      <div className="card" style=${{ marginBottom: "24px" }}>
        <span className="badge badge-info" style=${{ marginBottom: "8px" }}>
          SPECIALISATION GUIDE
        </span>
        <h2 style=${{ margin: "4px 0 8px" }}>${activeModule.title}</h2>
        <p style=${{ color: "var(--text-secondary)", marginTop: 0 }}>${activeModule.subtitle}</p>

        <div className="alert alert-success">
          <${ShieldIcon} size=${18} />
          <div>
            <strong>Golden Safety Rule:</strong> ${activeModule.key_rule}
          </div>
        </div>

        <div className="grid-2" style=${{ marginTop: "16px" }}>
          <div>
            <h3 style=${{ margin: "0 0 8px" }}>Key Threats Covered</h3>
            <ul className="clean-list">
              ${activeModule.highlights.map((h, i) => html`<li key=${i}>${h}</li>`)}
            </ul>
          </div>
          <div>
            <h3 style=${{ margin: "0 0 8px" }}>Prevention Checklist</h3>
            <ul className="clean-list">
              ${activeModule.checklist.map((c, i) => html`<li key=${i}>${c}</li>`)}
            </ul>
          </div>
        </div>
      </div>

      <!-- Example Scenarios -->
      <h2 style=${{ marginBottom: "14px" }}>Example Scenarios & Red Flags</h2>
      <div className="grid-2" style=${{ marginBottom: "28px" }}>
        ${activeModule.scenarios.map(
          (sc, idx) => html`
            <div key=${idx} className="card">
              <h3 style=${{ marginTop: 0 }}>${sc.title}</h3>
              <div
                style=${{
                  background: "rgba(5, 11, 24, 0.75)",
                  border: "1px solid var(--border-subtle)",
                  borderRadius: "10px",
                  padding: "12px",
                  fontStyle: "italic",
                  color: "var(--text-secondary)",
                  marginBottom: "12px",
                }}
              >
                "${sc.message}"
              </div>
              <strong>Warning Signs:</strong>
              <ul className="clean-list" style=${{ marginBottom: "12px" }}>
                ${sc.red_flags.map((rf, j) => html`<li key=${j}>${rf}</li>`)}
              </ul>
              <div className="alert alert-info" style=${{ marginBottom: 0 }}>
                <div>
                  <strong>Safe Response:</strong> ${sc.safe_action}
                </div>
              </div>
            </div>
          `
        )}
      </div>

      <!-- Voice & Deepfake Interactive Analyzer when viewing Voice & Deepfake module -->
      ${activeModule.id === "voice-deepfake" &&
      html`
        <div className="card" style=${{ marginBottom: "24px" }}>
          <div style=${{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "8px" }}>
            <${MicIcon} size=${22} />
            <h2 style=${{ margin: 0 }}>Voice & Deepfake Impersonation Checker</h2>
          </div>
          <p className="muted">
            Upload an audio clip (WAV, MP3, OGG, M4A, WEBM · max 10 MB) and/or paste what the
            caller said. Satark AI checks for impersonation language and urgency—and never claims
            to prove AI voice synthesis without reliable forensic evidence.
          </p>

          <form onSubmit=${handleVoiceSubmit}>
            <div className="form-group">
              <label className="form-label" htmlFor="voice-file">
                Optional Audio Recording (processed safely in memory, not retained)
              </label>
              <input
                id="voice-file"
                type="file"
                accept=".wav,.mp3,.ogg,.m4a,.webm,audio/*"
                className="input"
                onChange=${(e) => setAudioFile(e.target.files?.[0] || null)}
              />
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="voice-transcript">
                Caller Transcript / What the Caller Said
              </label>
              <textarea
                id="voice-transcript"
                className="textarea"
                placeholder="Example: Inspector speaking from Customs. A parcel with illegal items is linked to your Aadhaar. Stay on Skype video call and transfer Rs 50,000 for verification..."
                value=${transcript}
                onChange=${(e) => setTranscript(e.target.value)}
              />
            </div>

            <div style=${{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
              <button className="btn btn-primary" type="submit" disabled=${voiceLoading}>
                ${voiceLoading ? "Analyzing Call Content..." : "Analyze Call Transcript & Audio"}
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                onClick=${() =>
                  setTranscript(
                    "I am calling from CBI Customs department. Your Aadhaar parcel is seized. Do not hang up the Skype video call—you are under digital arrest unless you transfer Rs 45,000 for verification."
                  )
                }
              >
                Load Sample Call Transcript
              </button>
            </div>
          </form>

          ${voiceError &&
          html`
            <div className="alert alert-danger" style=${{ marginTop: "14px" }}>
              <${AlertShieldIcon} size=${18} />
              <div>${voiceError}</div>
            </div>
          `}

          <${AnalysisResultCard}
            result=${voiceResult}
            onOpenDetective=${() => navigate("detective")}
          />
        </div>
      `}
    </div>
  `;
}
