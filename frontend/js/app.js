import {
  apiRequest,
  getStoredProfile,
  getToken,
  setStoredProfile,
  setToken,
} from "./api.js";
import { Navbar } from "./components/Navbar.js";
import { AuthPage } from "./pages/AuthPage.js";
import { AwarenessPage } from "./pages/AwarenessPage.js";
import { DetectivePage } from "./pages/DetectivePage.js";
import { EmergencyPage } from "./pages/EmergencyPage.js";
import { HistoryPage } from "./pages/HistoryPage.js";
import { HomePage } from "./pages/HomePage.js";
import { ScannerPage } from "./pages/ScannerPage.js";
import { SpecialisationsPage } from "./pages/SpecialisationsPage.js";

const { useState, useEffect } = window.React;
const html = window.htm.bind(window.React.createElement);

function App() {
  const [activePage, setActivePage] = useState("home");
  const [pageParams, setPageParams] = useState({});
  const [menuOpen, setMenuOpen] = useState(false);

  const [systemStatus, setSystemStatus] = useState(null);
  const [user, setUser] = useState(null);
  const [selectedProfile, setSelectedProfile] = useState(getStoredProfile());
  const [specialisations, setSpecialisations] = useState([]);
  const [profilesData, setProfilesData] = useState({});
  const [awarenessArticles, setAwarenessArticles] = useState([]);
  const [emergencyData, setEmergencyData] = useState(null);

  const navigate = (page, params = {}) => {
    setActivePage(page);
    setPageParams(params);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  useEffect(() => {
    async function bootstrap() {
      try {
        const [health, specRes, profRes, awareRes, emergRes] = await Promise.all([
          apiRequest("/api/health"),
          apiRequest("/api/content/specialisations"),
          apiRequest("/api/content/profiles"),
          apiRequest("/api/content/awareness"),
          apiRequest("/api/content/emergency"),
        ]);
        setSystemStatus(health);
        setSpecialisations(specRes.modules || []);
        setProfilesData(profRes.profiles || {});
        setAwarenessArticles(awareRes.articles || []);
        setEmergencyData(emergRes);
      } catch (err) {
        console.error("Bootstrap error:", err);
      }

      if (getToken()) {
        try {
          const me = await apiRequest("/api/auth/me");
          if (me.user) {
            setUser(me.user);
            if (me.user.profile_type) {
              setSelectedProfile(me.user.profile_type);
              setStoredProfile(me.user.profile_type);
            }
          }
        } catch {
          setToken("");
        }
      }
    }
    bootstrap();
  }, []);

  const handleSelectProfile = async (profileType, persistServer = true) => {
    setSelectedProfile(profileType);
    setStoredProfile(profileType);
    if (persistServer && user) {
      try {
        const updated = await apiRequest("/api/profile", {
          method: "PUT",
          body: JSON.stringify({ profile_type: profileType }),
        });
        if (updated.user) setUser(updated.user);
      } catch (err) {
        console.error("Profile update failed:", err);
      }
    }
  };

  return html`
    <div style=${{ display: "flex", flexDirection: "column", minHeight: "100vh" }}>
      <${Navbar}
        activePage=${activePage}
        navigate=${navigate}
        user=${user}
        menuOpen=${menuOpen}
        setMenuOpen=${setMenuOpen}
        systemStatus=${systemStatus}
      />

      <main style=${{ flex: 1 }}>
        ${activePage === "home" &&
        html`
          <${HomePage}
            navigate=${navigate}
            profilesData=${profilesData}
            selectedProfile=${selectedProfile}
            onSelectProfile=${handleSelectProfile}
            specialisations=${specialisations}
          />
        `}
        ${activePage === "scanner" &&
        html`<${ScannerPage} initialTab=${pageParams.tab || "text"} navigate=${navigate} />`}
        ${activePage === "detective" && html`<${DetectivePage} navigate=${navigate} />`}
        ${activePage === "specialisations" &&
        html`
          <${SpecialisationsPage}
            modules=${specialisations}
            initialModuleId=${pageParams.moduleId}
            navigate=${navigate}
          />
        `}
        ${activePage === "awareness" &&
        html`<${AwarenessPage} articles=${awarenessArticles} navigate=${navigate} />`}
        ${activePage === "history" && html`<${HistoryPage} user=${user} navigate=${navigate} />`}
        ${activePage === "emergency" &&
        html`<${EmergencyPage} emergencyData=${emergencyData} navigate=${navigate} />`}
        ${activePage === "auth" &&
        html`
          <${AuthPage}
            user=${user}
            setUser=${setUser}
            profilesData=${profilesData}
            selectedProfile=${selectedProfile}
            onSelectProfile=${handleSelectProfile}
            navigate=${navigate}
          />
        `}
      </main>

      <footer className="footer">
        <div className="container footer-grid">
          <div>
            <div style=${{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "8px" }}>
              <img
                src="/static/assets/satark-ai-shield.png"
                alt="Satark AI Logo"
                style=${{ width: "30px", height: "26px", objectFit: "contain" }}
              />
              <strong style=${{ fontSize: "1.08rem" }}>Satark AI</strong>
            </div>
            <p className="muted" style=${{ margin: "0 0 8px", fontSize: "0.9rem" }}>
              Your AI-Powered Digital Safety Partner.
            </p>
            <p style=${{ margin: 0, color: "var(--accent-cyan)", fontWeight: 600, fontSize: "0.9rem" }}>
              "Detect. Defend. Recover."
            </p>
          </div>

          <div>
            <strong style=${{ display: "block", marginBottom: "8px" }}>Quick Navigation</strong>
            <div style=${{ display: "flex", flexDirection: "column", gap: "6px", fontSize: "0.9rem" }}>
              <button className="btn btn-ghost btn-sm" style=${{ justifyContent: "flex-start" }} onClick=${() => navigate("scanner")}>
                AI Scam Scanner
              </button>
              <button className="btn btn-ghost btn-sm" style=${{ justifyContent: "flex-start" }} onClick=${() => navigate("detective")}>
                Detective AI Emergency Mode
              </button>
              <button className="btn btn-ghost btn-sm" style=${{ justifyContent: "flex-start" }} onClick=${() => navigate("awareness")}>
                Scam Awareness Hub
              </button>
            </div>
          </div>

          <div>
            <strong style=${{ display: "block", marginBottom: "8px" }}>Emergency Resources (India)</strong>
            <p className="muted" style=${{ margin: "0 0 6px", fontSize: "0.88rem" }}>
              Financial Cyber Fraud Helpline: <strong>1930</strong>
            </p>
            <p className="muted" style=${{ margin: "0 0 6px", fontSize: "0.88rem" }}>
              Official Portal:{" "}
              <a href="https://cybercrime.gov.in/" target="_blank" rel="noopener noreferrer">
                https://cybercrime.gov.in/
              </a>
            </p>
            <p className="muted" style=${{ margin: 0, fontSize: "0.82rem" }}>
              Never share OTPs, UPI PINs, or bank passwords with anyone.
            </p>
          </div>
        </div>
      </footer>
    </div>
  `;
}

const root = window.ReactDOM.createRoot(document.getElementById("root"));
root.render(html`<${App} />`);
