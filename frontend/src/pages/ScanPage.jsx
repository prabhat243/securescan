import { useState } from "react";
import { startScan, pollScan } from "../api/client";

const MODULES = [
  { id: "sql_injection", label: "SQL Injection", desc: "Detect SQLi vulnerabilities in query params", icon: "⬡" },
  { id: "xss", label: "XSS Scanner", desc: "Cross-site scripting in reflected/stored context", icon: "◈" },
  { id: "ssl_tls", label: "SSL/TLS Analysis", desc: "Certificate validity and protocol security", icon: "◎" },
  { id: "port_scan", label: "Port Scanner", desc: "Discover open ports and risky services", icon: "◫" },
];

export default function ScanPage({ navigate }) {
  const [target, setTarget] = useState("");
  const [selectedModules, setSelectedModules] = useState(MODULES.map(m => m.id));
  const [scanState, setScanState] = useState(null); // null | {id, status, progress, ...}
  const [error, setError] = useState("");

  const toggleModule = (id) => {
    setSelectedModules(prev =>
      prev.includes(id) ? prev.filter(m => m !== id) : [...prev, id]
    );
  };

  const handleScan = async () => {
    if (!target.trim()) { setError("Enter a target URL or hostname"); return; }
    if (selectedModules.length === 0) { setError("Select at least one module"); return; }
    setError("");
    try {
      const { scan_id } = await startScan(target.trim(), selectedModules);
      setScanState({ id: scan_id, status: "queued", progress: 0, current_module: "Initializing..." });
      await pollScan(scan_id, (data) => setScanState(data));
    } catch (e) {
      setError("Failed to connect to scanner backend. Is the server running?");
    }
  };

  const resetScan = () => {
    setScanState(null);
    setTarget("");
    setError("");
  };

  if (scanState) {
    return <ScanProgress scanState={scanState} navigate={navigate} onReset={resetScan} />;
  }

  return (
    <div className="page scan-page">
      <header className="page-header">
        <div>
          <h1 className="page-title">New Scan</h1>
          <p className="page-subtitle">Configure and launch a security assessment</p>
        </div>
      </header>

      <div className="scan-form-grid">
        <div className="card target-card">
          <div className="card-header">
            <span className="card-title">◎ Target</span>
          </div>
          <div className="target-input-wrap">
            <input
              className="target-input"
              placeholder="https://example.com or 192.168.1.1"
              value={target}
              onChange={e => setTarget(e.target.value)}
              onKeyDown={e => e.key === "Enter" && handleScan()}
            />
            <div className="target-hint">Accepts URLs, domains, or IP addresses</div>
          </div>
          {error && <div className="form-error">{error}</div>}
        </div>

        <div className="card modules-card">
          <div className="card-header">
            <span className="card-title">◈ Scan Modules</span>
            <button className="link-btn" onClick={() =>
              setSelectedModules(selectedModules.length === MODULES.length ? [] : MODULES.map(m => m.id))
            }>
              {selectedModules.length === MODULES.length ? "Deselect all" : "Select all"}
            </button>
          </div>
          <div className="module-grid">
            {MODULES.map(m => (
              <div
                key={m.id}
                className={`module-card ${selectedModules.includes(m.id) ? "selected" : ""}`}
                onClick={() => toggleModule(m.id)}
              >
                <div className="module-header">
                  <span className="module-icon">{m.icon}</span>
                  <div className="module-check">{selectedModules.includes(m.id) ? "✓" : ""}</div>
                </div>
                <div className="module-label">{m.label}</div>
                <div className="module-desc">{m.desc}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="launch-bar">
        <div className="launch-summary">
          {selectedModules.length} module{selectedModules.length !== 1 ? "s" : ""} selected
        </div>
        <button className="btn-launch" onClick={handleScan} disabled={!target.trim()}>
          <span className="btn-launch-icon">◎</span>
          Launch Security Scan
        </button>
      </div>
    </div>
  );
}

function ScanProgress({ scanState, navigate, onReset }) {
  const { status, progress, current_module, target, id, results } = scanState;
  const done = status === "completed";
  const failed = status === "failed";

  const modules = ["sql_injection", "xss", "ssl_tls", "port_scan"];
  const moduleLabels = {
    sql_injection: "SQL Injection",
    xss: "XSS",
    ssl_tls: "SSL / TLS",
    port_scan: "Port Scan"
  };

  return (
    <div className="page scan-page">
      <header className="page-header">
        <h1 className="page-title">{done ? "Scan Complete" : "Scanning..."}</h1>
        <p className="page-subtitle">
          {done ? "All modules finished" : current_module || "Initializing..."}
        </p>
      </header>

      <div className="card progress-card">
        <div className="scan-target-label">Target: <strong>{target}</strong></div>

        <div className="progress-track">
          <div className="progress-fill" style={{ width: `${progress || 0}%` }}></div>
        </div>
        <div className="progress-pct">{progress || 0}%</div>

        <div className="module-status-list">
          {modules.map((mod, i) => {
            const modResult = results?.[mod];
            const isActive = current_module?.toLowerCase().includes(mod.replace("_", " ").split("_")[0]);
            const isDone = !!modResult;
            return (
              <div key={mod} className={`mod-status-row ${isDone ? "done" : isActive ? "active" : "pending"}`}>
                <div className="mod-status-indicator"></div>
                <span className="mod-status-label">{moduleLabels[mod]}</span>
                <span className="mod-status-badge">
                  {isDone ? `${modResult.findings?.length || 0} findings` : isActive ? "Running..." : "Pending"}
                </span>
              </div>
            );
          })}
        </div>

        {done && (
          <div className="scan-done-actions">
            <button className="btn-primary" onClick={() => navigate("report", id)}>
              View Full Report →
            </button>
            <button className="btn-secondary" onClick={onReset}>
              New Scan
            </button>
          </div>
        )}

        {failed && (
          <div className="scan-error">
            <p>Scan failed. Check target and try again.</p>
            <button className="btn-secondary" onClick={onReset}>Retry</button>
          </div>
        )}
      </div>
    </div>
  );
}
