import { useState, useEffect } from "react";
import { getScanStatus } from "../api/client";

const MODULE_META = {
  sql_injection: { label: "SQL Injection", icon: "⬡", color: "#ff3366" },
  xss: { label: "Cross-Site Scripting", icon: "◈", color: "#ff6600" },
  ssl_tls: { label: "SSL / TLS", icon: "◎", color: "#00cfff" },
  port_scan: { label: "Port Scanner", icon: "◫", color: "#00ff88" },
};

const SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
const SEV_COLOR = {
  CRITICAL: "#ff0055", HIGH: "#ff4400", MEDIUM: "#ffaa00", LOW: "#00ff88", INFO: "#888"
};

export default function ReportPage({ scanId, navigate }) {
  const [scan, setScan] = useState(null);
  const [activeTab, setActiveTab] = useState("summary");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!scanId) { navigate("history"); return; }
    getScanStatus(scanId)
      .then(setScan)
      .catch(() => navigate("history"))
      .finally(() => setLoading(false));
  }, [scanId]);

  if (loading) return <div className="page"><div className="loading-state"><div className="spin">◎</div><p>Loading report...</p></div></div>;
  if (!scan) return null;

  const { results = {}, target, created_at, completed_at } = scan;
  const summary = results.summary || {};
  const modules = Object.keys(MODULE_META).filter(k => results[k]);

  return (
    <div className="page report-page">
      <header className="page-header">
        <div>
          <button className="back-btn" onClick={() => navigate("history")}>← Back</button>
          <h1 className="page-title report-title">{target}</h1>
          <p className="page-subtitle">Scan completed {formatDate(completed_at)}</p>
        </div>
        <RiskScore score={summary.overall_risk_score} level={summary.risk_level} />
      </header>

      {/* Summary cards */}
      <div className="sev-bar">
        {[
          { label: "Critical", count: summary.critical, color: "#ff0055" },
          { label: "High", count: summary.high, color: "#ff4400" },
          { label: "Medium", count: summary.medium, color: "#ffaa00" },
          { label: "Low", count: summary.low, color: "#00ff88" },
        ].map(s => (
          <div className="sev-pill" key={s.label} style={{ "--sev-color": s.color }}>
            <span className="sev-count">{s.count || 0}</span>
            <span className="sev-label">{s.label}</span>
          </div>
        ))}
      </div>

      {/* Tabs */}
      <div className="tab-bar">
        <button className={`tab ${activeTab === "summary" ? "active" : ""}`} onClick={() => setActiveTab("summary")}>
          Overview
        </button>
        {modules.map(mod => (
          <button
            key={mod}
            className={`tab ${activeTab === mod ? "active" : ""}`}
            onClick={() => setActiveTab(mod)}
          >
            {MODULE_META[mod].icon} {MODULE_META[mod].label}
          </button>
        ))}
        {results.port_scan?.open_ports && (
          <button className={`tab ${activeTab === "ports" ? "active" : ""}`} onClick={() => setActiveTab("ports")}>
            ◫ Open Ports
          </button>
        )}
      </div>

      {/* Tab content */}
      <div className="tab-content">
        {activeTab === "summary" && <SummaryTab results={results} modules={modules} />}
        {modules.includes(activeTab) && activeTab !== "ports" && (
          <ModuleTab data={results[activeTab]} meta={MODULE_META[activeTab]} />
        )}
        {activeTab === "ports" && <PortsTab data={results.port_scan} />}
      </div>
    </div>
  );
}

function RiskScore({ score, level }) {
  const color = {
    CRITICAL: "#ff0055", HIGH: "#ff4400", MEDIUM: "#ffaa00", LOW: "#00ff88"
  }[level] || "#888";

  return (
    <div className="risk-score-display" style={{ "--risk-color": color }}>
      <div className="risk-num">{score?.toFixed(1) ?? "—"}</div>
      <div className="risk-lv">{level || "N/A"}</div>
      <svg className="risk-ring" viewBox="0 0 60 60">
        <circle cx="30" cy="30" r="25" fill="none" stroke="#1a1a2e" strokeWidth="4" />
        <circle
          cx="30" cy="30" r="25"
          fill="none"
          stroke={color}
          strokeWidth="4"
          strokeDasharray={`${((score || 0) / 10) * 157} 157`}
          strokeLinecap="round"
          transform="rotate(-90 30 30)"
        />
      </svg>
    </div>
  );
}

function SummaryTab({ results, modules }) {
  return (
    <div className="summary-tab">
      <div className="module-overview-grid">
        {modules.map(mod => {
          const data = results[mod];
          const findings = data?.findings || [];
          const highSev = findings.filter(f => ["CRITICAL", "HIGH"].includes(f.severity));
          return (
            <div className="mod-overview-card" key={mod} style={{ "--mod-color": MODULE_META[mod].color }}>
              <div className="mod-ov-header">
                <span className="mod-ov-icon">{MODULE_META[mod].icon}</span>
                <span className="mod-ov-name">{MODULE_META[mod].label}</span>
                <span className="mod-ov-score">{data?.risk_score?.toFixed(1)}</span>
              </div>
              <div className="mod-ov-findings">{findings.length} findings</div>
              {highSev.length > 0 && (
                <div className="mod-ov-alert">{highSev.length} high-severity issue{highSev.length !== 1 ? "s" : ""}</div>
              )}
              <div className="mod-ov-bar">
                <div className="mod-ov-fill" style={{ width: `${((data?.risk_score || 0) / 10) * 100}%` }}></div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function ModuleTab({ data, meta }) {
  if (!data) return null;
  const findings = [...(data.findings || [])].sort(
    (a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity)
  );

  return (
    <div className="module-tab">
      <div className="module-tab-meta">
        <div className="meta-pill">Risk Score: <strong>{data.risk_score?.toFixed(1)}</strong></div>
        {data.payloads_tested && <div className="meta-pill">Payloads Tested: <strong>{data.payloads_tested}</strong></div>}
        {data.ports_scanned && <div className="meta-pill">Ports Scanned: <strong>{data.ports_scanned}</strong></div>}
        {data.certificate?.days_until_expiry !== undefined && (
          <div className="meta-pill">Cert Expires in: <strong>{data.certificate.days_until_expiry} days</strong></div>
        )}
      </div>

      {data.certificate && (
        <div className="card cert-card">
          <div className="card-title">Certificate Details</div>
          <div className="cert-grid">
            {Object.entries({
              Subject: data.certificate.subject?.commonName,
              Issuer: data.certificate.issuer?.organizationName,
              Expires: data.certificate.expires,
              Cipher: data.certificate.cipher_suite,
              "TLS Version": data.certificate.tls_version,
            }).filter(([, v]) => v).map(([k, v]) => (
              <div key={k} className="cert-row">
                <span className="cert-key">{k}</span>
                <span className="cert-val">{v}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="findings-list">
        {findings.map((f, i) => (
          <div className="finding-card" key={i} style={{ "--sev-color": SEV_COLOR[f.severity] || "#888" }}>
            <div className="finding-header">
              <span className="finding-sev">{f.severity}</span>
              <span className="finding-type">{f.type || f.parameter || "Finding"}</span>
              {f.port && <span className="finding-port">Port {f.port}</span>}
            </div>
            <div className="finding-evidence">{f.evidence}</div>
            {f.recommendation && (
              <div className="finding-rec">
                <span className="rec-label">Recommendation:</span> {f.recommendation}
              </div>
            )}
            {f.payload && f.payload !== "N/A" && (
              <code className="finding-payload">{f.payload}</code>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function PortsTab({ data }) {
  if (!data) return null;
  const ports = data.open_ports || [];
  return (
    <div className="ports-tab">
      <div className="ports-grid">
        {ports.map(p => (
          <div className={`port-card ${p.risk === "HIGH" ? "port-risky" : "port-safe"}`} key={p.port}>
            <div className="port-num">{p.port}</div>
            <div className="port-service">{p.service}</div>
            <div className={`port-state ${p.risk === "HIGH" ? "port-risk-high" : "port-risk-low"}`}>
              {p.risk === "HIGH" ? "⚠ Risk" : "● Open"}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function formatDate(ts) {
  if (!ts) return "—";
  return new Date(ts + "Z").toLocaleString();
}
