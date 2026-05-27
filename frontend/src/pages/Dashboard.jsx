import { useState, useEffect } from "react";
import { getScanHistory } from "../api/client";

const STAT_CARDS = [
  { label: "Total Scans", key: "total", icon: "◎", color: "#00ff88" },
  { label: "Critical Findings", key: "critical", icon: "⚠", color: "#ff3366" },
  { label: "Hosts Scanned", key: "hosts", icon: "⬡", color: "#00cfff" },
  { label: "Avg Risk Score", key: "avgRisk", icon: "◈", color: "#ffaa00" },
];

export default function Dashboard({ navigate }) {
  const [scans, setScans] = useState([]);
  const [stats, setStats] = useState({ total: 0, critical: 0, hosts: 0, avgRisk: "0.0" });

  useEffect(() => {
    getScanHistory().then(data => {
      const list = data.scans || [];
      setScans(list.slice(0, 5));
      const criticals = list.reduce((acc, s) => acc + (s.results?.summary?.critical || 0), 0);
      const hosts = new Set(list.map(s => s.target)).size;
      const scores = list.map(s => s.results?.summary?.overall_risk_score || 0).filter(Boolean);
      const avg = scores.length ? (scores.reduce((a, b) => a + b, 0) / scores.length).toFixed(1) : "0.0";
      setStats({ total: list.length, critical: criticals, hosts, avgRisk: avg });
    }).catch(() => {});
  }, []);

  return (
    <div className="page dashboard">
      <header className="page-header">
        <div>
          <h1 className="page-title">Security Overview</h1>
          <p className="page-subtitle">Real-time vulnerability intelligence dashboard</p>
        </div>
        <button className="btn-primary" onClick={() => navigate("scan")}>
          + New Scan
        </button>
      </header>

      <div className="stats-grid">
        {STAT_CARDS.map(c => (
          <div className="stat-card" key={c.key} style={{ "--accent": c.color }}>
            <div className="stat-icon">{c.icon}</div>
            <div className="stat-value">{stats[c.key]}</div>
            <div className="stat-label">{c.label}</div>
            <div className="stat-glow"></div>
          </div>
        ))}
      </div>

      <div className="section-grid">
        <div className="card">
          <div className="card-header">
            <span className="card-title">Recent Scans</span>
            <button className="link-btn" onClick={() => navigate("history")}>View all →</button>
          </div>
          {scans.length === 0 ? (
            <div className="empty-state">
              <div className="empty-icon">◎</div>
              <p>No scans yet. Start your first security scan.</p>
              <button className="btn-primary sm" onClick={() => navigate("scan")}>Launch Scan</button>
            </div>
          ) : (
            <div className="scan-list">
              {scans.map(s => (
                <div className="scan-row" key={s.id} onClick={() => navigate("report", s.id)}>
                  <div className="scan-row-left">
                    <StatusBadge status={s.status} />
                    <div>
                      <div className="scan-target">{s.target}</div>
                      <div className="scan-time">{formatTime(s.created_at)}</div>
                    </div>
                  </div>
                  <RiskBadge score={s.results?.summary?.overall_risk_score} level={s.results?.summary?.risk_level} />
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title">Threat Matrix</span>
          </div>
          <ThreatMatrix scans={scans} />
        </div>
      </div>
    </div>
  );
}

function ThreatMatrix({ scans }) {
  const modules = ["sql_injection", "xss", "ssl_tls", "port_scan"];
  const labels = { sql_injection: "SQL Inj.", xss: "XSS", ssl_tls: "SSL/TLS", port_scan: "Ports" };

  if (scans.length === 0) {
    return (
      <div className="matrix-empty">
        <p>Run scans to populate threat matrix</p>
      </div>
    );
  }

  return (
    <div className="threat-matrix">
      {modules.map(mod => {
        const scores = scans
          .map(s => s.results?.[mod]?.risk_score || 0)
          .filter(Boolean);
        const avg = scores.length ? scores.reduce((a, b) => a + b, 0) / scores.length : 0;
        const pct = (avg / 10) * 100;
        return (
          <div className="matrix-row" key={mod}>
            <span className="matrix-label">{labels[mod]}</span>
            <div className="matrix-bar-bg">
              <div
                className="matrix-bar-fill"
                style={{ width: `${pct}%`, "--risk-color": riskColor(avg) }}
              ></div>
            </div>
            <span className="matrix-score">{avg.toFixed(1)}</span>
          </div>
        );
      })}
    </div>
  );
}

export function StatusBadge({ status }) {
  const map = {
    completed: { label: "Done", cls: "badge-success" },
    running: { label: "Scanning", cls: "badge-running" },
    queued: { label: "Queued", cls: "badge-queued" },
    failed: { label: "Failed", cls: "badge-danger" },
  };
  const s = map[status] || { label: status, cls: "" };
  return <span className={`badge ${s.cls}`}>{s.label}</span>;
}

export function RiskBadge({ score, level }) {
  if (!score && !level) return <span className="badge badge-neutral">—</span>;
  const cls = {
    CRITICAL: "badge-critical", HIGH: "badge-danger",
    MEDIUM: "badge-warning", LOW: "badge-success"
  }[level] || "badge-neutral";
  return (
    <div className={`risk-badge ${cls}`}>
      <span>{score?.toFixed(1) || "—"}</span>
      <span className="risk-level">{level}</span>
    </div>
  );
}

function riskColor(score) {
  if (score >= 8) return "#ff3366";
  if (score >= 6) return "#ff6600";
  if (score >= 4) return "#ffaa00";
  return "#00ff88";
}

function formatTime(ts) {
  if (!ts) return "—";
  const d = new Date(ts + "Z");
  return d.toLocaleString();
}
