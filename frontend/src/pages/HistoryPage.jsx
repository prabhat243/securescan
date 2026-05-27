import { useState, useEffect } from "react";
import { getScanHistory } from "../api/client";
import { StatusBadge, RiskBadge } from "./Dashboard";

export default function HistoryPage({ navigate }) {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState("all");

  useEffect(() => {
    getScanHistory()
      .then(d => setScans(d.scans || []))
      .catch(() => setScans([]))
      .finally(() => setLoading(false));
  }, []);

  const filtered = filter === "all" ? scans : scans.filter(s => s.status === filter);

  return (
    <div className="page history-page">
      <header className="page-header">
        <div>
          <h1 className="page-title">Scan History</h1>
          <p className="page-subtitle">{scans.length} total scans on record</p>
        </div>
        <button className="btn-primary" onClick={() => navigate("scan")}>+ New Scan</button>
      </header>

      <div className="filter-bar">
        {["all", "completed", "running", "failed"].map(f => (
          <button
            key={f}
            className={`filter-btn ${filter === f ? "active" : ""}`}
            onClick={() => setFilter(f)}
          >
            {f.charAt(0).toUpperCase() + f.slice(1)}
          </button>
        ))}
      </div>

      <div className="card">
        {loading ? (
          <div className="loading-state">
            <div className="spin">◎</div>
            <p>Loading scan history...</p>
          </div>
        ) : filtered.length === 0 ? (
          <div className="empty-state">
            <div className="empty-icon">◫</div>
            <p>No scans found. Start your first scan.</p>
            <button className="btn-primary sm" onClick={() => navigate("scan")}>Launch Scan</button>
          </div>
        ) : (
          <table className="scan-table">
            <thead>
              <tr>
                <th>Target</th>
                <th>Status</th>
                <th>Risk</th>
                <th>Findings</th>
                <th>Date</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {filtered.map(s => (
                <tr key={s.id} className="scan-table-row" onClick={() => navigate("report", s.id)}>
                  <td className="target-cell">{s.target}</td>
                  <td><StatusBadge status={s.status} /></td>
                  <td>
                    <RiskBadge
                      score={s.results?.summary?.overall_risk_score}
                      level={s.results?.summary?.risk_level}
                    />
                  </td>
                  <td className="findings-cell">
                    {s.results?.summary ? (
                      <span>
                        <span className="c-red">{s.results.summary.critical}C</span> ·{" "}
                        <span className="c-orange">{s.results.summary.high}H</span> ·{" "}
                        <span className="c-yellow">{s.results.summary.medium}M</span>
                      </span>
                    ) : "—"}
                  </td>
                  <td className="date-cell">{formatDate(s.created_at)}</td>
                  <td><span className="arrow">→</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function formatDate(ts) {
  if (!ts) return "—";
  return new Date(ts + "Z").toLocaleString();
}
