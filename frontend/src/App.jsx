import { useState } from "react";
import Dashboard from "./pages/Dashboard";
import ScanPage from "./pages/ScanPage";
import HistoryPage from "./pages/HistoryPage";
import ReportPage from "./pages/ReportPage";
import "./index.css";

export default function App() {
  const [page, setPage] = useState("dashboard");
  const [activeScanId, setActiveScanId] = useState(null);

  const navigate = (p, scanId = null) => {
    setPage(p);
    if (scanId) setActiveScanId(scanId);
  };

  return (
    <div className="app">
      <Sidebar currentPage={page} navigate={navigate} />
      <main className="main-content">
        {page === "dashboard" && <Dashboard navigate={navigate} />}
        {page === "scan" && <ScanPage navigate={navigate} />}
        {page === "history" && <HistoryPage navigate={navigate} />}
        {page === "report" && <ReportPage scanId={activeScanId} navigate={navigate} />}
      </main>
    </div>
  );
}

function Sidebar({ currentPage, navigate }) {
  const links = [
    { id: "dashboard", label: "Dashboard", icon: "⬡" },
    { id: "scan", label: "New Scan", icon: "◎" },
    { id: "history", label: "History", icon: "◫" },
  ];

  return (
    <aside className="sidebar">
      <div className="sidebar-brand">
        <span className="brand-icon">⬡</span>
        <span className="brand-name">SecureScan</span>
        <span className="brand-version">v1.0</span>
      </div>
      <nav className="sidebar-nav">
        {links.map(l => (
          <button
            key={l.id}
            className={`nav-link ${currentPage === l.id ? "active" : ""}`}
            onClick={() => navigate(l.id)}
          >
            <span className="nav-icon">{l.icon}</span>
            <span>{l.label}</span>
          </button>
        ))}
      </nav>
      <div className="sidebar-footer">
        <div className="status-dot active"></div>
        <span>System Online</span>
      </div>
    </aside>
  );
}
