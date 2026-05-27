# SecureScan — Web Vulnerability Scanner

A full-stack security assessment platform covering SQL Injection, XSS, SSL/TLS analysis, and port scanning.

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | FastAPI, Python 3.11+, aiohttp (async), aiosqlite |
| Database | SQLite (via aiosqlite) |
| Frontend | React 18, Vite 5 |
| Scanning | Custom async modules per vulnerability class |

## Architecture

```
securescan/
├── backend/
│   ├── main.py          # FastAPI app, job queue, CORS
│   ├── models.py        # Pydantic request/response schemas
│   ├── scanners.py      # SQL Injection, XSS, SSL/TLS, Port Scanner
│   ├── database.py      # SQLite persistence (aiosqlite)
│   └── requirements.txt
└── frontend/
    ├── src/
    │   ├── App.jsx           # Root + Sidebar navigation
    │   ├── api/client.js     # REST client + polling helper
    │   ├── pages/
    │   │   ├── Dashboard.jsx # Stats, recent scans, threat matrix
    │   │   ├── ScanPage.jsx  # Module selector, live progress
    │   │   ├── HistoryPage.jsx
    │   │   └── ReportPage.jsx # Full findings, cert details, ports
    │   └── index.css         # Dark industrial design system
    ├── index.html
    ├── vite.config.js
    └── package.json
```

## Quickstart

### Backend
```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

### Frontend
```bash
cd frontend
npm install
npm run dev
# Open http://localhost:5173
```

## Scanning Modules

### SQL Injection
Tests common parameters (`id`, `user`, `search`, `query`, etc.) with 9 payloads including UNION-based, error-based, and boolean-based injection techniques. Detects SQL error signatures from MySQL, PostgreSQL, Oracle, SQLite, and MSSQL.

### XSS Scanner
Tests reflected XSS with 7 payloads including `<script>`, event handlers, SVG injection, and template injection (`{{7*7}}`). Also checks for missing Content-Security-Policy headers.

### SSL/TLS Analysis
- Connects to the target and extracts certificate metadata (subject, issuer, SAN, cipher suite, TLS version)
- Flags certificates expiring within 30/90 days
- Detects invalid/self-signed certificates
- Checks for HSTS (Strict-Transport-Security) header

### Port Scanner
Async concurrent scan of 18 well-known ports. Flags high-risk services: Telnet (23), FTP (21), SMB (445), RDP (3389), VNC (5900).

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/scan` | Start a new scan job |
| GET | `/api/scan/{id}` | Poll scan status + results |
| GET | `/api/scans` | List historical scans |
| DELETE | `/api/scan/{id}` | Remove a scan |

### POST /api/scan
```json
{
  "target": "https://example.com",
  "modules": ["sql_injection", "xss", "ssl_tls", "port_scan"]
}
```

### Response
```json
{
  "scan_id": "uuid-here",
  "status": "queued"
}
```

## Design Notes

The backend uses FastAPI's `BackgroundTasks` for async scan orchestration — analogous to MLOps model-serving pipelines where jobs are enqueued, executed asynchronously, and results persisted for historical retrieval. SQLite stores completed scan reports, enabling a full audit trail.

The frontend polls the job endpoint every 1.5 seconds during active scans, updating a live progress view as each module completes.
