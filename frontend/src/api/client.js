const BASE = "http://localhost:8000";

export async function startScan(target, modules) {
  const res = await fetch(`${BASE}/api/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target, modules }),
  });
  return res.json();
}

export async function getScanStatus(scanId) {
  const res = await fetch(`${BASE}/api/scan/${scanId}`);
  return res.json();
}

export async function getScanHistory() {
  const res = await fetch(`${BASE}/api/scans`);
  return res.json();
}

export async function pollScan(scanId, onUpdate, interval = 1500) {
  return new Promise((resolve) => {
    const timer = setInterval(async () => {
      try {
        const data = await getScanStatus(scanId);
        onUpdate(data);
        if (data.status === "completed" || data.status === "failed") {
          clearInterval(timer);
          resolve(data);
        }
      } catch (e) {
        clearInterval(timer);
        resolve(null);
      }
    }, interval);
  });
}
