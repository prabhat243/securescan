from fastapi import FastAPI, BackgroundTasks, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import asyncio
import uuid
import datetime
from database import init_db, save_scan, get_scan, get_all_scans
from scanners import run_full_scan
from models import ScanRequest, ScanStatus

app = FastAPI(title="SecureScan API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory job tracker
jobs: dict = {}

@app.on_event("startup")
async def startup():
    await init_db()

@app.get("/")
async def root():
    return {"service": "SecureScan API", "status": "operational", "version": "1.0.0"}

@app.post("/api/scan")
async def create_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    scan_id = str(uuid.uuid4())
    jobs[scan_id] = {
        "id": scan_id,
        "target": request.target,
        "status": "queued",
        "progress": 0,
        "created_at": datetime.datetime.utcnow().isoformat(),
        "results": {}
    }
    background_tasks.add_task(execute_scan, scan_id, request.target, request.modules)
    return {"scan_id": scan_id, "status": "queued"}

@app.get("/api/scan/{scan_id}")
async def get_scan_status(scan_id: str):
    if scan_id not in jobs:
        # Try DB
        record = await get_scan(scan_id)
        if not record:
            raise HTTPException(status_code=404, detail="Scan not found")
        return record
    return jobs[scan_id]

@app.get("/api/scans")
async def list_scans():
    history = await get_all_scans()
    return {"scans": history}

@app.delete("/api/scan/{scan_id}")
async def delete_scan(scan_id: str):
    if scan_id in jobs:
        del jobs[scan_id]
    return {"deleted": scan_id}

async def execute_scan(scan_id: str, target: str, modules: list):
    try:
        jobs[scan_id]["status"] = "running"
        results = await run_full_scan(target, modules, progress_callback=lambda p, m: update_progress(scan_id, p, m))
        jobs[scan_id]["status"] = "completed"
        jobs[scan_id]["progress"] = 100
        jobs[scan_id]["results"] = results
        jobs[scan_id]["completed_at"] = datetime.datetime.utcnow().isoformat()
        await save_scan(jobs[scan_id])
    except Exception as e:
        jobs[scan_id]["status"] = "failed"
        jobs[scan_id]["error"] = str(e)

def update_progress(scan_id: str, progress: int, message: str):
    if scan_id in jobs:
        jobs[scan_id]["progress"] = progress
        jobs[scan_id]["current_module"] = message
