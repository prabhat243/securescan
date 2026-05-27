import aiosqlite
import json
import os

DB_PATH = os.environ.get("DB_PATH", "securescan.db")

async def init_db():
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                progress INTEGER DEFAULT 0,
                results TEXT,
                error TEXT,
                created_at TEXT,
                completed_at TEXT
            )
        """)
        await db.commit()

async def save_scan(job: dict):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            INSERT OR REPLACE INTO scans 
            (id, target, status, progress, results, error, created_at, completed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            job["id"],
            job["target"],
            job["status"],
            job.get("progress", 0),
            json.dumps(job.get("results", {})),
            job.get("error"),
            job.get("created_at"),
            job.get("completed_at")
        ))
        await db.commit()

async def get_scan(scan_id: str):
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)) as cursor:
            row = await cursor.fetchone()
            if not row:
                return None
            data = dict(row)
            data["results"] = json.loads(data["results"] or "{}")
            return data

async def get_all_scans():
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM scans ORDER BY created_at DESC LIMIT 50") as cursor:
            rows = await cursor.fetchall()
            result = []
            for row in rows:
                data = dict(row)
                data["results"] = json.loads(data["results"] or "{}")
                result.append(data)
            return result
